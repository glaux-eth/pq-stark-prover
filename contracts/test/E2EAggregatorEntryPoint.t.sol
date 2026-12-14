// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TestBase, Meta} from "./TestBase.sol";
import {
    PackedUserOperation,
    IAggregator,
    StarkBatchAggregatorScheme3 as Aggregator
} from "./StarkBatchAggregatorScheme3.sol";

contract MinimalStarkAccount {
    address immutable entry;
    address immutable aggregator;
    bytes32 immutable enrolled;
    uint256 public executions;

    constructor(address ep, address agg, bytes32 keySet) {
        entry = ep;
        aggregator = agg;
        enrolled = keySet;
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256) external view returns (uint256) {
        require(msg.sender == entry && op.sender == address(this));
        (,, uint8 scheme, uint48 expiry, bytes32[] memory keys,) =
            abi.decode(op.signature, (bytes32, uint32, uint8, uint48, bytes32[], bytes32[]));
        require(scheme == 3 && keccak256(abi.encode(keys)) == enrolled);
        return uint160(aggregator) | (uint256(expiry) << 160);
    }

    function execute() external {
        require(msg.sender == entry);
        ++executions;
    }
}

/// Only the aggregated validation, nonce, time-range and execution path.
contract MockEntryPointV07 {
    error InvalidNonce();

    struct UserOpsPerAggregator {
        PackedUserOperation[] userOps;
        IAggregator aggregator;
        bytes signature;
    }
    mapping(address => uint256) public nonces;

    function getUserOpHash(PackedUserOperation calldata op) public view returns (bytes32) {
        bytes32 packed = keccak256(
            abi.encode(
                op.sender,
                op.nonce,
                keccak256(op.initCode),
                keccak256(op.callData),
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                keccak256(op.paymasterAndData)
            )
        );
        return keccak256(abi.encode(packed, address(this), block.chainid));
    }

    function handleAggregatedOps(UserOpsPerAggregator[] calldata groups, address payable) external {
        for (uint256 i; i < groups.length; ++i) {
            UserOpsPerAggregator calldata g = groups[i];
            g.aggregator.validateSignatures(g.userOps, g.signature);
            for (uint256 j; j < g.userOps.length; ++j) {
                PackedUserOperation calldata op = g.userOps[j];
                uint256 data = MinimalStarkAccount(op.sender).validateUserOp(op, getUserOpHash(op), 0);
                // Validation data packs the aggregator into the low 160 bits.
                // forge-lint: disable-next-line(unsafe-typecast)
                require(address(uint160(data)) == address(g.aggregator));
                // EntryPoint enforces the two packed 48-bit time bounds.
                // forge-lint: disable-next-line(block-timestamp, unsafe-typecast)
                require(block.timestamp <= uint48(data >> 160) && block.timestamp >= uint48(data >> 208));
                if (op.nonce != nonces[op.sender]++) revert InvalidNonce();
            }
        }
        for (uint256 i; i < groups.length; ++i) {
            for (uint256 j; j < groups[i].userOps.length; ++j) {
                PackedUserOperation calldata op = groups[i].userOps[j];
                (bool ok,) = op.sender.call(op.callData);
                require(ok);
            }
        }
    }
}

contract E2EAggregatorEntryPoint is TestBase {
    function _ops(Meta.Vector memory v, Aggregator.BatchHeader memory h, bytes32 hash)
        private
        returns (PackedUserOperation[] memory ops)
    {
        ops = new PackedUserOperation[](v.opCount);
        for (uint256 i; i < ops.length; ++i) {
            Meta.Op memory m = v.ops[i];
            address template =
                address(new MinimalStarkAccount(h.entryPoint, h.aggregator, keccak256(abi.encode(m.keyIds))));
            vm.etch(m.sender, template.code);
            ops[i].sender = m.sender;
            ops[i].nonce = m.nonce;
            ops[i].callData = abi.encodeCall(MinimalStarkAccount.execute, ());
            ops[i].accountGasLimits = bytes32((uint256(500000) << 128) | 100000);
            ops[i].preVerificationGas = 50000;
            // The batch has at most four operations.
            // forge-lint: disable-next-line(unsafe-typecast)
            ops[i].signature = abi.encode(hash, uint32(i), Meta.SCHEME_ID, h.validUntil, m.keyIds, m.merklePath);
            require(MockEntryPointV07(h.entryPoint).getUserOpHash(ops[i]) == m.userOpHash);
            bytes memory sig = Aggregator(h.aggregator).validateUserOpSignature(ops[i]);
            require(keccak256(sig) == keccak256(ops[i].signature));
        }
    }

    function run(uint256 count) internal {
        (Meta.Vector memory v, bytes memory proof) = vector(count);
        Aggregator.BatchHeader memory h = abi.decode(v.header, (Aggregator.BatchHeader));
        vm.warp(h.validUntil - 1 days);
        vm.chainId(h.chainId);
        vm.etch(h.entryPoint, address(new MockEntryPointV07()).code);
        MockEntryPointV07 ep = MockEntryPointV07(h.entryPoint);
        address template = deploy(
            "StarkBatchAggregatorScheme3.sol:StarkBatchAggregatorScheme3",
            abi.encode(h.entryPoint, verifier, address(verifier).codehash, Meta.PROGRAM_ID, 0)
        );
        vm.etch(h.aggregator, template.code);
        Aggregator agg = Aggregator(h.aggregator);
        require(agg.publicInputsHash(h) == v.publicInputsHash);
        bytes32 hash = agg.submitBatch(h, proof);
        uint256 submit = callGas();
        require(hash == agg.hashHeader(h));
        PackedUserOperation[] memory ops = _ops(v, h, hash);
        MockEntryPointV07.UserOpsPerAggregator[] memory groups = new MockEntryPointV07.UserOpsPerAggregator[](1);
        groups[0] = MockEntryPointV07.UserOpsPerAggregator(ops, agg, agg.aggregateSignatures(ops));
        ep.handleAggregatedOps(groups, payable(address(this)));
        uint256 handle = callGas();
        emit log_named_uint("submitBatch", submit);
        emit log_named_uint("handleAggregatedOps", handle);
        emit log_named_uint("combined", submit + handle);
        for (uint256 i; i < ops.length; ++i) {
            require(MinimalStarkAccount(ops[i].sender).executions() == 1 && ep.nonces(ops[i].sender) == 1);
        }
        // The reference registers distinct header hashes, without a global sequence counter.
        vm.expectRevert(abi.encodeWithSelector(Aggregator.BatchAlreadySubmitted.selector, hash));
        agg.submitBatch(h, proof);
        ++h.batchSeq;
        vm.expectRevert(Aggregator.InvalidBatchProof.selector);
        agg.submitBatch(h, proof);
        vm.expectRevert(MockEntryPointV07.InvalidNonce.selector);
        ep.handleAggregatedOps(groups, payable(address(this)));
        ++ops[0].preVerificationGas;
        vm.expectRevert(Aggregator.MerkleRootMismatch.selector);
        ep.handleAggregatedOps(groups, payable(address(this)));
        --ops[0].preVerificationGas;
        if (v.ops[0].merklePath.length != 0) {
            ops[0].signature[ops[0].signature.length - 1] ^= 0x01;
            vm.expectRevert(Aggregator.MerkleRootMismatch.selector);
            ep.handleAggregatedOps(groups, payable(address(this)));
        }
    }

    function testSingleOp() public {
        run(1);
    }

    function testTwoSignerOp() public {
        run(2);
    }

    function testThreeOpsPadded() public {
        run(3);
    }

    function testFourOps() public {
        run(4);
    }
}
