// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {SlhRecursiveBase} from "./SlhRecursiveVerifierVectors.t.sol";
import {MockEntryPointV07} from "./E2EAggregatorEntryPoint.t.sol";
import {PackedUserOperation} from "./StarkBatchAggregatorScheme3.sol";
import {StarkBatchAggregatorSlh as Aggregator} from "./StarkBatchAggregatorSlh.sol";
import {SlhRecursiveBatchVerifier} from "../src/SlhRecursiveBatchVerifier.sol";
import {SlhRecursiveRuntime as R} from "../src/generated/SlhRecursiveRuntime.sol";

import {TransactionCost} from "./E2EAggregatorEntryPointV2.t.sol";

contract MinimalSlhStarkAccount {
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
        require(scheme == 1 && keccak256(abi.encode(keys)) == enrolled);
        return uint160(aggregator) | (uint256(expiry) << 160);
    }

    function execute() external {
        require(msg.sender == entry);
        ++executions;
    }
}

contract E2EAggregatorEntryPointSlh is SlhRecursiveBase {
    bool private _isolated;

    function probe() external {
        require(msg.sender == address(this));
        emit log_named_uint("isolation probe", 0);
    }

    function _measure(uint256 n, address agg, bytes memory data, uint256 submit) private {
        // Under --isolate lastCallGas includes intrinsic gas for a CALL.
        // Probe a small non-view call to distinguish ordinary test runs.
        (uint256 intrinsic, uint256 floor) = TransactionCost.totals(data, 0);
        bool isolated = submit >= intrinsic && _isolated;
        uint256 standard = isolated ? submit : submit + intrinsic;
        uint256 size = TransactionCost.envelope(agg, data).length;
        emit log_named_uint("submitBatch execution", standard - intrinsic);
        emit log_named_uint("calldata bytes", data.length);
        emit log_named_uint("RLP bytes", size);
        emit log_named_uint("headroom", 131072 - size);
        emit log_named_uint("standard", standard);
        emit log_named_uint("floor", floor);
        emit log_named_uint("gas/sig ceiling", ((standard > floor ? standard : floor) + n - 1) / n);
        require(size <= 131072);
    }

    function setupAggregator(Aggregator.BatchHeader memory h) private returns (Aggregator agg) {
        vm.warp(h.validUntil - 1 days);
        vm.chainId(h.chainId);
        address template = deploy(
            "StarkBatchAggregatorSlh.sol:StarkBatchAggregatorSlh",
            abi.encode(h.entryPoint, recursive, address(recursive).codehash, h.programId, 0)
        );
        vm.etch(h.aggregator, template.code);
        return Aggregator(h.aggregator);
    }

    function detectIsolation() private {
        this.probe();
        _isolated = callGas() >= 21000;
    }

    function run(bytes memory proof, uint256 n) private {
        detectIsolation();
        Aggregator.BatchHeader memory h = abi.decode(proof, (Aggregator.BatchHeader));
        Aggregator agg = setupAggregator(h);
        require(agg.publicInputsHash(h) == publicHash(proof));
        if (n == 5) require(h.opCount == 4 && uint8(proof[384]) == 2);
        else require(h.opCount == n);
        bytes32 hash = agg.submitBatch(h, proof);
        uint256 gasUsed = callGas();
        _measure(n, h.aggregator, abi.encodeCall(Aggregator.submitBatch, (h, proof)), gasUsed);
        require(hash == agg.hashHeader(h));
        vm.expectRevert(abi.encodeWithSelector(Aggregator.BatchAlreadySubmitted.selector, hash));
        agg.submitBatch(h, proof);
    }

    // Benchmark records contain synthetic [i;32] hashes. This separate proof
    // signs a real v0.7 operation and exercises the whole validation path.
    function testEntryPoint() public {
        detectIsolation();
        bytes memory proof = vm.readFileBinary("../vectors/slh/entrypoint.bin");
        Aggregator.BatchHeader memory h = abi.decode(proof, (Aggregator.BatchHeader));
        Aggregator agg = setupAggregator(h);
        vm.etch(h.entryPoint, address(new MockEntryPointV07()).code);
        MockEntryPointV07 ep = MockEntryPointV07(h.entryPoint);
        bytes32 hash = agg.submitBatch(h, proof);
        uint256 submit = callGas();
        _measure(1, h.aggregator, abi.encodeCall(Aggregator.submitBatch, (h, proof)), submit);
        bytes32[] memory ids = new bytes32[](1);
        bytes32 expected;
        assembly ("memory-safe") {
            expected := mload(add(proof, 384))
            mstore(add(ids, 32), keccak256(add(proof, 417), 32))
        }
        address sender = 0x3131313131313131313131313131313131313131;
        vm.etch(
            sender, address(new MinimalSlhStarkAccount(h.entryPoint, h.aggregator, keccak256(abi.encode(ids)))).code
        );
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0].sender = sender;
        ops[0].callData = abi.encodeCall(MinimalSlhStarkAccount.execute, ());
        ops[0].accountGasLimits = bytes32((uint256(500000) << 128) | 100000);
        ops[0].preVerificationGas = 50000;
        ops[0].signature = abi.encode(hash, uint32(0), uint8(1), h.validUntil, ids, new bytes32[](0));
        require(ep.getUserOpHash(ops[0]) == expected);
        require(keccak256(agg.validateUserOpSignature(ops[0])) == keccak256(ops[0].signature));
        MockEntryPointV07.UserOpsPerAggregator[] memory groups = new MockEntryPointV07.UserOpsPerAggregator[](1);
        groups[0] = MockEntryPointV07.UserOpsPerAggregator(ops, agg, agg.aggregateSignatures(ops));
        ep.handleAggregatedOps(groups, payable(address(this)));
        emit log_named_uint("handleAggregatedOps", callGas());
        require(MinimalSlhStarkAccount(sender).executions() == 1 && ep.nonces(sender) == 1);
        vm.expectRevert(MockEntryPointV07.InvalidNonce.selector);
        ep.handleAggregatedOps(groups, payable(address(this)));
        ops[0].signature = abi.encode(hash, uint32(0), uint8(3), h.validUntil, ids, new bytes32[](0));
        vm.expectRevert(abi.encodeWithSelector(Aggregator.UnsupportedScheme.selector, uint8(3)));
        agg.validateUserOpSignature(ops[0]);
    }

    function testDuplicateUserOpHashRevertsSubmitBatch() public {
        for (uint256 i; i < 2; ++i) {
            bytes memory proof = twoOps(i == 0, true);
            Aggregator.BatchHeader memory h = abi.decode(proof, (Aggregator.BatchHeader));
            Aggregator agg = setupAggregator(h);
            vm.expectRevert(Aggregator.InvalidBatchProof.selector);
            agg.submitBatch(h, proof);
        }
    }

    function testVerifierTamper() public {
        bytes memory proof = vector(16);
        Aggregator.BatchHeader memory h = abi.decode(proof, (Aggregator.BatchHeader));
        Aggregator agg = setupAggregator(h);
        vm.etch(address(recursive), hex"00");
        vm.expectRevert(Aggregator.VerifierUnavailable.selector);
        agg.submitBatch(h, proof);
    }

    function testRecomputedHeaderHash() public {
        // validUntil, batchSeq, prevHeaderHash, daCommitment, chainId, entryPoint, aggregator.
        uint256[7] memory offsets = [uint256(287), 159, 191, 351, 63, 95, 127];
        for (uint256 i; i < offsets.length; ++i) {
            bytes memory proof = vector(16);
            proof[offsets[i]] ^= 0x02;
            Aggregator.BatchHeader memory h = abi.decode(proof, (Aggregator.BatchHeader));
            // Match the modified deployment context so every case reaches the verifier.
            Aggregator agg = setupAggregator(h);
            require(agg.publicInputsHash(h) == publicHash(proof));
            vm.expectRevert(Aggregator.InvalidBatchProof.selector);
            agg.submitBatch(h, proof);
        }
    }

    function testPaddedTwoKeys() public {
        run(vector(5), 5);
    }

    function test16() public {
        run(vector(16), 1);
    }

    function test16Distinct() public {
        run(vm.readFileBinary("../vectors/slh/n16-distinct.bin"), 16);
    }

    function test64() public {
        run(vector(64), 64);
    }

    function test128() public {
        run(vector(128), 128);
    }
}

contract SlhAggregatorConfiguration is SlhRecursiveBase {
    function testUninitializedVerifierStorage() public {
        address fakeAddr = address(0xBEEF);
        vm.etch(fakeAddr, address(recursive).code);
        require(fakeAddr.codehash == R.SLH_VERIFIER_HASH);
        bytes32 program = recursive.PROGRAM_ID();
        vm.expectRevert(Aggregator.InvalidVerifier.selector);
        new Aggregator(address(1), SlhRecursiveBatchVerifier(fakeAddr), R.SLH_VERIFIER_HASH, program, 0);
    }
}
