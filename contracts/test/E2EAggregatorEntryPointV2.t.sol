// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {RecursiveBase} from "./RecursiveVerifierVectors.t.sol";
import {MinimalStarkAccount, MockEntryPointV07} from "./E2EAggregatorEntryPoint.t.sol";
import {PackedUserOperation} from "./StarkBatchAggregatorScheme3.sol";
import {StarkBatchAggregatorV2 as Aggregator} from "./StarkBatchAggregatorV2.sol";

library TransactionCost {
    function totals(bytes memory data, uint256 execution) internal pure returns (uint256 standard, uint256 floor) {
        uint256 tokens;
        assembly ("memory-safe") {
            let end := add(add(data, 32), mload(data))
            for { let i := add(data, 32) } lt(i, end) { i := add(i, 1) } {
                tokens := add(tokens, sub(4, mul(3, iszero(byte(0, mload(i))))))
            }
        }
        standard = 21000 + 4 * tokens + execution;
        floor = 21000 + 10 * tokens;
    }

    /// Type two envelope, chain one, nonce zero, one and two gwei, gas
    /// limit 2^24, zero value, empty access list and full-width r and s.
    function envelope(address to, bytes memory data) internal pure returns (bytes memory) {
        require(data.length > 65535 && data.length < 1 << 23);
        bytes memory payload = abi.encodePacked(
            hex"0180843b9aca008477359400840100000094",
            to,
            hex"80ba",
            bytes3(uint24(data.length)),
            data,
            hex"c001a0",
            bytes32(uint256(1) << 248),
            hex"a0",
            bytes32(uint256(2) << 248)
        );
        return abi.encodePacked(hex"02fa", bytes3(uint24(payload.length)), payload);
    }
}

contract E2EAggregatorEntryPointV2 is RecursiveBase {
    bool private _isolated;

    function probe() external {
        require(msg.sender == address(this));
        emit log_named_uint("isolation probe", 0);
    }

    function _ops(uint256 n, bytes memory proof, Aggregator.BatchHeader memory h, bytes32 headerHash)
        private
        returns (PackedUserOperation[] memory ops)
    {
        ops = new PackedUserOperation[](n);
        bytes32[] memory nodes = new bytes32[](2 * n);
        bytes32[][] memory ids = new bytes32[][](n);
        uint256 cursor = 352;
        for (uint256 i; i < n; ++i) {
            // Repeat one nonzero byte in every position of the address.
            // forge-lint: disable-next-line(divide-before-multiply)
            address sender = address(uint160((type(uint160).max / 255) * (0x31 + i)));
            bytes32 expected;
            assembly ("memory-safe") { expected := mload(add(add(proof, 32), cursor)) }
            ids[i] = _keys(proof, cursor);
            cursor += 33 * (1 + ids[i].length);
            bytes32 set = keccak256(abi.encode(ids[i]));
            // Reuse code only when the embedded key set is identical.
            if (i != 0 && set == keccak256(abi.encode(ids[0]))) {
                vm.etch(sender, ops[0].sender.code);
            } else {
                vm.etch(sender, address(new MinimalStarkAccount(h.entryPoint, h.aggregator, set)).code);
            }
            ops[i].sender = sender;
            ops[i].callData = abi.encodeCall(MinimalStarkAccount.execute, ());
            ops[i].accountGasLimits = bytes32((uint256(500000) << 128) | 100000);
            ops[i].preVerificationGas = 50000;
            bytes32 userOpHash = MockEntryPointV07(h.entryPoint).getUserOpHash(ops[i]);
            require(userOpHash == expected);
            nodes[n + i] = _node(userOpHash, set, ids[i].length);
        }
        for (uint256 i = n - 1; i != 0; --i) {
            nodes[i] = keccak256(abi.encodePacked(hex"01", nodes[2 * i], nodes[2 * i + 1]));
        }
        require(nodes[1] == h.merkleBatchRoot);
        for (uint256 i; i < n; ++i) {
            bytes32[] memory path = new bytes32[](n == 4 ? 2 : n == 16 ? 4 : n == 64 ? 6 : 7);
            for (uint256 j; j < path.length; ++j) {
                path[j] = nodes[((n + i) >> j) ^ 1];
            }
            // The batch has at most 128 operations.
            // forge-lint: disable-next-line(unsafe-typecast)
            ops[i].signature = abi.encode(headerHash, uint32(i), uint8(3), h.validUntil, ids[i], path);
        }
    }

    function _keys(bytes memory proof, uint256 cursor) private pure returns (bytes32[] memory keys) {
        uint256 count = uint8(proof[cursor + 32]);
        require(count == 1 || count == 2);
        keys = new bytes32[](count);
        for (uint256 j; j < count; ++j) {
            assembly ("memory-safe") {
                mstore(add(add(keys, 32), shl(5, j)), keccak256(add(add(proof, 65), add(cursor, mul(33, j))), 33))
            }
        }
    }

    function _node(bytes32 userOpHash, bytes32 set, uint256 count) private pure returns (bytes32) {
        bytes32 digest = keccak256(abi.encode(keccak256("glaux.stark.sig.v1"), userOpHash, set));
        bytes32 leaf = keccak256(abi.encode(keccak256("glaux.stark.op.v2"), digest, uint8(3), count, set));
        return keccak256(abi.encodePacked(bytes1(0), leaf));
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

    function run(uint256 n) private {
        this.probe();
        _isolated = callGas() >= 21000;
        bytes memory proof = vector(n);
        Aggregator.BatchHeader memory h = abi.decode(proof, (Aggregator.BatchHeader));
        vm.warp(h.validUntil - 1 days);
        vm.chainId(1);
        vm.etch(h.entryPoint, address(new MockEntryPointV07()).code);
        MockEntryPointV07 ep = MockEntryPointV07(h.entryPoint);
        address template = deploy(
            "StarkBatchAggregatorV2.sol:StarkBatchAggregatorV2",
            abi.encode(h.entryPoint, recursive, address(recursive).codehash, h.programId, 0)
        );
        vm.etch(h.aggregator, template.code);
        Aggregator agg = Aggregator(h.aggregator);
        bytes32 hash = agg.submitBatch(h, proof);
        uint256 gasUsed = callGas();
        _measure(n, h.aggregator, abi.encodeCall(Aggregator.submitBatch, (h, proof)), gasUsed);
        if (n == 5) {
            require(h.opCount == 4 && uint8(proof[582]) == 2);
            n = 4;
        }
        PackedUserOperation[] memory ops = _ops(n, proof, h, hash);
        MockEntryPointV07.UserOpsPerAggregator[] memory groups = new MockEntryPointV07.UserOpsPerAggregator[](1);
        groups[0] = MockEntryPointV07.UserOpsPerAggregator(ops, agg, agg.aggregateSignatures(ops));
        ep.handleAggregatedOps(groups, payable(address(this)));
        emit log_named_uint("handleAggregatedOps", callGas());
        for (uint256 i; i < n; ++i) {
            require(MinimalStarkAccount(ops[i].sender).executions() == 1 && ep.nonces(ops[i].sender) == 1);
        }
        vm.expectRevert(MockEntryPointV07.InvalidNonce.selector);
        ep.handleAggregatedOps(groups, payable(address(this)));
        vm.expectRevert(abi.encodeWithSelector(Aggregator.BatchAlreadySubmitted.selector, hash));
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
            vm.warp(h.validUntil - 1 days);
            vm.chainId(h.chainId);
            address template = deploy(
                "StarkBatchAggregatorV2.sol:StarkBatchAggregatorV2",
                abi.encode(h.entryPoint, recursive, address(recursive).codehash, h.programId, 0)
            );
            vm.etch(h.aggregator, template.code);
            Aggregator agg = Aggregator(h.aggregator);
            require(agg.publicInputsHash(h) == publicHash(proof));
            vm.expectRevert(Aggregator.InvalidBatchProof.selector);
            agg.submitBatch(h, proof);
        }
    }

    function testPaddedTwoKeys() public {
        run(5);
    }

    function test16() public {
        run(16);
    }

    function test64() public {
        run(64);
    }

    function test128() public {
        run(128);
    }
}
