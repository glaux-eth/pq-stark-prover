// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumWrapBindingV050} from "./QuorumWrapBindingV050.sol";
import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {IQuorumTranscriptAndFri, IQuorumWrapBinding, L1Derived, QuorumTranscript} from "../src/IQuorumEvaluator.sol";
import {QuorumWire as Wire} from "../src/QuorumWire.sol";

contract QuorumWrapBindingTest is QuorumTestBase {
    uint256 private constant P = 0xffffffff00000001;
    address private frozen;
    address private current;

    error BindingMismatch(uint256 m, uint256 index, uint256 expected, uint256 actual);

    function setUp() public {
        frozen = address(new QuorumWrapBindingV050());
        current = _deploy("QuorumWrapBinding");
    }

    function _compare(bytes memory ctx, uint256 m, uint256 point, L1Derived memory d) private view {
        bytes memory input = abi.encodeCall(IQuorumWrapBinding.evaluate, (ctx, m, point, d));
        uint256[119] memory expected = abi.decode(_staticResult(frozen, input, 3808), (uint256[119]));
        uint256[119] memory actual = abi.decode(_staticResult(current, input, 3808), (uint256[119]));
        for (uint256 i; i < 119; ++i) {
            if (expected[i] != actual[i]) revert BindingMismatch(m, i, expected[i], actual[i]);
        }
    }

    function _slice(bytes memory proof, uint256 start, uint256 size) private pure returns (bytes memory out) {
        require(start + size <= proof.length);
        out = new bytes(size);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(proof, 32), start), size)
        }
    }

    function _fixtureStatement(bytes memory proof) private pure returns (bytes32, uint256) {
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) = _statement(proof);
        return (_statementHash(root, lo, digest, policy), Wire.capacity(policy) / 4);
    }

    function testRealControllerBinding() public {
        bytes memory proof = vm.readFileBinary("quorum/vectors/quorum/controller-execute.bin");
        (bytes32 hash, uint256 m) = _fixtureStatement(proof);
        bytes memory stmt = _slice(proof, 0, Wire.STATEMENT_BYTES);
        uint256 start = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES;
        bytes memory ctx = _slice(proof, start, Wire.CONTEXT_BYTES);
        start += Wire.CONTEXT_BYTES;
        bytes memory input = abi.encodeCall(
            IQuorumTranscriptAndFri.run, (hash, stmt, m, ctx, _slice(proof, start, proof.length - start))
        );
        QuorumTranscript memory t =
            abi.decode(_staticResult(_deploy("QuorumTranscriptAndFri"), input, 1376), (QuorumTranscript));
        require(t.ok, "fixture transcript rejected");
        _compare(ctx, m, t.z2, t.derived);
    }

    function _canonical(uint256 v) private pure returns (uint256) {
        return (((v >> 128) % P) << 128) | ((((v >> 64) & type(uint64).max) % P) << 64) | ((v & type(uint64).max) % P);
    }

    function _allLayouts(bytes memory ctx, uint256 point, L1Derived memory d) private view {
        _compare(ctx, 32, point, d);
        for (uint256 j; j < 28; ++j) {
            d.draws[j] &= 0x7fffff;
        }
        _compare(ctx, 16, point, d);
        for (uint256 j; j < 28; ++j) {
            d.draws[j] &= 0x1fffff;
        }
        d.beta[3] = 0;
        // The last root is absent for m = 4.
        assembly ("memory-safe") {
            mstore(add(ctx, 320), 0)
            mstore(add(ctx, 336), 0)
        }
        _compare(ctx, 4, point, d);
    }

    function testFuzzWrapBinding(bytes32 seed, uint192[9] calldata values, uint24[28] calldata draws) public view {
        bytes memory ctx = new bytes(Wire.CONTEXT_BYTES);
        // Expand the seed into independently varying groups of four canonical limbs.
        assembly ("memory-safe") {
            // The final eight bytes are the nonce.
            mstore(add(ctx, 9056), seed)
            mstore(0, seed)
            for { let i := 0 } lt(i, 9024) { i := add(i, 32) } {
                mstore(32, i)
                let v := keccak256(0, 64)
                let hi := or(shl(192, mod(shr(192, v), P)), shl(128, mod(and(shr(128, v), 0xffffffffffffffff), P)))
                let lo := or(shl(64, mod(and(shr(64, v), 0xffffffffffffffff), P)), mod(and(v, 0xffffffffffffffff), P))
                mstore(add(add(ctx, 32), i), or(hi, lo))
            }
        }
        L1Derived memory d;
        d.z = _canonical(values[0]);
        d.rho = _canonical(values[1]);
        d.linear = _canonical(values[2]);
        d.eta = _canonical(values[3]);
        for (uint256 i; i < 4; ++i) {
            d.beta[i] = _canonical(values[4 + i]);
        }
        for (uint256 j; j < 28; ++j) {
            d.draws[j] = draws[j];
        }
        uint256 point = _canonical(values[8]);
        if ((point & type(uint64).max) == 0) ++point;
        _allLayouts(ctx, point, d);
    }

    function testZeroAndMaximalLimbs() public view {
        bytes memory ctx = new bytes(Wire.CONTEXT_BYTES);
        L1Derived memory d;
        _allLayouts(ctx, 1, d);
        uint256 high = P - 1;
        uint256 cubic = (high << 128) | (high << 64) | high;
        uint256 word = (high << 192) | cubic;
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 9024) { i := add(i, 32) } { mstore(add(add(ctx, 32), i), word) }
        }
        d.z = cubic;
        d.rho = cubic;
        d.linear = cubic;
        d.eta = cubic;
        for (uint256 i; i < 4; ++i) {
            d.beta[i] = cubic;
        }
        for (uint256 j; j < 28; ++j) {
            d.draws[j] = 0xffffff;
        }
        _allLayouts(ctx, cubic, d);

        // A direct ABI call can also supply more than three limbs in rho.
        d.rho = type(uint256).max;
        _compare(ctx, 4, cubic, d);
    }

    function _checkPointRejected(bytes memory ctx, uint256 point, L1Derived memory d) private view {
        bytes memory input = abi.encodeCall(IQuorumWrapBinding.evaluate, (ctx, 4, point, d));
        address[2] memory targets = [frozen, current];
        for (uint256 i; i < 2; ++i) {
            address verifier = targets[i];
            bool success;
            uint256 size;
            assembly ("memory-safe") {
                success := staticcall(gas(), verifier, add(input, 32), mload(input), 0, 0)
                size := returndatasize()
            }
            require(!success && size == 0, "noncanonical point accepted");
        }
    }

    function testNoncanonicalPointReverts() public view {
        bytes memory ctx = new bytes(Wire.CONTEXT_BYTES);
        L1Derived memory d;
        uint256 high = P - 1;
        uint256 point = (high << 128) | (high << 64) | high;
        // The same context and challenges succeed for the canonical point.
        _compare(ctx, 4, point, d);
        uint256[3] memory bad = [P, P + 1, uint256(type(uint64).max)];
        for (uint256 i; i < 9; ++i) {
            uint256 shift = (i / 3) * 64;
            uint256 mask = uint256(type(uint64).max) << shift;
            _checkPointRejected(ctx, (point & ~mask) | (bad[i % 3] << shift), d);
        }
        _checkPointRejected(ctx, point | (1 << 192), d);
        _checkPointRejected(ctx, point | (1 << 255), d);
        _checkPointRejected(ctx, type(uint256).max, d);
        // A canonical base-field point is rejected as well.
        _checkPointRejected(ctx, high << 128, d);
    }
}
