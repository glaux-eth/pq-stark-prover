// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {QuorumWrapAirEvalV050, QuorumQuotientV050} from "./QuorumWrapAirEvalV050.sol";
import {IQuorumWrapAirEval} from "../src/IQuorumEvaluator.sol";
import {QuorumPrecomputed as A} from "../src/generated/QuorumPrecomputed.sol";
import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";

contract QuorumCodegenTest is QuorumTestBase {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant WIDE = (1 << 85) - 1;
    uint256 private constant LIMIT = P << 21;
    uint256 private constant MAX = ((P - 1) << 128) | ((P - 1) << 64) | (P - 1);
    address private current;
    address private frozen;

    function setUp() public {
        current = _deploy("QuorumWrapAirEval");
        frozen = _deploy("QuorumWrapAirEvalV050");
    }

    function _canonical(uint256 v) private pure returns (uint256) {
        (uint256 a, uint256 b, uint256 c) = F.unpack(v);
        return F.pack(a % P, b % P, c % P);
    }

    function _wide(uint256 v) private pure returns (uint256) {
        return (((v >> 170) % LIMIT) << 170) | ((((v >> 85) & WIDE) % LIMIT) << 85) | ((v & WIDE) % LIMIT);
    }

    function _narrow(uint256 v) private pure returns (uint256) {
        return F.pack((v >> 170) % P, ((v >> 85) & WIDE) % P, (v & WIDE) % P);
    }

    // Local Yul functions cannot be called via the ABI. A Rust test pins this block to DOT2.
    // forgefmt: disable-start
    function _dot2(uint256 i, uint256 j, uint256 k, uint256 l) private pure returns (uint256 result) {
        assembly ("memory-safe") {
            // Each lane sums at most ten products of 85-bit factors, below 2^174.
            // The guard keeps one shared copy, as in times.
            function dot2(v, w, s, t) -> r {
                if iszero(or(v, s)) { leave }
                let a := shr(170, v)
                let b := and(shr(85, v), WIDE)
                let c := and(v, WIDE)
                let x := shr(170, w)
                let y := and(shr(85, w), WIDE)
                let z := and(w, WIDE)
                let e := add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))
                let f := add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))
                let g := add(add(mul(a, z), mul(b, y)), mul(c, x))
                a := shr(170, s)
                b := and(shr(85, s), WIDE)
                c := and(s, WIDE)
                x := shr(170, t)
                y := and(shr(85, t), WIDE)
                z := and(t, WIDE)
                r := or(shl(170,
                    mod(add(e, add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)),or(shl(85,
                    mod(add(f, add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))), P)),
                    mod(add(g, add(add(mul(a, z), mul(b, y)), mul(c, x))), P)))
            }
            result := dot2(i,j,k,l)
        }
    }
    // forgefmt: disable-end

    function _checkDot(uint256 a, uint256 b, uint256 c, uint256 d) private pure {
        uint256 expected = F.add(F.mul(_narrow(a), _narrow(b)), F.mul(_narrow(c), _narrow(d)));
        require(_dot2(a, b, c, d) == A.wide(expected), "dot2 lanes");
    }

    function testFuzzDot2(uint256 a, uint256 b, uint256 c, uint256 d) public pure {
        _checkDot(_wide(a), _wide(b), _wide(c), _wide(d));
    }

    function testDot2Boundaries() public pure {
        uint256 high = ((LIMIT - 1) << 170) | ((LIMIT - 1) << 85) | (LIMIT - 1);
        uint256 max = A.wide(MAX);
        _checkDot(high, high, high, high);
        _checkDot(0, high, 0, high);
        _checkDot(0, max, max, high);
        _checkDot(high, max, 0, max);
        _checkDot(1, 1 << 85, 1, 1);
        _checkDot(1 << 170, max, 1 << 170, A.wide(F.pack(1, 1, 1)));
    }

    // Write a big-endian cubic without changing either adjacent opening.
    function _put(bytes memory data, uint256 index, uint256 value) private pure {
        require(index * 24 + 24 <= data.length);
        assembly ("memory-safe") {
            let ptr := add(add(data, 24), mul(index, 24))
            mstore(ptr, or(shl(192, shr(192, mload(ptr))), value))
        }
    }

    function checkQuotient(bytes calldata ood, uint256 start, uint256 zn) external pure {
        uint256 result = A.quotient8(ood, start, zn);
        require(F.isCanonical(result), "quotient range");
        require(result == QuorumQuotientV050.quotient8(ood, start, zn), "quotient mismatch");
    }

    function checkedQuotient(bytes calldata chunks, uint256 zn, bool useReference) external pure returns (uint256) {
        require(chunks.length == 192);
        require(useReference ? F.isCanonical(zn) : A.isCanonicalFp3(zn));
        for (uint256 i; i < chunks.length; i += 24) {
            uint256 term = uint192(bytes24(chunks[i:i + 24]));
            require(useReference ? F.isCanonical(term) : A.isCanonicalFp3(term));
        }
        if (useReference) return QuorumQuotientV050.quotient8(chunks, 0, zn);
        return A.quotient8(chunks, 0, zn);
    }

    function _callSelf(bytes memory callData) private view returns (bool success, bytes memory result) {
        address verifier = address(this);
        uint256 size;
        assembly ("memory-safe") {
            success := staticcall(gas(), verifier, add(callData, 0x20), mload(callData), 0, 0)
            size := returndatasize()
        }
        result = new bytes(size);
        assembly ("memory-safe") {
            returndatacopy(add(result, 0x20), 0, size)
        }
    }

    function _checkCanonicalQuotient(bytes memory chunks, uint256 zn, bool canonical) private view {
        (bool expectedOk, bytes memory expected) = _callSelf(abi.encodeCall(this.checkedQuotient, (chunks, zn, true)));
        (bool ok, bytes memory actual) = _callSelf(abi.encodeCall(this.checkedQuotient, (chunks, zn, false)));
        require(expectedOk == canonical && ok == expectedOk, "checked quotient status");
        if (ok) {
            require(actual.length == 32 && expected.length == 32, "checked quotient ABI");
            require(abi.decode(actual, (uint256)) == abi.decode(expected, (uint256)), "checked quotient value");
        } else {
            require(actual.length == 0 && expected.length == 0, "checked quotient revert");
        }
    }

    function _checkQuotient(bytes memory ood, uint256 start, uint256 zn) private view {
        _staticResult(address(this), abi.encodeCall(this.checkQuotient, (ood, start, zn)), 0);
    }

    function testFuzzQuotient8(uint192[8] calldata chunks, uint192 zn, bool outer) public view {
        uint256 start = outer ? 70 : 251;
        bytes memory ood = new bytes(24 * (start + 9));
        _put(ood, start - 1, MAX);
        for (uint256 i; i < 8; ++i) {
            _put(ood, start + i, _canonical(chunks[i]));
        }
        _put(ood, start + 8, MAX);
        _checkQuotient(ood, start, _canonical(zn));
    }

    function testFuzzQuotient8RevertParity(bytes32 seed, uint8 position, uint32 excess) public view {
        bytes memory chunks = new bytes(192);
        for (uint256 i; i < 8; ++i) {
            _put(chunks, i, _canonical(uint256(keccak256(abi.encode(seed, i)))));
        }
        uint256 zn = _canonical(uint256(seed));
        _checkCanonicalQuotient(chunks, zn, true);

        uint256 limb = position % 28;
        uint256 bad = P + uint256(excess) % type(uint32).max;
        uint256 shift = (limb % 3) * 64;
        uint256 mask = uint256(type(uint64).max) << shift;
        if (limb < 24) {
            uint256 index = limb / 3;
            uint256 term = _canonical(uint256(keccak256(abi.encode(seed, index))));
            _put(chunks, index, (term & ~mask) | (bad << shift));
        } else if (limb < 27) {
            zn = (zn & ~mask) | (bad << shift);
        } else {
            zn |= 1 << (192 + excess % 64);
        }
        _checkCanonicalQuotient(chunks, zn, false);

        // The internal helper consumes prechecked inputs. Its arithmetic also
        // agrees with the reference for unreduced 64-bit limbs.
        if (limb < 27) _checkQuotient(chunks, 0, zn);
    }

    // The expected verdict comes from the edge index, not from either implementation.
    // All limb combinations cover a borrow entering a limb that is itself on the boundary.
    function testCanonicalFp3Boundaries() public pure {
        uint256[7] memory edges =
            [uint256(0), 1, P - 1, P, P + 1, uint256(type(uint64).max) - 1, uint256(type(uint64).max)];
        for (uint256 i; i < 343; ++i) {
            uint256 value = F.pack(edges[i / 49], edges[(i / 7) % 7], edges[i % 7]);
            bool expected = i / 49 < 3 && (i / 7) % 7 < 3 && i % 7 < 3;
            require(A.isCanonicalFp3(value) == expected, "packed canonicality");
            require(F.isCanonical(value) == expected, "reference canonicality");
        }
        for (uint256 bit = 192; bit < 256; ++bit) {
            require(!A.isCanonicalFp3(1 << bit), "dirty zero");
            require(!A.isCanonicalFp3(MAX | (1 << bit)), "dirty maximum");
        }
        require(!A.isCanonicalFp3(type(uint256).max), "all ones");
        require(!A.isCanonicalFp3(type(uint256).max << 192), "dirty high word");
    }

    function testFuzzCanonicalFp3(uint256 value) public pure {
        require(A.isCanonicalFp3(value) == F.isCanonical(value), "raw word");
        value &= type(uint192).max;
        require(A.isCanonicalFp3(value) == F.isCanonical(value), "three limbs");
    }

    function testQuotient8NoncanonicalBoundaries() public view {
        bytes memory chunks = new bytes(192);
        for (uint256 i; i < 8; ++i) {
            _put(chunks, i, MAX);
        }
        _checkCanonicalQuotient(chunks, MAX, true);
        uint256[3] memory bad = [P, P + 1, uint256(type(uint64).max)];
        for (uint256 limb; limb < 27; ++limb) {
            uint256 shift = (limb % 3) * 64;
            for (uint256 j; j < 3; ++j) {
                uint256 term = (MAX & ~(uint256(type(uint64).max) << shift)) | (bad[j] << shift);
                uint256 zn = limb < 24 ? MAX : term;
                if (limb < 24) _put(chunks, limb / 3, term);
                _checkCanonicalQuotient(chunks, zn, false);
                _checkQuotient(chunks, 0, zn);
            }
            if (limb < 24) _put(chunks, limb / 3, MAX);
        }
        // Every limb was restored, so only the dirty high word can reject below.
        _checkCanonicalQuotient(chunks, MAX, true);
        for (uint256 bit = 192; bit < 256; ++bit) {
            _checkCanonicalQuotient(chunks, MAX | (1 << bit), false);
        }
    }

    function testQuotient8Boundaries() public view {
        bytes memory chunks = new bytes(192);
        _checkQuotient(chunks, 0, MAX);
        for (uint256 i; i < 8; ++i) {
            _put(chunks, i, MAX);
            _checkQuotient(chunks, 0, MAX);
            _put(chunks, i, 0);
        }
        for (uint256 i; i < 8; ++i) {
            _put(chunks, i, MAX);
        }
        _checkQuotient(chunks, 0, 0);
        _checkQuotient(chunks, 0, F.fromBase(1));
        _checkQuotient(chunks, 0, MAX);
    }

    function _evaluate(uint256[119] memory binding, bytes memory ood, uint256 z, uint256 alpha)
        private
        view
        returns (bool)
    {
        bytes memory input = abi.encodeCall(IQuorumWrapAirEval.evaluate, (binding, ood, z, alpha));
        return abi.decode(_staticResult(current, input, 32), (bool));
    }

    // The constant quotient satisfying the identity for the frozen residual sum.
    function _solveQuotient(uint256[119] memory binding, bytes memory ood, uint256 z, uint256 alpha)
        private
        view
        returns (uint256)
    {
        bytes memory input = abi.encodeCall(QuorumWrapAirEvalV050.residualSum, (binding, ood, alpha));
        uint256 sum = abi.decode(_staticResult(frozen, input, 32), (uint256));
        uint256 zn = z;
        for (uint256 i; i < 15; ++i) {
            zn = F.square(zn);
        }
        return F.mul(sum, F.inv(F.sub(zn, F.fromBase(1))));
    }

    function _checkWrap(uint256[119] memory binding, bytes memory ood, uint256 z, uint256 alpha) private view {
        // The evaluator only returns a bool. Use the frozen sum as the expected RHS
        // with a constant quotient, then perturb it by exactly one field unit.
        uint256 q = _solveQuotient(binding, ood, z, alpha);
        _put(ood, 70, q);
        require(_evaluate(binding, ood, z, alpha), "wrap sum mismatch");
        _put(ood, 70, F.add(q, F.fromBase(1)));
        require(!_evaluate(binding, ood, z, alpha), "corrupted quotient accepted");
    }

    function testFuzzWrapAir(bytes32 seed, uint192 point, uint192 alpha) public view {
        uint256[119] memory binding;
        bytes memory ood = new bytes(24 * A.L2_OOD);
        for (uint256 i; i < A.L2_OOD; ++i) {
            if (i < 70 || i >= 78) _put(ood, i, _canonical(uint256(keccak256(abi.encode(seed, i)))));
        }
        for (uint256 i; i < binding.length; ++i) {
            binding[i] = A.wide(_canonical(uint256(keccak256(abi.encode(seed, A.L2_OOD + i)))));
        }
        uint256 z = _canonical(point);
        if ((z & type(uint64).max) == 0) ++z;
        _checkWrap(binding, ood, z, _canonical(alpha));
    }

    function testWrapAirBoundaries() public view {
        uint256[119] memory binding;
        bytes memory ood = new bytes(24 * A.L2_OOD);
        _checkWrap(binding, ood, 1, 0);
        for (uint256 i; i < A.L2_OOD; ++i) {
            if (i < 70 || i >= 78) _put(ood, i, MAX);
        }
        for (uint256 i = 4; i < binding.length; ++i) {
            binding[i] = A.wide(MAX);
        }
        for (uint256 i; i < 4; ++i) {
            binding[i] = A.wide(MAX);
            _checkWrap(binding, ood, MAX, MAX);
            binding[i] = 0;
        }
        for (uint256 i; i < 4; ++i) {
            binding[i] = A.wide(MAX);
        }
        _checkWrap(binding, ood, MAX, 0);
        _checkWrap(binding, ood, MAX, F.fromBase(1));
        _checkWrap(binding, ood, MAX, MAX);
    }

    function testWrapAirInputGuards() public view {
        // Zero gates and alpha make both sides zero. Only the input guards should reject.
        uint256[119] memory binding;
        bytes memory ood = new bytes(24 * A.L2_OOD);
        require(_evaluate(binding, ood, 1, 0), "zero sum");
        require(!_evaluate(binding, ood, 0, 0), "zero z");
        require(!_evaluate(binding, ood, F.fromBase(1), 0), "base z");
        require(!_evaluate(binding, ood, P, 0), "noncanonical z");
        require(!_evaluate(binding, ood, 1, P), "noncanonical alpha");
        require(!_evaluate(binding, new bytes(ood.length - 1), 1, 0), "short openings");

        // The zero quotient makes the RHS zero for every z, so these reach only the z guard.
        uint256[3] memory bad = [P, P + 1, uint256(type(uint64).max)];
        for (uint256 i; i < 9; ++i) {
            uint256 shift = (i / 3) * 64;
            uint256 z = (1 & ~(uint256(type(uint64).max) << shift)) | (bad[i % 3] << shift);
            require(!_evaluate(binding, ood, z, 0), "noncanonical z limb");
        }
        for (uint256 bit = 192; bit < 256; ++bit) {
            require(!_evaluate(binding, ood, 1 | (1 << bit), 0), "dirty z");
        }
        // Widening to 85-bit lanes discards alpha bits from 214 up, leaving zero.
        for (uint256 bit = 214; bit < 256; ++bit) {
            require(!_evaluate(binding, ood, 1, 1 << bit), "dirty alpha");
        }
    }

    // Each rejected alpha is congruent to an accepted one for the same openings.
    // Without the range check, the unreduced encoding would satisfy the identity too.
    function testWrapAirRejectsAliasedAlpha() public view {
        uint256[119] memory binding;
        bytes memory ood = new bytes(24 * A.L2_OOD);
        uint256[3] memory bad = [P, P + 1, uint256(type(uint64).max)];
        for (uint256 i; i < 9; ++i) {
            uint256 shift = (i / 3) * 64;
            uint256 alpha = (bad[i % 3] - P) << shift;
            _put(ood, 70, _solveQuotient(binding, ood, 1, alpha));
            require(_evaluate(binding, ood, 1, alpha), "canonical alpha rejected");
            require(!_evaluate(binding, ood, 1, bad[i % 3] << shift), "aliased alpha accepted");
        }
    }
}
