// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";
import {GoldilocksExt2 as G} from "stark-lib/GoldilocksExt2.sol";
import {Cubic as U} from "stark-lib/Cubic.sol";
import {LeanSphincsL2Key as Key, LeanSphincsL2AirEval} from "./LeanSphincsL2AirEval.sol";

/// Transparent C16, Keccak suffix 0x01. The public roster must sign unanimously.
contract LeanSphincsL2Verifier {
    error InvalidEvaluator();
    bytes32 public constant PROGRAM_ID = keccak256("glaux.leansphincs.stark.l2.v1");
    bytes32 private constant AIR_HASH = 0xfdfdf75ca00062aecf03c15dfae500235a4d4c18ae69f757829ecb14bb8f8850;
    address public immutable AIR;
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant ROOT8 = 18446744069397807105;
    uint256 private constant DOMAIN = 1 << 22;
    uint256 private constant OOD = 192;
    uint256 private constant FRI = OOD + 277 * 24;
    uint256 private constant FINAL = FRI + 3 * 48;
    uint256 private constant NONCE = FINAL + 16 * 24;
    uint256 private constant HEADER = NONCE + 8;

    constructor(address evaluator) {
        if (evaluator.codehash != AIR_HASH) revert InvalidEvaluator();
        AIR = evaluator;
    }

    struct Replay {
        uint256 gamma;
        uint256 beta;
        uint256 publicEval;
        uint256 alpha;
        uint256 z;
        uint256 rho;
        uint256 linear;
        uint256[3] folds;
        uint256[] draws;
    }

    function verifyProof(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        returns (bool)
    {
        if (AIR.codehash != AIR_HASH || proof.length < 131) return false;
        uint256 count = uint8(proof[34]);
        uint256 end = 131 + count * 40;
        if (
            count == 0 || count > 16 || proof.length < end + 32 + HEADER || bytes2(proof[:2]) != 0x0201
                || bytes32(proof[2:34]) != PROGRAM_ID || bytes32(proof[35:67]) != rosterRoot
                || bytes32(proof[67:99]) != actionDigest || uint256(bytes32(proof[99:131])) != policy
                || uint192(policy) != count
                || keccak256(abi.encodePacked("glaux.leansphincs.roster.v1", uint8(2), uint8(count), proof[131:end]))
                    != rosterRoot
        ) return false;
        bytes memory words = _statement(proof, count, end);
        if (words.length == 0) return false;
        bytes calldata p = proof[end + 32:];
        if (
            keccak256(p[:48]) != keccak256(Key.FIXED) || !Merkle.canonical(p[OOD:FRI])
                || !Merkle.canonical(p[FINAL:NONCE])
        ) return false;
        Replay memory r;
        if (!_transcript(p, keccak256(proof[:end + 32]), words, r) || !_verifyFri(p, r)) return false;
        return LeanSphincsL2AirEval(AIR).evaluate(p[OOD:FRI], r.z, r.gamma, r.beta, r.publicEval, r.alpha);
    }

    // Reconstruct BatchStatement::encode and the 224 public field elements.
    function _statement(bytes calldata proof, uint256 count, uint256 end) private pure returns (bytes memory words) {
        bytes memory message = abi.encodePacked(proof[99:107], proof[67:99]);
        bytes memory encoded = abi.encodePacked("glaux.lean_sphincs.scheme2.batch.v1", hex"0201", uint64(count));
        words = new bytes(224 * 8);
        bytes32 prev;
        uint64 tail;
        for (uint256 i; i < count; ++i) {
            uint256 at = 131 + i * 40;
            bytes32 hi = bytes32(proof[at:at + 32]);
            uint64 lo = uint64(bytes8(proof[at + 32:at + 40]));
            if (i != 0 && (prev > hi || (prev == hi && tail >= lo))) return new bytes(0);
            prev = hi;
            tail = lo;
            encoded = abi.encodePacked(encoded, keccak256(abi.encodePacked(hi, lo, message)));
            _pack40(words, i * 112, abi.encodePacked(hi, lo));
            _pack40(words, i * 112 + 56, message);
        }
        if (bytes32(proof[end:end + 32]) != keccak256(encoded)) return new bytes(0);
        assembly ("memory-safe") {
            let dst := add(add(words, 32), mul(count, 112))
            let src := sub(dst, 112)
            for {} lt(dst, add(words, 1824)) { dst := add(dst, 112) } { mcopy(dst, src, 112) }
        }
    }

    function _pack40(bytes memory words, uint256 at, bytes memory data) private pure {
        // Write the low eight bytes of each store and preserve the preceding bytes.
        assembly ("memory-safe") {
            let dst := add(add(words, 8), at)
            let src := add(data, 32)
            let keep := not(0xffffffffffffffff)
            for { let end := add(src, 36) } lt(src, end) { src := add(src, 6) } {
                mstore(dst, or(and(mload(dst), keep), shr(208, mload(src))))
                dst := add(dst, 8)
            }
            mstore(dst, or(and(mload(dst), keep), shr(224, mload(src))))
        }
    }

    function _transcript(bytes calldata p, bytes32 publicInputsHash, bytes memory words, Replay memory r)
        private
        pure
        returns (bool)
    {
        K384.State memory state = K384.prefix(Key.PREFIX);
        K384.absorb(state, abi.encodePacked(publicInputsHash));
        K384.absorbFpSlice(state, words);
        K384.absorbCalldata(state, K384.ABSORB, p[48:96]);
        r.gamma = K384.squeezeFp3(state);
        r.beta = K384.squeezeFp3(state);
        for (uint256 i; i < words.length; i += 8) {
            uint256 k;
            assembly ("memory-safe") { k := and(mload(add(add(words, 8), i)), 0xffffffffffffffff) }
            r.publicEval = U.add(F.mul(r.publicEval, r.beta), F.fromBase(k));
        }
        K384.absorbCalldata(state, K384.ABSORB, p[96:144]);
        r.alpha = K384.squeezeFp3(state);
        K384.absorbCalldata(state, K384.ABSORB, p[144:OOD]);
        do {
            r.z = K384.squeezeFp3(state);
        } while (uint64(r.z) == 0);
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, p[OOD:FRI]);
        r.rho = K384.squeezeFp3(state);
        r.linear = K384.squeezeFp3(state);
        for (uint256 i; i < 3; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, p[FRI + 48 * i:FRI + 48 * (i + 1)]);
            r.folds[i] = K384.squeezeFp3(state);
        }
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, p[FINAL:NONCE]);
        if (!K384.validNonce(state, uint64(bytes8(p[NONCE:HEADER])), 29)) return false;
        K384.absorbCalldata(state, K384.ABSORB, p[NONCE:HEADER]);
        r.draws = new uint256[](17);
        for (uint256 i; i < 17;) {
            uint256 id = K384.query(state, 22);
            uint256 j;
            while (j < i && r.draws[j] != id) ++j;
            if (j == i) r.draws[i++] = id;
        }
        return true;
    }

    function _trace(uint256 id) private pure returns (uint256) {
        return ((id & 511) << 13) | (id >> 9);
    }

    function _authenticate(bytes calldata p, uint256[] memory draws, Merkle.Level[7] memory levels)
        private
        pure
        returns (bool)
    {
        uint256[] memory ids = new uint256[](17);
        for (uint256 i; i < 17; ++i) {
            ids[i] = _trace(draws[i]);
        }
        uint256[7] memory widths = [uint256(1416), 448, 168, 168, 192, 192, 192];
        uint256[7] memory roots = [uint256(48), 0, 96, 144, FRI, FRI + 48, FRI + 96];
        uint256 at = HEADER;
        uint256 size = DOMAIN;
        for (uint256 i; i < 7; ++i) {
            if (i >= 4) size >>= 3;
            if (i > 0 && i < 4) levels[i] = Merkle.Level(levels[0].ids, levels[0].count, at, size, widths[i]);
            else levels[i] = Merkle.positions(i == 0 ? ids : draws, size, widths[i], at);
            at = Merkle.read(p, levels[i], roots[i]);
            if (at == 0) return false;
        }
        return at == p.length;
    }

    struct Deep {
        uint256[277] weights;
        uint256 current;
        uint256 shifted;
        uint256 hz;
        bytes next;
    }

    function _load(bytes calldata p, uint256 at) private pure returns (uint256 v) {
        assembly ("memory-safe") { v := shr(64, calldataload(add(p.offset, at))) }
    }

    function _prepare(bytes calldata p, Replay memory r) private pure returns (Deep memory d) {
        d.hz = U.mulBase(r.z, Key.TRACE);
        d.next = Key.NEXT;
        uint256 w = 1 << 128;
        for (uint256 i; i < 277; ++i) {
            d.weights[i] = w;
            uint256 t = F.mul(w, _load(p, OOD + i * 24));
            if (i < 247) d.current = U.add(d.current, t);
            else d.shifted = U.add(d.shifted, t);
            w = F.mul(w, r.rho);
        }
    }

    // Dot product of a base-field leaf with packed cubic powers of rho.
    // Even 177 unreduced 64 by 64 bit products fit in each accumulator.
    function _dot(bytes calldata p, uint256 at, uint256 n, uint256[277] memory weights, uint256 first)
        private
        pure
        returns (uint256 value)
    {
        assembly ("memory-safe") {
            let a := 0
            let b := 0
            let c := 0
            let ptr := add(weights, shl(5, first))
            let src := add(p.offset, at)
            for { let end := add(src, shl(3, n)) } lt(src, end) { src := add(src, 8) } {
                let x := shr(192, calldataload(src))
                let w := mload(ptr)
                a := add(a, mul(x, shr(128, w)))
                b := add(b, mul(x, and(shr(64, w), 0xffffffffffffffff)))
                c := add(c, mul(x, and(w, 0xffffffffffffffff)))
                ptr := add(ptr, 32)
            }
            value := or(shl(128, mod(a, P)), or(shl(64, mod(b, P)), mod(c, P)))
        }
    }

    function _rows(bytes calldata p, Merkle.Level[7] memory levels, Deep memory d, uint256 id)
        private
        pure
        returns (uint256 a, uint256 h)
    {
        uint256 main = Merkle.offset(levels[0], id);
        uint256 aux = Merkle.offset(levels[2], id);
        a = U.add(_dot(p, main, 177, d.weights, 0), _dot(p, Merkle.offset(levels[1], id), 56, d.weights, 177));
        uint256 q = Merkle.offset(levels[3], id);
        for (uint256 i; i < 7; ++i) {
            a = U.add(a, F.mul(d.weights[233 + i], _load(p, aux + 24 * i)));
            a = U.add(a, F.mul(d.weights[240 + i], _load(p, q + 24 * i)));
        }
        for (uint256 i; i < 30; ++i) {
            uint256 col = uint8(d.next[i]);
            uint256 v = col < 177 ? F.fromBase(_load(p, main + 8 * col) >> 128) : _load(p, aux + 24 * (col - 233));
            h = U.add(h, F.mul(d.weights[247 + i], v));
        }
    }

    function _pow(uint256 g, uint256 e) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := 1
            for {} e { e := shr(1, e) } {
                if and(e, 1) { v := mulmod(v, g, P) }
                g := mulmod(g, g, P)
            }
        }
    }

    // Inverse radix-8 DFT followed by evaluation at beta / x_base.
    function _fold(uint256[8] memory group, uint256 ratio) private pure returns (uint256 value) {
        for (uint256 stride = 4; stride > 0; stride >>= 1) {
            for (uint256 i; i < 8; i += 2 * stride) {
                for (uint256 j; j < stride; ++j) {
                    uint256 a = group[i + j];
                    uint256 b = group[i + j + stride];
                    group[i + j] = U.add(a, b);
                    group[i + j + stride] = U.mulBase(U.sub(a, b), _pow(ROOT8, 8 - j * (4 / stride)));
                }
            }
        }
        // Decimation in frequency leaves the coefficients in bit-reversed order.
        for (uint256 i = 8; i > 0;) {
            --i;
            uint256 rev = ((i & 1) << 2) | (i & 2) | (i >> 2);
            value = U.add(F.mul(value, ratio), group[rev]);
        }
        return U.mulBase(value, P - (P - 1) / 8);
    }

    function _fri(
        bytes calldata p,
        Merkle.Level[7] memory levels,
        Replay memory r,
        uint256 id,
        uint256 x,
        uint256 expected
    ) private pure returns (bool) {
        uint256 size = DOMAIN;
        uint256[8] memory group;
        for (uint256 k; k < 3; ++k) {
            size >>= 3;
            uint256 at = Merkle.offset(levels[4 + k], id);
            for (uint256 j; j < 8; ++j) {
                group[j] = _load(p, at + j * 24);
            }
            uint256 digit = (id / size) & 7;
            if (group[digit] != expected) return false;
            uint256 inv = mulmod(G.inverse(uint64(x)), _pow(ROOT8, digit), P);
            expected = _fold(group, U.mulBase(r.folds[k], inv));
            x = _pow(x, 8);
        }
        uint256 y;
        for (uint256 i = 16; i > 0;) {
            y = U.add(U.mulBase(y, x), _load(p, FINAL + 24 * (--i)));
        }
        return y == expected;
    }

    function _verifyFri(bytes calldata p, Replay memory r) private pure returns (bool) {
        Merkle.Level[7] memory levels;
        if (!_authenticate(p, r.draws, levels)) return false;
        Deep memory d = _prepare(p, r);
        for (uint256 i; i < 17; ++i) {
            uint256 id = r.draws[i];
            uint256 x = mulmod(7, _pow(Key.LDE, id), P);
            (uint256 a, uint256 h) = _rows(p, levels, d, _trace(id));
            uint256 base = F.fromBase(x);
            a = F.mul(U.sub(a, d.current), F.inv(U.sub(base, r.z)));
            h = F.mul(U.sub(h, d.shifted), F.inv(U.sub(base, d.hz)));
            uint256 expected = F.mul(U.add(a, h), U.add(base, r.linear));
            if (!_fri(p, levels, r, id, x, expected)) return false;
        }
        return true;
    }
}
