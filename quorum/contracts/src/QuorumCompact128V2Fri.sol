// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumFp4Field as F} from "./QuorumFp4Field.sol";
import {QuorumFp4Precomputed as C} from "./generated/QuorumFp4Precomputed.sol";
import {QuorumFp4SaltedFri as Common} from "./QuorumFp4SaltedFri.sol";
import {QuorumCompact128V2Precomputed as V} from "./generated/QuorumCompact128V2Precomputed.sol";

library QuorumCompact128V2Fri {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant LOW192 = (uint256(1) << 192) - 1;
    uint256 private constant INV4 = 13835058052060938241;

    function authenticate(bytes calldata p, Common.Challenges memory c, Merkle.Level[5] memory levels)
        internal
        pure
        returns (bool)
    {
        uint256 at = V.HEADER_BYTES;
        uint256 size = uint256(1) << c.bits;
        for (uint256 j; j < 5; ++j) {
            if (j >= 2) size >>= j == 4 ? 2 : 3;
            if (j == 1) levels[j] = Merkle.Level(levels[0].ids, levels[0].count, at, size, 288);
            else levels[j] = Common.positions(c.draws, size, j == 0 ? 680 : j == 4 ? 128 : 256, at, j == 0);
            at = read(p, levels[j], j, j < 2 ? j * 40 : V.FRI_START + 40 * (j - 2));
            if (at == 0) return false;
        }
        return at == p.length;
    }

    function prepare(bytes calldata p, Common.Challenges memory c) private pure returns (Common.Deep memory d) {
        uint256[119] memory powers = d.powers;
        uint256 dst;
        assembly ("memory-safe") { dst := powers }
        (d.current, d.shifted) = F.prepare(p, V.OOD_START, 93, 119, c.rho, dst);
        unchecked {
            uint256[476] memory limbs = d.limbs;
            assembly ("memory-safe") {
                for { let end := add(powers, 3808) } lt(powers, end) { powers := add(powers, 32) } {
                    let power := mload(powers)
                    mstore(limbs, shr(192, power))
                    mstore(add(limbs, 32), and(shr(128, power), MASK))
                    mstore(add(limbs, 64), and(shr(64, power), MASK))
                    mstore(add(limbs, 96), and(power, MASK))
                    limbs := add(limbs, 128)
                }
            }
            d.hz = F.scale(c.z, C.ROOT_15);
            d.roots[0] = 1;
            for (uint256 i = 1; i < 8; ++i) {
                d.roots[i] = mulmod(d.roots[i - 1], V.ROOT_3, P);
            }
        }
    }

    // Inverse DFT on 1, omega4, -1, -omega4. Normalize once after Horner.
    function fold4(bytes calldata p, uint256 at, uint256 ratio) internal pure returns (uint256) {
        assembly ("memory-safe") { at := add(p.offset, at) }
        return _fold4Ptr(at, ratio);
    }

    function _fold4Ptr(uint256 at, uint256 ratio) private pure returns (uint256 acc) {
        assembly ("memory-safe") {
            // omega4^-1 = -2^48. Biases avoid unsigned wrap for any 64-bit limb and vanish mod P.
            function lane(dst, src) {
                let a := shr(192, calldataload(src))
                let b := shr(192, calldataload(add(src, 32)))
                let c := shr(192, calldataload(add(src, 64)))
                let d := shr(192, calldataload(add(src, 96)))
                let u := add(a, c)
                let v := add(b, d)
                mstore(dst, add(u, v))
                mstore(add(dst, 256), sub(add(shl(2, P), u), v))
                let k := sub(add(shl(50, P), a), c)
                let l := shl(48, b)
                let h := shl(48, d)
                mstore(add(dst, 128), sub(add(k, h), l))
                mstore(add(dst, 384), sub(add(k, l), h))
            }
            function horner(ptr, z) -> result {
                let x := shr(192, z)
                let y := and(shr(128, z), MASK)
                let u := and(shr(64, z), MASK)
                let v := and(z, MASK)
                let i := add(ptr, 384)
                let a := mload(i)
                let b := mload(add(i, 32))
                let c := mload(add(i, 64))
                let d := mload(add(i, 96))
                for {} gt(i, ptr) {} {
                    i := sub(i, 128)
                    let aa := mod(add(mload(i), add(mul(a, x), mul(7, add(add(mul(b, v), mul(c, u)), mul(d, y))))), P)
                    let bb :=
                        mod(
                            add(mload(add(i, 32)), add(add(mul(a, y), mul(b, x)), mul(7, add(mul(c, v), mul(d, u))))),
                            P
                        )
                    let cc :=
                        mod(
                            add(mload(add(i, 64)), add(add(mul(a, u), mul(b, y)), add(mul(c, x), mul(7, mul(d, v))))),
                            P
                        )
                    d := mod(add(mload(add(i, 96)), add(add(mul(a, v), mul(b, u)), add(mul(c, y), mul(d, x)))), P)
                    a := aa
                    b := bb
                    c := cc
                }
                result := or(
                    or(shl(192, mulmod(a, INV4, P)), shl(128, mulmod(b, INV4, P))),
                    or(shl(64, mulmod(c, INV4, P)), mulmod(d, INV4, P))
                )
            }
            let scratch := mload(64)
            lane(scratch, at)
            lane(add(scratch, 32), add(at, 8))
            lane(add(scratch, 64), add(at, 16))
            lane(add(scratch, 96), add(at, 24))
            acc := horner(scratch, ratio)
        }
    }

    struct Point {
        uint256 x;
        uint256 inv;
        uint256 value;
    }

    struct Batch {
        uint256[] x;
        uint256[] invX;
        uint256[] uv;
        uint256[] y0;
        uint256[] y1;
        uint256[] invN;
        uint256 negZ;
        uint256 negHz;
        uint256 etaLinear;
    }

    function advance(uint256 x, bool four) private pure returns (uint256) {
        x = mulmod(x, x, P);
        x = mulmod(x, x, P);
        return four ? x : mulmod(x, x, P);
    }

    function round(
        bytes calldata p,
        Point memory point,
        Merkle.Level memory level,
        uint256 id,
        uint256 beta,
        uint256[8] memory roots
    ) internal pure returns (bool) {
        bool four = level.width == 128;
        uint256 at = level.start + Common.index(level, id, false) * level.width;
        uint256 lane = (id / level.size) & (four ? 3 : 7);
        // Authentication already bounded the entire row and checked every limb.
        if (F.load(p, at + 32 * lane) != point.value) return false;
        uint256 ratio = F.scale(beta, mulmod(point.inv, roots[four ? 2 * lane : lane], P));
        if (four) {
            point.value = fold4(p, at, ratio);
        } else {
            // Common.fold takes an absolute calldata pointer.
            assembly ("memory-safe") { at := add(p.offset, at) }
            point.value = Common.fold(at, ratio);
        }
        point.x = advance(point.x, four);
        point.inv = advance(point.inv, four);
        return true;
    }

    function _prepQueries(Common.Challenges memory c, Common.Deep memory d) private pure returns (Batch memory b) {
        uint256 n = c.draws.length;
        b.x = new uint256[]((n + 3) & ~uint256(3));
        b.invX = new uint256[](n);
        b.uv = new uint256[](n);
        b.y0 = new uint256[](n);
        b.y1 = new uint256[](n);
        b.invN = new uint256[](n);
        b.negZ = F.neg(c.z);
        b.negHz = F.neg(d.hz);
        b.etaLinear = F.mul(c.eta, c.linear);
        if (n == 0) return b;
        _computeX(c.draws, b.x);
        _computeUv(F.add(c.z, d.hz), F.mul(c.z, d.hz), b, n);
        _batchInvert(b.x, b.invX, b.invN, n);
    }

    // 4-bit fixed-base tables for V.ROOT_26 (order 2^26), folding coset shift 7 into the top 2-bit table.
    function _computeX(uint256[] memory draws, uint256[] memory xOut) private pure {
        uint256 root26 = V.ROOT_26;
        assembly ("memory-safe") {
            let tbl := mload(64)
            let base := root26
            let dst := tbl
            for { let j := 0 } lt(j, 6) { j := add(j, 1) } {
                let acc := 1
                mstore(dst, 1)
                for { let k := 1 } lt(k, 16) { k := add(k, 1) } {
                    acc := mulmod(acc, base, P)
                    mstore(add(dst, shl(5, k)), acc)
                }
                base := mulmod(acc, base, P)
                dst := add(dst, 512)
            }
            mstore(dst, 7)
            let acc := mulmod(7, base, P)
            mstore(add(dst, 32), acc)
            acc := mulmod(acc, base, P)
            mstore(add(dst, 64), acc)
            mstore(add(dst, 96), mulmod(acc, base, P))

            let len := mload(draws)
            let dPtr := add(draws, 32)
            let xPtr := add(xOut, 32)
            let dEnd := add(dPtr, shl(5, len))
            for {} lt(dPtr, dEnd) {
                dPtr := add(dPtr, 32)
                xPtr := add(xPtr, 32)
            } {
                let e := mload(dPtr)
                let r := mload(add(dst, shl(5, and(shr(24, e), 3))))
                r := mulmod(r, mload(add(tbl, shl(5, and(e, 15)))), P)
                r := mulmod(r, mload(add(add(tbl, 512), shl(5, and(shr(4, e), 15)))), P)
                r := mulmod(r, mload(add(add(tbl, 1024), shl(5, and(shr(8, e), 15)))), P)
                r := mulmod(r, mload(add(add(tbl, 1536), shl(5, and(shr(12, e), 15)))), P)
                r := mulmod(r, mload(add(add(tbl, 2048), shl(5, and(shr(16, e), 15)))), P)
                r := mulmod(r, mload(add(add(tbl, 2560), shl(5, and(shr(20, e), 15)))), P)
                mstore(xPtr, r)
            }
        }
    }

    // uv = (x - z)(x - hz) = x^2 - (z + hz) x + z * hz, plus its Fp4 -> Fp2 norm components and Fp norm.
    function _computeUv(uint256 zPlusHz, uint256 zTimesHz, Batch memory b, uint256 n) private pure {
        assembly ("memory-safe") {
            function one(x, s, m) -> uv, y0, y1, nm {
                let a0 := addmod(addmod(mulmod(x, x, P), shr(192, m), P), sub(P, mulmod(shr(192, s), x, P)), P)
                let a1 := addmod(and(shr(128, m), MASK), sub(P, mulmod(and(shr(128, s), MASK), x, P)), P)
                let a2 := addmod(and(shr(64, m), MASK), sub(P, mulmod(and(shr(64, s), MASK), x, P)), P)
                let a3 := addmod(and(m, MASK), sub(P, mulmod(and(s, MASK), x, P)), P)
                uv := or(or(shl(192, a0), shl(128, a1)), or(shl(64, a2), a3))
                y0 := addmod(mod(add(mul(a0, a0), mul(7, mul(a2, a2))), P), sub(P, mulmod(mul(a1, a3), 14, P)), P)
                y1 := addmod(mod(shl(1, mul(a0, a2)), P), sub(P, mod(add(mul(a1, a1), mul(7, mul(a3, a3))), P)), P)
                nm := addmod(mulmod(y0, y0, P), sub(P, mulmod(7, mulmod(y1, y1, P), P)), P)
            }
            for {
                let off := 32
                let end := add(32, shl(5, n))
            } lt(off, end) { off := add(off, 32) } {
                let uv, y0, y1, nm := one(mload(add(mload(b), off)), zPlusHz, zTimesHz)
                mstore(add(mload(add(b, 64)), off), uv)
                mstore(add(mload(add(b, 96)), off), y0)
                mstore(add(mload(add(b, 128)), off), y1)
                mstore(add(mload(add(b, 160)), off), nm)
            }
        }
    }

    // Montgomery batch inversion across all n query points x[i] and all n norms invN[i] in one fpInv call.
    function _batchInvert(uint256[] memory xArr, uint256[] memory invX, uint256[] memory invN, uint256 n) private pure {
        uint256 acc;
        uint256 pref;
        assembly ("memory-safe") {
            pref := mload(64)
            mstore(64, add(pref, shl(6, n)))
            acc := 1
            let bytesLen := shl(5, n)
            let p := pref
            for { let off := 32 } iszero(gt(off, bytesLen)) { off := add(off, 32) } {
                mstore(p, acc)
                acc := mulmod(acc, mload(add(xArr, off)), P)
                p := add(p, 32)
            }
            for { let off := 32 } iszero(gt(off, bytesLen)) { off := add(off, 32) } {
                mstore(p, acc)
                acc := mulmod(acc, mload(add(invN, off)), P)
                p := add(p, 32)
            }
        }
        if (acc == 0) {
            assembly ("memory-safe") { mstore(64, pref) }
            unchecked {
                for (uint256 i; i < n; ++i) {
                    (, invX[i]) = F.fpInv(xArr[i]);
                    (, invN[i]) = F.fpInv(invN[i]);
                }
            }
            return;
        }
        (, uint256 invAcc) = F.fpInv(acc);
        assembly ("memory-safe") {
            let p := add(pref, shl(6, n))
            for { let off := shl(5, n) } off { off := sub(off, 32) } {
                p := sub(p, 32)
                let slot := add(invN, off)
                let v := mload(slot)
                mstore(slot, mulmod(invAcc, mload(p), P))
                invAcc := mulmod(invAcc, v, P)
            }
            for { let off := shl(5, n) } off { off := sub(off, 32) } {
                p := sub(p, 32)
                let v := mload(add(xArr, off))
                mstore(add(invX, off), mulmod(invAcc, mload(p), P))
                invAcc := mulmod(invAcc, v, P)
            }
            mstore(64, pref)
        }
    }

    // Base columns 0..84 (scalar products) + 8 joint Fp4 columns (85..92) fused into one
    // reduction (< 261 * 2^128 < 2^137), plus 26 shifted base columns (93..118).
    function _dotsAndJoint(bytes calldata p, uint256 main, uint256 joint, uint256[476] memory limbs)
        private
        pure
        returns (uint256 a, uint256 h)
    {
        assembly ("memory-safe") {
            function dotBase(src, w) -> u, v, r, t {
                for { let end := add(w, 10752) } lt(w, end) {
                    w := add(w, 512)
                    src := add(src, 32)
                } {
                    let word := calldataload(src)
                    let k := shr(192, word)
                    u := add(u, mul(k, mload(w)))
                    v := add(v, mul(k, mload(add(w, 32))))
                    r := add(r, mul(k, mload(add(w, 64))))
                    t := add(t, mul(k, mload(add(w, 96))))
                    word := shl(64, word)
                    k := shr(192, word)
                    u := add(u, mul(k, mload(add(w, 128))))
                    v := add(v, mul(k, mload(add(w, 160))))
                    r := add(r, mul(k, mload(add(w, 192))))
                    t := add(t, mul(k, mload(add(w, 224))))
                    word := shl(64, word)
                    k := shr(192, word)
                    u := add(u, mul(k, mload(add(w, 256))))
                    v := add(v, mul(k, mload(add(w, 288))))
                    r := add(r, mul(k, mload(add(w, 320))))
                    t := add(t, mul(k, mload(add(w, 352))))
                    k := shr(192, shl(64, word))
                    u := add(u, mul(k, mload(add(w, 384))))
                    v := add(v, mul(k, mload(add(w, 416))))
                    r := add(r, mul(k, mload(add(w, 448))))
                    t := add(t, mul(k, mload(add(w, 480))))
                }
                let k := shr(192, calldataload(src))
                u := add(u, mul(k, mload(w)))
                v := add(v, mul(k, mload(add(w, 32))))
                r := add(r, mul(k, mload(add(w, 64))))
                t := add(t, mul(k, mload(add(w, 96))))
            }
            function dotJ(jPtr, w) -> u, v, r, t {
                for { let jEnd := add(jPtr, 256) } lt(jPtr, jEnd) {
                    jPtr := add(jPtr, 32)
                    w := add(w, 128)
                } {
                    let b3 := calldataload(jPtr)
                    let b0 := shr(192, b3)
                    let b1 := and(shr(128, b3), MASK)
                    let b2 := and(shr(64, b3), MASK)
                    b3 := and(b3, MASK)
                    let m := mul(mload(add(w, 32)), b3)
                    m := add(m, mul(mload(add(w, 64)), b2))
                    m := add(m, mul(mload(add(w, 96)), b1))
                    u := add(u, add(mul(mload(w), b0), mul(7, m)))
                    m := mul(mload(add(w, 64)), b3)
                    m := add(m, mul(mload(add(w, 96)), b2))
                    v := add(v, add(add(mul(mload(w), b1), mul(mload(add(w, 32)), b0)), mul(7, m)))
                    m := add(mul(mload(w), b2), mul(mload(add(w, 32)), b1))
                    m := add(m, mul(mload(add(w, 64)), b0))
                    r := add(r, add(m, mul(7, mul(mload(add(w, 96)), b3))))
                    m := add(mul(mload(w), b3), mul(mload(add(w, 32)), b2))
                    m := add(m, mul(mload(add(w, 64)), b1))
                    t := add(t, add(m, mul(mload(add(w, 96)), b0)))
                }
            }
            function dotA(src, jPtr, w) -> value {
                let u, v, r, t := dotBase(src, w)
                let ju, jv, jr, jt := dotJ(jPtr, add(w, 10880))
                u := mod(add(u, ju), P)
                v := mod(add(v, jv), P)
                r := mod(add(r, jr), P)
                t := mod(add(t, jt), P)
                value := or(or(shl(192, u), shl(128, v)), or(shl(64, r), t))
            }
            function dotH(src, w) -> value {
                let u := 0
                let v := 0
                let r := 0
                let t := 0
                // codegen asserts NEXT_COLS = 0..11, 71..84. Jump over
                // the 59 intervening columns after the third group of four.
                let gap := add(w, 1536)
                for { let end := add(w, 3072) } lt(w, end) {
                    w := add(w, 512)
                    src := add(src, 32)
                } {
                    if eq(w, gap) { src := add(src, 472) }
                    let word := calldataload(src)
                    let k := shr(192, word)
                    u := add(u, mul(k, mload(w)))
                    v := add(v, mul(k, mload(add(w, 32))))
                    r := add(r, mul(k, mload(add(w, 64))))
                    t := add(t, mul(k, mload(add(w, 96))))
                    word := shl(64, word)
                    k := shr(192, word)
                    u := add(u, mul(k, mload(add(w, 128))))
                    v := add(v, mul(k, mload(add(w, 160))))
                    r := add(r, mul(k, mload(add(w, 192))))
                    t := add(t, mul(k, mload(add(w, 224))))
                    word := shl(64, word)
                    k := shr(192, word)
                    u := add(u, mul(k, mload(add(w, 256))))
                    v := add(v, mul(k, mload(add(w, 288))))
                    r := add(r, mul(k, mload(add(w, 320))))
                    t := add(t, mul(k, mload(add(w, 352))))
                    k := shr(192, shl(64, word))
                    u := add(u, mul(k, mload(add(w, 384))))
                    v := add(v, mul(k, mload(add(w, 416))))
                    r := add(r, mul(k, mload(add(w, 448))))
                    t := add(t, mul(k, mload(add(w, 480))))
                }
                {
                    let word := calldataload(src)
                    let k := shr(192, word)
                    u := add(u, mul(k, mload(w)))
                    v := add(v, mul(k, mload(add(w, 32))))
                    r := add(r, mul(k, mload(add(w, 64))))
                    t := add(t, mul(k, mload(add(w, 96))))
                    k := shr(192, shl(64, word))
                    u := add(u, mul(k, mload(add(w, 128))))
                    v := add(v, mul(k, mload(add(w, 160))))
                    r := add(r, mul(k, mload(add(w, 192))))
                    t := add(t, mul(k, mload(add(w, 224))))
                }
                value := or(or(shl(192, mod(u, P)), shl(128, mod(v, P))), or(shl(64, mod(r, P)), mod(t, P)))
            }
            main := add(p.offset, main)
            a := dotA(main, add(p.offset, joint), limbs)
            h := dotH(main, add(limbs, 11904))
        }
    }

    function _uvInv(uint256 uv, uint256 y0, uint256 y1, uint256 s) private pure returns (uint256 r) {
        assembly ("memory-safe") {
            let a0 := shr(192, uv)
            let a1 := and(shr(128, uv), MASK)
            let a2 := and(shr(64, uv), MASK)
            let a3 := and(uv, MASK)
            let z1 := mod(sub(P, y1), P)
            let t := mod(add(mul(a0, y0), mul(7, mul(a2, z1))), P)
            r := shl(192, mulmod(t, s, P))
            t := mod(add(mul(a1, y0), mul(7, mul(a3, z1))), P)
            r := or(r, shl(128, mulmod(sub(P, t), s, P)))
            t := mod(add(mul(a0, z1), mul(a2, y0)), P)
            r := or(r, shl(64, mulmod(t, s, P)))
            t := mod(add(mul(a1, z1), mul(a3, y0)), P)
            r := or(r, mulmod(sub(P, t), s, P))
        }
    }

    function _deepFast(
        bytes calldata p,
        Common.Challenges memory c,
        Common.Deep memory d,
        Merkle.Level[5] memory levels,
        Batch memory b,
        uint256 q
    ) private pure returns (uint256) {
        uint256 joint;
        uint256 a;
        uint256 h;
        unchecked {
            uint256 idx = Common.index(levels[0], c.draws[q], true);
            joint = levels[1].start + 288 * idx;
            (a, h) = _dotsAndJoint(p, levels[0].start + 680 * idx, joint, d.limbs);
        }
        unchecked {
            uint256 x = b.x[q];
            a = F.mul(F.sub(a, d.current), (addmod(x, b.negHz >> 192, P) << 192) | (b.negHz & LOW192));
            h = F.mul(F.sub(h, d.shifted), (addmod(x, b.negZ >> 192, P) << 192) | (b.negZ & LOW192));
            uint256 invN = b.invN[q];
            require(invN != 0);
            a = F.add(a, h);
            h = _uvInv(b.uv[q], b.y0[q], b.y1[q], invN);
            h = F.mul(F.add(F.scale(c.eta, x), b.etaLinear), h);
            h = F.mul(h, a);
            return F.add(F.load(p, joint + 256), h);
        }
    }

    function _friRounds(
        bytes calldata p,
        Common.Challenges memory c,
        Common.Deep memory d,
        Merkle.Level[5] memory levels,
        uint256 id,
        Point memory pt
    ) private pure returns (bool) {
        unchecked {
            uint256 x = pt.x;
            uint256 inv = pt.inv;
            uint256 v = pt.value;
            // Round 0: radix-8 (width = 256, size = 1 << (bits - 3)).
            {
                uint256 at = levels[2].start + (Common.index(levels[2], id, false) << 8);
                uint256 lane = (id >> (c.bits - 3)) & 7;
                if (F.load(p, at + (lane << 5)) != v) return false;
                assembly ("memory-safe") { at := add(p.offset, at) }
                lane = F.scale(c.beta[0], mulmod(inv, d.roots[lane], P));
                v = Common.fold(at, lane);
                assembly ("memory-safe") {
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    inv := mulmod(inv, inv, P)
                    inv := mulmod(inv, inv, P)
                    inv := mulmod(inv, inv, P)
                }
            }
            // Round 1: radix-8 (width = 256, size = 1 << (bits - 6)).
            {
                uint256 at = levels[3].start + (Common.index(levels[3], id, false) << 8);
                uint256 lane = (id >> (c.bits - 6)) & 7;
                if (F.load(p, at + (lane << 5)) != v) return false;
                assembly ("memory-safe") { at := add(p.offset, at) }
                lane = F.scale(c.beta[1], mulmod(inv, d.roots[lane], P));
                v = Common.fold(at, lane);
                assembly ("memory-safe") {
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    inv := mulmod(inv, inv, P)
                    inv := mulmod(inv, inv, P)
                    inv := mulmod(inv, inv, P)
                }
            }
            // Round 2: radix-4 (width = 128, size = 1 << (bits - 8)). inv is unused afterward.
            {
                uint256 at = levels[4].start + (Common.index(levels[4], id, false) << 7);
                uint256 lane = (id >> (c.bits - 8)) & 3;
                if (F.load(p, at + (lane << 5)) != v) return false;
                assembly ("memory-safe") { at := add(p.offset, at) }
                lane = F.scale(c.beta[2], mulmod(inv, d.roots[lane << 1], P));
                v = _fold4Ptr(at, lane);
                assembly ("memory-safe") {
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                }
            }
            pt.x = x;
            pt.value = v;
            return true;
        }
    }

    // Evaluate the 129-coefficient final polynomial (degree 128) for 4 queries at once per pass,
    // sharing each calldata load across 4 queries and deferring mod P every 3 Horner steps
    // (128 = 2 + 14 * 9, with 3 groups of 3 per loop iteration).
    function _checkFinalPolyBatch(bytes calldata p, uint256[] memory xArr, uint256[] memory vArr, uint256 n)
        private
        pure
        returns (bool)
    {
        uint256 start = V.FINAL_START;
        uint256 xPtr;
        uint256 vPtr;
        assembly ("memory-safe") {
            start := add(p.offset, start)
            xPtr := add(xArr, 32)
            vPtr := add(vArr, 32)
        }
        return _checkFinalPolyBatchPtr(start, xPtr, vPtr, n);
    }

    function _checkFinalPolyBatchPtr(uint256 start, uint256 xPtr, uint256 vPtr, uint256 n)
        private
        pure
        returns (bool ok)
    {
        assembly ("memory-safe") {
            function eval4(s, xp) -> v0, v1, v2, v3 {
                let t0 := mload(xp)
                let t1 := mload(add(xp, 32))
                let t2 := mload(add(xp, 64))
                let t3 := mload(add(xp, 96))
                // Reuse xp as the backward calldata cursor.
                xp := add(s, 4096)
                v0 := shr(192, calldataload(xp))
                v1 := v0
                v2 := v0
                v3 := v0
                xp := sub(xp, 64)
                {
                    let c := shr(192, calldataload(add(xp, 32)))
                    v0 := add(c, mul(t0, v0))
                    v1 := add(c, mul(t1, v1))
                    v2 := add(c, mul(t2, v2))
                    v3 := add(c, mul(t3, v3))
                }
                {
                    let c := shr(192, calldataload(xp))
                    v0 := mod(add(c, mul(t0, v0)), P)
                    v1 := mod(add(c, mul(t1, v1)), P)
                    v2 := mod(add(c, mul(t2, v2)), P)
                    v3 := mod(add(c, mul(t3, v3)), P)
                }
                for {} gt(xp, s) {} {
                    xp := sub(xp, 288)
                    {
                        let c := shr(192, calldataload(add(xp, 256)))
                        v0 := add(c, mul(t0, v0))
                        v1 := add(c, mul(t1, v1))
                        v2 := add(c, mul(t2, v2))
                        v3 := add(c, mul(t3, v3))
                    }
                    {
                        let c := shr(192, calldataload(add(xp, 224)))
                        v0 := add(c, mul(t0, v0))
                        v1 := add(c, mul(t1, v1))
                        v2 := add(c, mul(t2, v2))
                        v3 := add(c, mul(t3, v3))
                    }
                    {
                        let c := shr(192, calldataload(add(xp, 192)))
                        v0 := mod(add(c, mul(t0, v0)), P)
                        v1 := mod(add(c, mul(t1, v1)), P)
                        v2 := mod(add(c, mul(t2, v2)), P)
                        v3 := mod(add(c, mul(t3, v3)), P)
                    }
                    {
                        let c := shr(192, calldataload(add(xp, 160)))
                        v0 := add(c, mul(t0, v0))
                        v1 := add(c, mul(t1, v1))
                        v2 := add(c, mul(t2, v2))
                        v3 := add(c, mul(t3, v3))
                    }
                    {
                        let c := shr(192, calldataload(add(xp, 128)))
                        v0 := add(c, mul(t0, v0))
                        v1 := add(c, mul(t1, v1))
                        v2 := add(c, mul(t2, v2))
                        v3 := add(c, mul(t3, v3))
                    }
                    {
                        let c := shr(192, calldataload(add(xp, 96)))
                        v0 := mod(add(c, mul(t0, v0)), P)
                        v1 := mod(add(c, mul(t1, v1)), P)
                        v2 := mod(add(c, mul(t2, v2)), P)
                        v3 := mod(add(c, mul(t3, v3)), P)
                    }
                    {
                        let c := shr(192, calldataload(add(xp, 64)))
                        v0 := add(c, mul(t0, v0))
                        v1 := add(c, mul(t1, v1))
                        v2 := add(c, mul(t2, v2))
                        v3 := add(c, mul(t3, v3))
                    }
                    {
                        let c := shr(192, calldataload(add(xp, 32)))
                        v0 := add(c, mul(t0, v0))
                        v1 := add(c, mul(t1, v1))
                        v2 := add(c, mul(t2, v2))
                        v3 := add(c, mul(t3, v3))
                    }
                    {
                        let c := shr(192, calldataload(xp))
                        v0 := mod(add(c, mul(t0, v0)), P)
                        v1 := mod(add(c, mul(t1, v1)), P)
                        v2 := mod(add(c, mul(t2, v2)), P)
                        v3 := mod(add(c, mul(t3, v3)), P)
                    }
                }
            }
            ok := 1
            let sc := mload(64)
            for { let i := 0 } lt(i, n) {
                i := add(i, 4)
                xPtr := add(xPtr, 128)
                vPtr := add(vPtr, 128)
            } {
                mstore(sc, 0)
                mstore(add(sc, 32), 0)
                mstore(add(sc, 64), 0)
                mstore(add(sc, 96), 0)
                for { let lane := 0 } lt(lane, 32) { lane := add(lane, 8) } {
                    let a0, a1, a2, a3 := eval4(add(start, lane), xPtr)
                    mstore(sc, or(shl(64, mload(sc)), a0))
                    mstore(add(sc, 32), or(shl(64, mload(add(sc, 32))), a1))
                    mstore(add(sc, 64), or(shl(64, mload(add(sc, 64))), a2))
                    mstore(add(sc, 96), or(shl(64, mload(add(sc, 96))), a3))
                }
                let rem := sub(n, i)
                if gt(rem, 4) { rem := 4 }
                for { let k := 0 } lt(k, rem) { k := add(k, 1) } {
                    let kOff := shl(5, k)
                    if iszero(eq(mload(add(sc, kOff)), mload(add(vPtr, kOff)))) {
                        ok := 0
                        break
                    }
                }
                if iszero(ok) { break }
            }
        }
    }

    function _verifyQueries(
        bytes calldata p,
        Common.Challenges memory c,
        Common.Deep memory d,
        Merkle.Level[5] memory levels,
        Batch memory b
    ) private pure returns (bool) {
        uint256 n = c.draws.length;
        Point memory pt;
        unchecked {
            for (uint256 i; i < n; ++i) {
                pt.x = b.x[i];
                pt.inv = b.invX[i];
                pt.value = _deepFast(p, c, d, levels, b, i);
                if (!_friRounds(p, c, d, levels, c.draws[i], pt)) return false;
                b.x[i] = pt.x;
                // b.uv[i] is dead after _deepFast; reuse it to store the post-FRI value.
                b.uv[i] = pt.value;
            }
        }
        return true;
    }

    function verify(bytes calldata p, Common.Challenges memory c) internal pure returns (bool) {
        Merkle.Level[5] memory levels;
        if (c.eta == 0 || !authenticate(p, c, levels)) return false;
        uint256 n = c.draws.length;
        if (n == 0) return true;
        Common.Deep memory d = prepare(p, c);
        Batch memory b = _prepQueries(c, d);
        if (!_verifyQueries(p, c, d, levels, b)) return false;
        return _checkFinalPolyBatch(p, b.x, b.uv, n);
    }

    /// K320 uses 32 bytes from the first Keccak branch and eight from the second.
    function read(bytes calldata proof, Merkle.Level memory l, uint256 tree, uint256 root)
        internal
        pure
        returns (uint256 result)
    {
        uint256 count = l.count;
        uint256 width = l.width;
        if (width < 32) revert();
        uint256 cursor = l.start + count * width;
        if (count == 0 || cursor > proof.length || root + 40 > proof.length) return 0;
        if (width % 8 != 0 || !Merkle.canonical(proof[l.start:cursor])) return 0;
        if (count > l.ids.length) revert();

        // At most 19 nodes. _hashLeaves initializes all three words of each
        // node before _walk reads them. Its scratch starts just past the array.
        bytes memory nodes;
        assembly ("memory-safe") {
            nodes := mload(64)
            let length := mul(count, 96)
            mstore(nodes, length)
            mstore(64, add(add(nodes, 32), length))
        }
        _hashLeaves(proof, l, leafHeader(tree, width), nodes);
        result = _walk(proof, nodes, l.size, cursor, root);
        // No allocations escape.
        assembly ("memory-safe") {
            mstore(64, nodes)
        }
    }

    function _hashLeaves(bytes calldata proof, Merkle.Level memory l, uint256 header, bytes memory nodes) private pure {
        assembly ("memory-safe") {
            let width := mload(add(l, 128))
            let scratch := mload(64)
            let length := add(18, width)
            let src := add(proof.offset, mload(add(l, 64)))
            let idPtr := add(mload(l), 32)
            let dest := add(nodes, 32)
            let destEnd := add(dest, mload(nodes))
            for {} lt(dest, destEnd) {
                dest := add(dest, 96)
                idPtr := add(idPtr, 32)
                src := add(src, width)
            } {
                let id := mload(idPtr)
                mstore(dest, id)
                mstore(scratch, or(header, shl(176, id)))
                calldatacopy(add(scratch, 18), src, width)
                mstore(add(dest, 32), keccak256(scratch, length))
                mstore8(scratch, 0x81)
                mstore(add(dest, 64), keccak256(scratch, length))
            }
        }
    }

    function _walk(bytes calldata proof, bytes memory nodes, uint256 size, uint256 cursor, uint256 root)
        private
        pure
        returns (uint256 result)
    {
        assembly ("memory-safe") {
            // Before the first shared parent, every level consumes one
            // sibling for each leaf. Sorted adjacent positions collide
            // after h shifts exactly when their XOR is less than 2^h.
            function chain(i, ptr, upper, stride) {
                let id := mload(i)
                let hi := mload(add(i, 32))
                let lo := mload(add(i, 64))
                // Each pair leaves the prefix at 0x80 for the next pair.
                mstore8(0, 0x80)
                let extra := mul(stride, 3)
                let limit := 0
                if gt(upper, extra) { limit := sub(upper, extra) }
                for {} lt(ptr, limit) {} {
                    switch and(id, 1)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(42, ptr, 40)
                    }
                    default {
                        calldatacopy(2, ptr, 40)
                        mstore(42, hi)
                        mstore(74, lo)
                    }
                    hi := keccak256(0, 82)
                    mstore8(0, 0x81)
                    lo := keccak256(0, 82)
                    ptr := add(ptr, stride)
                    switch and(id, 2)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(42, ptr, 40)
                    }
                    default {
                        calldatacopy(2, ptr, 40)
                        mstore(42, hi)
                        mstore(74, lo)
                    }
                    lo := keccak256(0, 82)
                    mstore8(0, 0x80)
                    hi := keccak256(0, 82)
                    ptr := add(ptr, stride)
                    switch and(id, 4)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(42, ptr, 40)
                    }
                    default {
                        calldatacopy(2, ptr, 40)
                        mstore(42, hi)
                        mstore(74, lo)
                    }
                    hi := keccak256(0, 82)
                    mstore8(0, 0x81)
                    lo := keccak256(0, 82)
                    ptr := add(ptr, stride)
                    switch and(id, 8)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(42, ptr, 40)
                    }
                    default {
                        calldatacopy(2, ptr, 40)
                        mstore(42, hi)
                        mstore(74, lo)
                    }
                    lo := keccak256(0, 82)
                    mstore8(0, 0x80)
                    hi := keccak256(0, 82)
                    ptr := add(ptr, stride)
                    id := shr(4, id)
                }
                for {} lt(ptr, upper) {} {
                    switch and(id, 1)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(42, ptr, 40)
                    }
                    default {
                        calldatacopy(2, ptr, 40)
                        mstore(42, hi)
                        mstore(74, lo)
                    }
                    mstore8(0, 0x80)
                    hi := keccak256(0, 82)
                    mstore8(0, 0x81)
                    lo := keccak256(0, 82)
                    ptr := add(ptr, stride)
                    id := shr(1, id)
                }
                mstore(i, id)
                mstore(add(i, 32), hi)
                mstore(add(i, 64), lo)
            }
            function independent(start, limit, n, ptr, proofEnd) -> remaining, next {
                let separation := n
                for { let i := add(start, 96) } lt(i, limit) { i := add(i, 96) } {
                    let delta := xor(mload(i), mload(sub(i, 96)))
                    if lt(delta, separation) { separation := delta }
                }
                let stride := mul(div(sub(limit, start), 96), 40)
                let span := 0
                remaining := n
                for {} gt(separation, 1) { separation := shr(1, separation) } {
                    span := add(span, stride)
                    remaining := shr(1, remaining)
                }
                next := add(ptr, span)
                if gt(next, proofEnd) { leave }
                for { let i := start } lt(i, limit) { i := add(i, 96) } {
                    chain(i, ptr, add(ptr, span), stride)
                    ptr := add(ptr, 40)
                }
            }
            function sibling(dst, ptr, proofEnd) -> next {
                next := add(ptr, 40)
                if iszero(gt(next, proofEnd)) { calldatacopy(dst, ptr, 40) }
            }
            let free := mload(64)
            mstore8(1, 2)
            let base := add(nodes, 32)
            let end := add(base, mload(nodes))
            let proofEnd := add(proof.offset, proof.length)
            size, cursor := independent(base, end, size, add(cursor, proof.offset), proofEnd)
            for {} and(gt(size, 1), iszero(gt(cursor, proofEnd))) { size := shr(1, size) } {
                let dest := base
                for { let src := base } lt(src, end) {} {
                    let id := mload(src)
                    mstore8(0, 0x80)
                    switch and(id, 1)
                    case 0 {
                        mstore(2, mload(add(src, 32)))
                        mstore(34, mload(add(src, 64)))
                        src := add(src, 96)
                        let paired := 0
                        if lt(src, end) { paired := eq(mload(src), add(id, 1)) }
                        switch paired
                        case 1 {
                            mstore(42, mload(add(src, 32)))
                            mstore(74, mload(add(src, 64)))
                            src := add(src, 96)
                        }
                        default {
                            cursor := sibling(42, cursor, proofEnd)
                        }
                    }
                    default {
                        cursor := sibling(2, cursor, proofEnd)
                        mstore(42, mload(add(src, 32)))
                        mstore(74, mload(add(src, 64)))
                        src := add(src, 96)
                    }
                    if gt(cursor, proofEnd) { break }
                    mstore(dest, shr(1, id))
                    mstore(add(dest, 32), keccak256(0, 82))
                    mstore8(0, 0x81)
                    mstore(add(dest, 64), keccak256(0, 82))
                    dest := add(dest, 96)
                }
                end := dest
            }
            mstore(64, free)
            mstore(96, 0)
            root := add(root, proof.offset)
            if and(
                and(
                    eq(mload(add(base, 32)), calldataload(root)),
                    eq(shr(192, mload(add(base, 64))), shr(192, calldataload(add(root, 32))))
                ),
                iszero(gt(cursor, proofEnd))
            ) { result := sub(cursor, proof.offset) }
        }
    }

    function leafHeader(uint256 tree, uint256 width) private pure returns (uint256) {
        uint256 tag = tree == 0 ? 0x520b0100 : tree == 1 ? 0x520b0300 : 0x520b0400 + tree - 2;
        return (0x8001 << 240) | (tag << 208) | ((width >> 3) << 112);
    }
}
