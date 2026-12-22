// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {RecursiveAir as A} from "stark-lib/RecursiveAir.sol";
import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";
import {GoldilocksExt2 as G} from "stark-lib/GoldilocksExt2.sol";
import {Cubic as U} from "stark-lib/Cubic.sol";

/// Quorum variant of OuterFri and the K384 multiproof walk.
library QuorumSaltedFri {
    uint256 constant P = 0xffffffff00000001;

    uint256 constant MASK = 0xffffffffffffffff;
    uint256 constant ROOT_15 = 0xf6b2cffe2306baac;
    uint256 constant ROOT_24 = 0x86cdcc31c307e171;
    uint256 constant ROOT_3 = 0xfffffffeff000001;

    struct Challenges {
        uint256 alpha;
        uint256 z;
        uint256 rho;
        uint256 linear;
        uint256 eta;
        uint256[3] beta;
        uint256[] draws;
    }

    struct Deep {
        // Three parallel arrays w0, w1, w2 follow the Horner scratch.
        uint256 w;
        uint256 az;
        uint256 ah;
        uint256 hz;

        uint256[17] points;
        uint256[17] inv;
        uint256[17] factor; // eta * (x + linear) / ((x - z) * (x - hz))
        uint256[8] roots;
    }

    // main root, quotient root, 123 OOD words, three FRI roots, final polynomial and nonce
    function authenticate(bytes calldata p, uint256[] memory draws, Merkle.Level[5] memory levels)
        internal
        pure
        returns (bool)
    {
        uint256 at = 4760;
        for (uint256 j; j < 5; ++j) {
            // forge-lint: disable-next-line(incorrect-shift)
            uint256 size = j < 2 ? 16777216 : 16777216 >> (3 * (j - 1));
            if (j == 1) levels[j] = Merkle.Level(levels[0].ids, levels[0].count, at, size, 248);
            else levels[j] = Merkle.positions(draws, size, j == 0 ? 592 : 224, at);
            at = read(p, levels[j], j, j < 2 ? j * 48 : 3048 + 48 * (j - 2));
            if (at == 0) return false;
        }
        return at == p.length;
    }

    function prepare(bytes calldata p, Challenges memory challenges) private pure returns (Deep memory d) {
        uint256 shift;
        d.w = 160;
        d.hz = U.mulBase(challenges.z, ROOT_15);
        assembly ("memory-safe") {
            function pack(a, b, c) -> r { r := or(shl(128, a), or(shl(64, b), c)) }
            // Techniques adapted from MuncleUscles/pq-ratchets (#983, #984, #988, #990, MIT).
            function powers(dst, rho) {
                let x := shr(128, rho)
                let y := and(shr(64, rho), MASK)
                let z := and(rho, MASK)
                let twiceY := shl(1, y)
                let twiceZ := shl(1, z)
                let a := 1
                let b := 0
                let c := 0
                for { let end := add(dst, 3936) } lt(dst, end) { dst := add(dst, 32) } {
                    mstore(dst, a)
                    mstore(add(dst, 3936), b)
                    mstore(add(dst, 7872), c)
                    let u := mod(add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY)), P)
                    let v := mod(add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)), P)
                    c := mod(add(add(mul(a, z), mul(b, y)), mul(c, x)), P)
                    a := u
                    b := v
                }
            }
            function horner(src, n, rho) -> value {
                let x := shr(128, rho)
                let y := and(shr(64, rho), MASK)
                let z := and(rho, MASK)
                let twiceY := shl(1, y)
                let twiceZ := shl(1, z)
                let a := 0
                let b := 0
                let c := 0
                // Peel the highest coefficient before processing pairs.
                let i := add(src, mul(n, 24))
                if and(n, 1) {
                    i := sub(i, 24)
                    let k := calldataload(i)
                    a := shr(192, k)
                    b := and(shr(128, k), MASK)
                    c := and(shr(64, k), MASK)
                }
                // With M = 2^64 - 1, all point and coefficient lanes are <= M.
                // The first step bounds the lanes by (5M^2+M, 4M^2+M, 3M^2+M).
                // The second is bounded by 19M^3+5M^2+M < 2^197.
                for {} gt(i, src) {} {
                    i := sub(i, 48)
                    {
                        let k := calldataload(add(i, 24))
                        let u := add(shr(192, k), add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY)))
                        let v := add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)))
                        c := add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                        a := u
                        b := v
                    }
                    let k := calldataload(i)
                    let u := mod(add(shr(192, k), add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY))), P)
                    let v := mod(add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ))), P)
                    c := mod(add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                    a := u
                    b := v
                }
                value := pack(a, b, c)
            }
            function weight(w, i) -> v {
                let ptr := add(w, shl(5, i))
                v := pack(mload(ptr), mload(add(ptr, 3936)), mload(add(ptr, 7872)))
            }
            let rho := mload(add(challenges, 64))
            let w := mload(d)
            powers(w, rho)
            mstore(add(d, 32), horner(add(p.offset, 96), 78, rho))
            mstore(add(d, 64), horner(add(p.offset, 1968), 45, rho))
            shift := weight(w, 78)
        }
        d.ah = F.mul(shift, d.ah);
        uint256 power = 1;
        d.roots[0] = power;
        for (uint256 i = 1; i < 8; ++i) {
            power = mulmod(power, ROOT_3, P);
            d.roots[i] = power;
        }
        denominators(d, challenges);
    }

    // Batch the 17 points and 17 base-field norms. The non-base-field
    // challenge guarantees both linear factors of every denominator are nonzero.
    function denominators(Deep memory d, Challenges memory challenges) internal pure {
        {
            uint256[96] memory powers = A.powers(ROOT_24);
            for (uint256 i; i < 17; ++i) {
                d.points[i] = A.point(powers, challenges.draws[i]);
            }
        }
        uint256[17] memory prefix;
        uint256[17] memory norms;
        uint256 product = 1;
        // eta * (x + linear) = x * eta + eta * linear, with x in the base field.
        uint256 scaledLinear = F.mul(challenges.eta, challenges.linear);
        assembly ("memory-safe") {
            function denominator(x, z, h) -> a, b, c {
                // Both factors have negative high limbs. Keep differences
                // positive until reducing the product.
                let r := sub(add(P, x), shr(128, z))
                let s := sub(P, and(shr(64, z), MASK))
                let t := sub(P, and(z, MASK))
                let u := sub(add(P, x), shr(128, h))
                let v := sub(P, and(shr(64, h), MASK))
                let w := sub(P, and(h, MASK))
                a := mod(add(mul(r, u), shl(1, add(mul(s, w), mul(t, v)))), P)
                b := mod(add(add(mul(r, v), mul(s, u)), shl(1, mul(t, w))), P)
                c := mod(add(add(mul(r, w), mul(s, v)), mul(t, u)), P)
            }
            function factor(x, z, h, linear, eta) -> value, norm {
                let a, b, c := denominator(x, z, h)
                // Adjugate limbs < 3P^2 and scaled numerator limbs < 2P.
                // Norm < 15P^3 and each product limb < 30P^3 < 2^197.
                let u := add(mul(a, a), shl(1, mul(sub(P, b), c)))
                let v := add(shl(1, mul(c, c)), mul(sub(P, a), b))
                let w := add(mul(b, b), mul(sub(P, a), c))
                norm := mod(add(mul(a, u), shl(1, add(mul(b, w), mul(c, v)))), P)
                a := add(mulmod(x, shr(128, eta), P), shr(128, linear))
                b := add(mulmod(x, and(shr(64, eta), MASK), P), and(shr(64, linear), MASK))
                c := add(mulmod(x, and(eta, MASK), P), and(linear, MASK))
                value := or(
                    shl(128, mod(add(mul(a, u), shl(1, add(mul(b, w), mul(c, v)))), P)),
                    or(
                        shl(64, mod(add(add(mul(a, v), mul(b, u)), shl(1, mul(c, w))), P)),
                        mod(add(add(mul(a, w), mul(b, v)), mul(c, u)), P)
                    )
                )
            }
            for { let i := 0 } lt(i, 544) { i := add(i, 32) } {
                let x := mload(add(mload(add(d, 128)), i))
                mstore(add(mload(add(d, 160)), i), product)
                product := mulmod(product, x, P)
                mstore(add(prefix, i), product)
                let v, n :=
                    factor(x, mload(add(challenges, 32)), mload(add(d, 96)), scaledLinear, mload(add(challenges, 128)))
                mstore(add(norms, i), n)
                product := mulmod(product, n, P)
                mstore(add(mload(add(d, 192)), i), v)
            }
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        product = G.inverse(uint64(product));
        assembly ("memory-safe") {
            for { let i := 544 } i {} {
                i := sub(i, 32)
                let ptr := add(mload(add(d, 192)), i)
                let v := mload(ptr)
                let k := mulmod(product, mload(add(prefix, i)), P)
                mstore(
                    ptr,
                    or(
                        shl(128, mulmod(shr(128, v), k, P)),
                        or(shl(64, mulmod(and(shr(64, v), MASK), k, P)), mulmod(and(v, MASK), k, P))
                    )
                )
                product := mulmod(product, mload(add(norms, i)), P)
                ptr := add(mload(add(d, 160)), i)
                mstore(ptr, mulmod(mload(ptr), product, P))
                product := mulmod(product, mload(add(mload(add(d, 128)), i)), P)
            }
        }
    }

    function batchBase(bytes calldata p, uint256 at, Deep memory d, uint256 quotient)
        internal
        pure
        returns (uint256 main, uint256 shifted)
    {
        assembly ("memory-safe") {
            // M = 2^64 - 1 bounds even raw limbs. Main has 70 base products
            // and eight cubic products (at most 5, 4, 3 products per lane).
            // Hence main <= 110 M^2 < 2^135 and shifted <= 45 M^2 < 2^134.
            function pack(a, b, c) -> v {
                v := or(shl(128, mod(a, P)), or(shl(64, mod(b, P)), mod(c, P)))
            }
            function dot(src, weights) -> a, b, c, next {
                // The three weight planes are 123 * 32 bytes apart.
                // NEXT maps columns 0..11, 36..52, 54..69 to powers 78..122.
                // Peel columns 52 (NEXT weight 106) and 53 (main only).
                let x := shr(192, calldataload(add(src, 416)))
                let y := shr(192, calldataload(add(src, 424)))
                a := add(mul(x, mload(add(weights, 1664))), mul(y, mload(add(weights, 1696))))
                b := add(mul(x, mload(add(weights, 5600))), mul(y, mload(add(weights, 5632))))
                c := add(mul(x, mload(add(weights, 9536))), mul(y, mload(add(weights, 9568))))
                let f := mul(x, mload(add(weights, 3392)))
                let g := mul(x, mload(add(weights, 7328)))
                let h := mul(x, mload(add(weights, 11264)))

                // Four columns per step. i advances in weight bytes, i/4
                // in calldata bytes. Skip 12..35 and the peeled pair.
                let s := add(weights, 2496)
                for { let i := 0 } lt(i, 2240) { i := add(i, 128) } {
                    if eq(i, 384) { i := 1152 }
                    if eq(i, 1664) {
                        i := 1728
                        s := add(s, 32)
                    }
                    let w := add(weights, i)
                    let ptr := add(src, shr(2, i))
                    x := shr(192, calldataload(ptr))
                    y := shr(192, calldataload(add(ptr, 8)))
                    a := add(a, add(mul(x, mload(w)), mul(y, mload(add(w, 32)))))
                    b := add(b, add(mul(x, mload(add(w, 3936))), mul(y, mload(add(w, 3968)))))
                    c := add(c, add(mul(x, mload(add(w, 7872))), mul(y, mload(add(w, 7904)))))
                    f := add(f, add(mul(x, mload(s)), mul(y, mload(add(s, 32)))))
                    g := add(g, add(mul(x, mload(add(s, 3936))), mul(y, mload(add(s, 3968)))))
                    h := add(h, add(mul(x, mload(add(s, 7872))), mul(y, mload(add(s, 7904)))))

                    x := shr(192, calldataload(add(ptr, 16)))
                    y := shr(192, calldataload(add(ptr, 24)))
                    a := add(a, add(mul(x, mload(add(w, 64))), mul(y, mload(add(w, 96)))))
                    b := add(b, add(mul(x, mload(add(w, 4000))), mul(y, mload(add(w, 4032)))))
                    c := add(c, add(mul(x, mload(add(w, 7936))), mul(y, mload(add(w, 7968)))))
                    f := add(f, add(mul(x, mload(add(s, 64))), mul(y, mload(add(s, 96)))))
                    g := add(g, add(mul(x, mload(add(s, 4000))), mul(y, mload(add(s, 4032)))))
                    h := add(h, add(mul(x, mload(add(s, 7936))), mul(y, mload(add(s, 7968)))))
                    s := add(s, 128)
                }
                next := pack(f, g, h)

                // Main-only columns 12..35.
                for { let i := 384 } lt(i, 1152) { i := add(i, 128) } {
                    let w := add(weights, i)
                    let ptr := add(src, shr(2, i))
                    x := shr(192, calldataload(ptr))
                    y := shr(192, calldataload(add(ptr, 8)))
                    a := add(a, add(mul(x, mload(w)), mul(y, mload(add(w, 32)))))
                    b := add(b, add(mul(x, mload(add(w, 3936))), mul(y, mload(add(w, 3968)))))
                    c := add(c, add(mul(x, mload(add(w, 7872))), mul(y, mload(add(w, 7904)))))
                    x := shr(192, calldataload(add(ptr, 16)))
                    y := shr(192, calldataload(add(ptr, 24)))
                    a := add(a, add(mul(x, mload(add(w, 64))), mul(y, mload(add(w, 96)))))
                    b := add(b, add(mul(x, mload(add(w, 4000))), mul(y, mload(add(w, 4032)))))
                    c := add(c, add(mul(x, mload(add(w, 7936))), mul(y, mload(add(w, 7968)))))
                }
            }
            function addQuotient(w, q, a, b, z) -> value {
                for { let end := add(w, 256) } lt(w, end) { w := add(w, 32) } {
                    let word := calldataload(q)
                    q := add(q, 24)
                    let x := shr(192, word)
                    let y := and(shr(128, word), MASK)
                    let h := and(shr(64, word), MASK)
                    let r := mload(w)
                    let s := mload(add(w, 3936))
                    let t := mload(add(w, 7872))
                    a := add(a, add(mul(r, x), shl(1, add(mul(s, h), mul(t, y)))))
                    b := add(b, add(add(mul(r, y), mul(s, x)), shl(1, mul(t, h))))
                    z := add(z, add(add(mul(r, h), mul(s, y)), mul(t, x)))
                }
                value := pack(a, b, z)
            }
            let a, b, c, next := dot(add(p.offset, at), mload(d))
            shifted := next
            main := addQuotient(add(mload(d), 2240), add(p.offset, quotient), a, b, c)
        }
    }

    function deep(bytes calldata p, Challenges memory c, Deep memory d, uint256 at, uint256 quotient, uint256 index)
        internal
        pure
        returns (uint256)
    {
        (uint256 a, uint256 b) = batchBase(p, at, d, quotient);
        uint256 result;
        assembly ("memory-safe") {
            // Compute (u-v)*(x-h) without reducing either difference.
            function term(u, v, x, h) -> r, s, t {
                let i := sub(add(P, shr(128, u)), shr(128, v))
                let j := sub(add(P, and(shr(64, u), MASK)), and(shr(64, v), MASK))
                let k := sub(add(P, and(u, MASK)), and(v, MASK))
                let p0 := sub(add(P, x), shr(128, h))
                let p1 := sub(P, and(shr(64, h), MASK))
                let p2 := sub(P, and(h, MASK))
                r := add(mul(i, p0), shl(1, add(mul(j, p2), mul(k, p1))))
                s := add(add(mul(i, p1), mul(j, p0)), shl(1, mul(k, p2)))
                t := add(add(mul(i, p2), mul(j, p1)), mul(k, p0))
            }
            function combine(u, v, st, ch, i) -> r0, r1, r2 {
                let x := mload(add(mload(add(st, 128)), i))
                let r, s, t := term(u, mload(add(st, 32)), x, mload(add(st, 96)))
                let f, g, h := term(v, mload(add(st, 64)), x, mload(add(ch, 32)))
                r := add(r, f)
                s := add(s, g)
                t := add(t, h)
                let factor := mload(add(mload(add(st, 192)), i))
                let l := shr(128, factor)
                let m := and(shr(64, factor), MASK)
                let n := and(factor, MASK)
                // Each term limb is below 5*(2P)^2. After adding both
                // terms, multiplying by the scaled factor and adding the
                // unscaled mask, each limb is below 200P^3 + 2^64 < 2^200.
                r0 := add(mul(r, l), shl(1, add(mul(s, n), mul(t, m))))
                r1 := add(add(mul(r, m), mul(s, l)), shl(1, mul(t, n)))
                r2 := add(add(mul(r, n), mul(s, m)), mul(t, l))
            }
            let r0, r1, r2 := combine(a, b, d, c, shl(5, index))
            let mask := calldataload(add(add(p.offset, quotient), 192))
            result := or(
                shl(128, mod(add(r0, shr(192, mask)), P)),
                or(shl(64, mod(add(r1, and(shr(128, mask), MASK)), P)), mod(add(r2, and(shr(64, mask), MASK)), P))
            )
        }
        return result;
    }

    // Inverse radix-eight transform, then evaluate the unscaled polynomial
    // at beta / x. Twiddle factors are powers of two or their differences.
    function fold(uint256 at, uint256 ratio) internal pure returns (uint256 result) {
        assembly ("memory-safe") {
            // Four-point IFFT with stride two. Inputs are below 2^50 P.
            // omega4^-1 = -2^48. Biases avoid unsigned wrap and vanish mod P.
            function four(dst, a, b, c, d) {
                let u := add(a, c)
                let v := add(b, d)
                mstore(dst, add(u, v))
                mstore(add(dst, 384), sub(add(shl(52, P), u), v))
                let k := sub(add(shl(102, P), a), c)
                let l := shl(48, b)
                let h := shl(48, d)
                mstore(add(dst, 192), sub(add(k, h), l))
                mstore(add(dst, 576), sub(add(k, l), h))
            }
            function pair(src) -> sum, diff {
                let lo := shr(192, calldataload(src))
                let hi := shr(192, calldataload(add(src, 96)))
                sum := add(lo, hi)
                diff := sub(add(P, lo), hi)
            }
            function lane(dst, src) {
                let a, e := pair(src)
                let b, f := pair(add(src, 24))
                let c, g := pair(add(src, 48))
                let d, h := pair(add(src, 72))
                four(dst, a, b, c, d)
                four(add(dst, 96), e, sub(shl(40, f), shl(8, f)), shl(48, sub(shl(1, P), g)), shl(24, h))
            }
            let p := mload(64)
            lane(p, at)
            lane(add(p, 32), add(at, 8))
            lane(add(p, 64), add(at, 16))
            let x := shr(128, ratio)
            let y := and(shr(64, ratio), MASK)
            let z := and(ratio, MASK)
            // Largest product in the first step fits in 231 bits.
            let a := mload(add(p, 672))
            let b := mload(add(p, 704))
            let c := mload(add(p, 736))
            // Reduce the first step, then process pairs. The wide IFFT
            // coefficients are below 2^167, so a pair stays below 2^235.
            {
                let i := add(p, 576)
                {
                    let u := mod(add(mload(i), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)
                    let v := mod(add(mload(add(i, 32)), add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))), P)
                    c := mod(add(mload(add(i, 64)), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                    a := u
                    b := v
                }
            }
            for { let i := add(p, 576) } gt(i, p) {} {
                i := sub(i, 192)
                {
                    let u := add(mload(add(i, 96)), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y)))))
                    let v := add(mload(add(i, 128)), add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z))))
                    c := add(mload(add(i, 160)), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                    a := u
                    b := v
                }
                {
                    let u := mod(add(mload(i), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)
                    let v := mod(add(mload(add(i, 32)), add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))), P)
                    c := mod(add(mload(add(i, 64)), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                    a := u
                    b := v
                }
            }
            let inv := 0xdfffffff20000001
            result := or(shl(128, mulmod(a, inv, P)), or(shl(64, mulmod(b, inv, P)), mulmod(c, inv, P)))
        }
    }

    function check(bytes calldata p, Challenges memory c, Deep memory d, Merkle.Level[5] memory levels, uint256 index)
        private
        pure
        returns (bool)
    {
        unchecked {
            uint256 id = c.draws[index];
            uint256 value;
            {
                uint256 pos = Merkle.offset(levels[0], id);
                uint256 q = levels[1].start + 32 + ((pos - levels[0].start) / 592) * 248;
                value = deep(p, c, d, pos + 32, q, index);
            }
            uint256 inverse = d.inv[index];
            uint256 x = d.points[index];
            for (uint256 j; j < 3; ++j) {
                uint256 at = Merkle.offset(levels[j + 2], id) + 32;
                uint256 lane = (id >> (21 - 3 * j)) & 7;
                if (value != A.load(p, at + 24 * lane)) return false;
                assembly ("memory-safe") {
                    at := add(p.offset, at)
                    function eighth(v) -> z {
                        z := mulmod(v, v, P)
                        z := mulmod(z, z, P)
                        z := mulmod(z, z, P)
                    }
                    x := eighth(x)
                }
                uint256 scalar = mulmod(inverse, d.roots[lane], P);
                value = fold(at, U.mulBase(c.beta[j], scalar));
                inverse = mulmod(inverse, inverse, P);
                inverse = mulmod(inverse, inverse, P);
                inverse = mulmod(inverse, inverse, P);
            }
            return value == finalValue(p, 3192, x);
        }
    }

    function verify(bytes calldata p, Challenges memory c) internal pure returns (bool) {
        if (c.eta == 0) return false;
        Merkle.Level[5] memory levels;
        if (!authenticate(p, c.draws, levels)) return false;
        Deep memory d = prepare(p, c);
        for (uint256 i; i < 17; ++i) {
            if (!check(p, c, d, levels, i)) return false;
        }
        return true;
    }

    /// Evaluate 65 cubic coefficients at a base-field point x < P.
    function finalValue(bytes calldata p, uint256 offset, uint256 x) internal pure returns (uint256 value) {
        assembly ("memory-safe") {
            let start := add(p.offset, offset)
            // Seed with coefficients 64 and 63, leaving 21 triples.
            let i := add(start, 1512)
            let hi := calldataload(add(i, 24))
            let lo := calldataload(i)
            let a := mod(add(mul(shr(192, hi), x), shr(192, lo)), P)
            let b := mod(add(mul(and(shr(128, hi), MASK), x), and(shr(128, lo), MASK)), P)
            let c := mod(add(mul(and(shr(64, hi), MASK), x), and(shr(64, lo), MASK)), P)
            // Deferred Horner reduction from MuncleUscles/pq-ratchets#990 (@JoshMelton, MIT).
            // Scalar x keeps the lanes independent. M = 2^64 - 1 bounds x, every
            // limb and the reduced accumulator. The three-step maximum is at most
            // M^4 + M^3 + M^2 + M < (M+1)^4 = 2^256.
            // Seven iterations of three triples, each computing v0 + x*(v1 + x*(v2 + x*acc)).
            for {} gt(i, start) {} {
                i := sub(i, 216)
                {
                    let v2 := calldataload(add(i, 192))
                    let v1 := calldataload(add(i, 168))
                    let v0 := calldataload(add(i, 144))
                    a := mod(add(shr(192, v0), mul(x, add(shr(192, v1), mul(x, add(shr(192, v2), mul(x, a)))))), P)
                    b := mod(
                        add(
                            and(shr(128, v0), MASK),
                            mul(x, add(and(shr(128, v1), MASK), mul(x, add(and(shr(128, v2), MASK), mul(x, b)))))
                        ),
                        P
                    )
                    c := mod(
                        add(
                            and(shr(64, v0), MASK),
                            mul(x, add(and(shr(64, v1), MASK), mul(x, add(and(shr(64, v2), MASK), mul(x, c)))))
                        ),
                        P
                    )
                }
                {
                    let v2 := calldataload(add(i, 120))
                    let v1 := calldataload(add(i, 96))
                    let v0 := calldataload(add(i, 72))
                    a := mod(add(shr(192, v0), mul(x, add(shr(192, v1), mul(x, add(shr(192, v2), mul(x, a)))))), P)
                    b := mod(
                        add(
                            and(shr(128, v0), MASK),
                            mul(x, add(and(shr(128, v1), MASK), mul(x, add(and(shr(128, v2), MASK), mul(x, b)))))
                        ),
                        P
                    )
                    c := mod(
                        add(
                            and(shr(64, v0), MASK),
                            mul(x, add(and(shr(64, v1), MASK), mul(x, add(and(shr(64, v2), MASK), mul(x, c)))))
                        ),
                        P
                    )
                }
                {
                    let v2 := calldataload(add(i, 48))
                    let v1 := calldataload(add(i, 24))
                    let v0 := calldataload(i)
                    a := mod(add(shr(192, v0), mul(x, add(shr(192, v1), mul(x, add(shr(192, v2), mul(x, a)))))), P)
                    b := mod(
                        add(
                            and(shr(128, v0), MASK),
                            mul(x, add(and(shr(128, v1), MASK), mul(x, add(and(shr(128, v2), MASK), mul(x, b)))))
                        ),
                        P
                    )
                    c := mod(
                        add(
                            and(shr(64, v0), MASK),
                            mul(x, add(and(shr(64, v1), MASK), mul(x, add(and(shr(64, v2), MASK), mul(x, c)))))
                        ),
                        P
                    )
                }
            }
            value := or(shl(128, a), or(shl(64, b), c))
        }
    }

    /// Salt bytes are opaque. Only payload words have field encodings.
    function read(bytes calldata proof, Merkle.Level memory l, uint256 tree, uint256 root)
        internal
        pure
        returns (uint256 result)
    {
        uint256 count = l.count;
        if (l.width < 32) revert();
        uint256 cursor = l.start + count * l.width;
        if (count == 0 || cursor > proof.length || root + 48 > proof.length) return 0;

        // At most 17 nodes. hashLeaves initializes all three words of each
        // node before walk reads them. Its scratch starts just past the array.
        bytes memory nodes;
        assembly ("memory-safe") {
            nodes := mload(64)
            let length := mul(count, 96)
            mstore(nodes, length)
            mstore(64, add(add(nodes, 32), length))
        }
        if (hashLeaves(proof, l, leafHeader(tree, l.width), nodes)) {
            result = walk(proof, nodes, l.size, cursor, root);
        }
        // No allocations escape, including on a non-canonical payload.
        assembly ("memory-safe") {
            mstore(64, nodes)
        }
    }

    function leafHeader(uint256 tree, uint256 width) private pure returns (uint256) {
        uint256 tag = tree == 0 ? 0x51060100 : tree == 1 ? 0x51060300 : 0x51060400 + tree - 2;
        return (0x8001 << 240) | (tag << 208) | (((width - 32) >> 3) << 112);
    }

    function hashLeaves(bytes calldata proof, Merkle.Level memory l, uint256 header, bytes memory nodes)
        private
        pure
        returns (bool)
    {
        uint256 at = l.start;
        uint256 width = l.width;
        uint256[] memory ids = l.ids;
        // read checked width >= 32 and start + count * width <= proof.length.
        unchecked {
            for (uint256 i; i < l.count; ++i) {
                if (!Merkle.canonical(proof[at + 32:at + width])) return false;
                uint256 id = ids[i];
                assembly ("memory-safe") {
                    let dest := add(add(nodes, 32), mul(i, 96))
                    mstore(dest, id)
                    let scratch := mload(64)
                    mstore(scratch, or(header, shl(176, id)))
                    // Hash the full leaf including the 32-byte salt.
                    calldatacopy(add(scratch, 18), add(proof.offset, at), width)
                    let length := add(18, width)
                    mstore(add(dest, 32), keccak256(scratch, length))
                    mstore8(scratch, 0x81)
                    mstore(add(dest, 64), keccak256(scratch, length))
                }
                at += width;
            }
        }
        return true;
    }

    function walk(bytes calldata proof, bytes memory nodes, uint256 size, uint256 cursor, uint256 root)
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
                let limit := sub(upper, mul(stride, 3))
                if gt(limit, upper) { limit := 0 }
                for {} lt(ptr, limit) {} {
                    switch and(id, 1)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(50, ptr, 48)
                    }
                    default {
                        calldatacopy(2, ptr, 48)
                        mstore(50, hi)
                        mstore(82, lo)
                    }
                    hi := keccak256(0, 98)
                    mstore8(0, 0x81)
                    lo := keccak256(0, 98)
                    ptr := add(ptr, stride)
                    switch and(id, 2)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(50, ptr, 48)
                    }
                    default {
                        calldatacopy(2, ptr, 48)
                        mstore(50, hi)
                        mstore(82, lo)
                    }
                    lo := keccak256(0, 98)
                    mstore8(0, 0x80)
                    hi := keccak256(0, 98)
                    ptr := add(ptr, stride)
                    switch and(id, 4)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(50, ptr, 48)
                    }
                    default {
                        calldatacopy(2, ptr, 48)
                        mstore(50, hi)
                        mstore(82, lo)
                    }
                    hi := keccak256(0, 98)
                    mstore8(0, 0x81)
                    lo := keccak256(0, 98)
                    ptr := add(ptr, stride)
                    switch and(id, 8)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(50, ptr, 48)
                    }
                    default {
                        calldatacopy(2, ptr, 48)
                        mstore(50, hi)
                        mstore(82, lo)
                    }
                    lo := keccak256(0, 98)
                    mstore8(0, 0x80)
                    hi := keccak256(0, 98)
                    ptr := add(ptr, stride)
                    id := shr(4, id)
                }
                for {} lt(ptr, upper) {} {
                    switch and(id, 1)
                    case 0 {
                        mstore(2, hi)
                        mstore(34, lo)
                        calldatacopy(50, ptr, 48)
                    }
                    default {
                        calldatacopy(2, ptr, 48)
                        mstore(50, hi)
                        mstore(82, lo)
                    }
                    mstore8(0, 0x80)
                    hi := keccak256(0, 98)
                    mstore8(0, 0x81)
                    lo := keccak256(0, 98)
                    ptr := add(ptr, stride)
                    id := shr(1, id)
                }
                mstore(i, id)
                mstore(add(i, 32), hi)
                mstore(add(i, 64), lo)
            }
            function independent(start, limit, n, ptr) -> remaining, next {
                let separation := n
                for { let i := add(start, 96) } lt(i, limit) { i := add(i, 96) } {
                    let delta := xor(mload(i), mload(sub(i, 96)))
                    if lt(delta, separation) { separation := delta }
                }
                let stride := shr(1, sub(limit, start))
                let span := 0
                remaining := n
                for {} gt(separation, 1) { separation := shr(1, separation) } {
                    span := add(span, stride)
                    remaining := shr(1, remaining)
                }
                next := add(ptr, span)
                for { let i := start } lt(i, limit) { i := add(i, 96) } {
                    chain(i, ptr, add(ptr, span), stride)
                    ptr := add(ptr, 48)
                }
            }
            let free := mload(64)
            mstore8(1, 2)
            let base := add(nodes, 32)
            let end := add(base, mload(nodes))
            size, cursor := independent(base, end, size, add(cursor, proof.offset))
            for {} gt(size, 1) { size := shr(1, size) } {
                let dest := base
                for { let src := base } lt(src, end) {} {
                    let id := mload(src)
                    mstore8(0, 0x80)
                    switch and(id, 1)
                    case 0 {
                        mstore(2, mload(add(src, 32)))
                        mstore(34, mload(add(src, 64)))
                        src := add(src, 96)
                        switch and(lt(src, end), eq(mload(src), add(id, 1)))
                        case 1 {
                            mstore(50, mload(add(src, 32)))
                            mstore(82, mload(add(src, 64)))
                            src := add(src, 96)
                        }
                        default {
                            calldatacopy(50, cursor, 48)
                            cursor := add(cursor, 48)
                        }
                    }
                    default {
                        calldatacopy(2, cursor, 48)
                        cursor := add(cursor, 48)
                        mstore(50, mload(add(src, 32)))
                        mstore(82, mload(add(src, 64)))
                        src := add(src, 96)
                    }
                    mstore(dest, shr(1, id))
                    mstore(add(dest, 32), keccak256(0, 98))
                    mstore8(0, 0x81)
                    mstore(add(dest, 64), keccak256(0, 98))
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
                    eq(shr(128, mload(add(base, 64))), shr(128, calldataload(add(root, 32))))
                ),
                iszero(gt(cursor, add(proof.offset, proof.length)))
            ) { result := sub(cursor, proof.offset) }
        }
    }
}
