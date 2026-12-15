// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {P2SpxRecursivePrecomputed as C} from "../generated/P2SpxRecursivePrecomputed.sol";
import {K384Multiproof as Merkle} from "./K384Multiproof.sol";
import {RecursiveAir as A} from "./RecursiveAir.sol";
import {GoldilocksExt3 as F} from "./GoldilocksExt3.sol";
import {GoldilocksExt2 as G} from "./GoldilocksExt2.sol";
import {Cubic as U} from "./Cubic.sol";

library OuterFri {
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
        uint256[17] factor;
        uint256[8] roots;
        uint256[3] twists;
    }

    // main root, quotient root, 120 OOD words, three FRI roots, final polynomial and nonce
    function authenticate(bytes calldata p, uint256[] memory draws, Merkle.Level[5] memory levels)
        private
        pure
        returns (bool)
    {
        uint256 at = 4664;
        for (uint256 j; j < 5; ++j) {
            // forge-lint: disable-next-line(incorrect-shift)
            uint256 size = j < 2 ? 16777216 : 16777216 >> (3 * (j - 1));
            if (j == 1) levels[j] = Merkle.Level(levels[0].ids, levels[0].count, at, size, 168);
            else levels[j] = Merkle.positions(draws, size, j == 0 ? 552 : 192, at);
            at = Merkle.read(p, levels[j], j < 2 ? j * 48 : 2976 + 48 * (j - 2));
            if (at == 0) return false;
        }
        return at == p.length;
    }

    function prepare(bytes calldata p, Challenges memory challenges) private pure returns (Deep memory d) {
        d.w = 6304;
        d.hz = U.mulBase(challenges.z, ROOT_15);
        assembly ("memory-safe") {
            function pack(a, b, c) -> r { r := or(shl(128, a), or(shl(64, b), c)) }
            function powers(dst, rho) -> last {
                let x := shr(128, rho)
                let y := and(shr(64, rho), MASK)
                let z := and(rho, MASK)
                let a := 1
                let b := 0
                let c := 0
                for { let end := add(dst, 2432) } lt(dst, end) { dst := add(dst, 32) } {
                    mstore(dst, a)
                    mstore(add(dst, 2432), b)
                    mstore(add(dst, 4864), c)
                    let u := mod(add(mul(a, x), shl(1, add(mul(b, z), mul(c, y)))), P)
                    let v := mod(add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z))), P)
                    c := mod(add(add(mul(a, z), mul(b, y)), mul(c, x)), P)
                    a := u
                    b := v
                }
                last := pack(a, b, c)
            }
            function horner(src, n, rho) -> value {
                let x := shr(128, rho)
                let y := and(shr(64, rho), MASK)
                let z := and(rho, MASK)
                let a := 0
                let b := 0
                let c := 0
                // Both opening counts are even. Two cubic Horner
                // steps fit below 2^198 before reducing each lane.
                for { let i := add(src, mul(n, 24)) } gt(i, src) {} {
                    i := sub(i, 48)
                    {
                        let k := calldataload(add(i, 24))
                        let u := add(shr(192, k), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y)))))
                        let v := add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z))))
                        c := add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                        a := u
                        b := v
                    }
                    let k := calldataload(i)
                    let u := mod(add(shr(192, k), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)
                    let v := mod(add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))), P)
                    c := mod(add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                    a := u
                    b := v
                }
                value := pack(a, b, c)
            }
            function weight(w, i) -> v {
                let ptr := add(w, shl(5, i))
                v := pack(mload(ptr), mload(add(ptr, 2432)), mload(add(ptr, 4864)))
            }
            let rho := mload(add(challenges, 64))
            let w := mload(d)
            let twists := mload(add(d, 256))
            mstore(twists, powers(w, rho))
            mstore(add(twists, 32), weight(w, 52))
            mstore(add(twists, 64), weight(w, 51))
            mstore(add(d, 32), horner(add(p.offset, 96), 76, rho))
            mstore(add(d, 64), horner(add(p.offset, 1920), 44, rho))
        }
        d.ah = F.mul(d.ah, d.twists[0]);
        A.unpackPoly(p, 3120);
        d.roots[0] = 1;
        for (uint256 i = 1; i < 8; ++i) {
            d.roots[i] = mulmod(d.roots[i - 1], ROOT_3, P);
        }
        denominators(d, challenges);
    }

    // Batch the 17 points and 17 base-field norms. The non-base-field
    // challenge guarantees both linear factors of every denominator are nonzero.
    function denominators(Deep memory d, Challenges memory challenges) private pure {
        {
            uint256[96] memory powers = A.powers(ROOT_24);
            for (uint256 i; i < 17; ++i) {
                d.points[i] = A.point(powers, challenges.draws[i]);
            }
        }
        uint256[17] memory prefix;
        uint256[17] memory norms;
        uint256 product = 1;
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
            function factor(x, z, h, linear) -> value, norm {
                let a, b, c := denominator(x, z, h)
                let u := mod(add(mul(a, a), shl(1, mul(sub(P, b), c))), P)
                let v := mod(add(shl(1, mul(c, c)), mul(sub(P, a), b)), P)
                let w := mod(add(mul(b, b), mul(sub(P, a), c)), P)
                norm := mod(add(mul(a, u), shl(1, add(mul(b, w), mul(c, v)))), P)
                a := add(x, shr(128, linear))
                b := and(shr(64, linear), MASK)
                c := and(linear, MASK)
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
                let v, n := factor(x, mload(add(challenges, 32)), mload(add(d, 96)), mload(add(challenges, 96)))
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
        private
        pure
        returns (uint256 main, uint256 shifted)
    {
        uint256 src;
        assembly ("memory-safe") { src := add(p.offset, at) }
        (main, shifted) = C.rows(src, d.twists);
        assembly ("memory-safe") {
            // NEXT comprises three contiguous runs. Compute each dot once.
            // Multiplying by rho^(next_start - start) gives its shifted sum.
            function addQuotient(w, q, v) -> value {
                let a := shr(128, v)
                let b := and(shr(64, v), MASK)
                let z := and(v, MASK)
                for { let end := add(w, 224) } lt(w, end) { w := add(w, 32) } {
                    let word := calldataload(q)
                    q := add(q, 24)
                    let x := shr(192, word)
                    let y := and(shr(128, word), MASK)
                    let h := and(shr(64, word), MASK)
                    let r := mload(w)
                    let s := mload(add(w, 2432))
                    let t := mload(add(w, 4864))
                    a := add(a, add(mul(r, x), shl(1, add(mul(s, h), mul(t, y)))))
                    b := add(b, add(add(mul(r, y), mul(s, x)), shl(1, mul(t, h))))
                    z := add(z, add(add(mul(r, h), mul(s, y)), mul(t, x)))
                }
                value := or(shl(128, mod(a, P)), or(shl(64, mod(b, P)), mod(z, P)))
            }
            main := addQuotient(add(mload(d), 2208), add(p.offset, quotient), main)
        }
    }

    function deep(bytes calldata p, Challenges memory c, Deep memory d, uint256 at, uint256 quotient, uint256 index)
        private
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
            function combine(u, v, st, ch, i) -> res {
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
                res := or(
                    shl(128, mod(add(mul(r, l), shl(1, add(mul(s, n), mul(t, m)))), P)),
                    or(
                        shl(64, mod(add(add(mul(r, m), mul(s, l)), shl(1, mul(t, n))), P)),
                        mod(add(add(mul(r, n), mul(s, m)), mul(t, l)), P)
                    )
                )
            }
            result := combine(a, b, d, c, shl(5, index))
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
                value = deep(p, c, d, pos, levels[1].start + ((pos - levels[0].start) * 168) / 552, index);
            }
            uint256 inverse = d.inv[index];
            uint256 x = d.points[index];
            for (uint256 j; j < 3; ++j) {
                uint256 at = Merkle.offset(levels[j + 2], id);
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
            return value == A.horner(x);
        }
    }

    function verify(bytes calldata p, Challenges memory c) internal pure returns (bool) {
        Merkle.Level[5] memory levels;
        if (!authenticate(p, c.draws, levels)) return false;
        Deep memory d = prepare(p, c);
        for (uint256 i; i < 17; ++i) {
            if (!check(p, c, d, levels, i)) return false;
        }
        return true;
    }
}
