// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";
import {GoldilocksExt2 as G} from "stark-lib/GoldilocksExt2.sol";
import {Cubic as U} from "stark-lib/Cubic.sol";
import {RecursiveAir as A} from "stark-lib/RecursiveAir.sol";
import {IQuorumWrapBinding, L1Derived} from "./IQuorumEvaluator.sol";
import {QuorumSaltedFri as Fri} from "./QuorumSaltedFri.sol";
import {QuorumWire as Wire} from "./QuorumWire.sol";
import {QuorumPrecomputed as C} from "./generated/QuorumPrecomputed.sol";

/// Public columns on phase three. Registers 0..3 select a phase, 4..82
/// repeat on the query period, 83..88 are sparse, 89..118 are constants.
contract QuorumWrapBinding is IQuorumWrapBinding {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;

    // Separate the two outer limbs from the middle one for carry-free sums.
    uint256 private constant E = 0xffffffffffffffff0000000000000000ffffffffffffffff;
    uint256 private constant M1 = 0xffffffffffffffff0000000000000000;
    uint256 private constant LOW128 = 0xffffffffffffffffffffffffffffffff;

    struct Tree {
        uint256 start;
        uint256 end;
        uint256 width;
        uint256 depth;
    }

    struct State {
        uint256[119] r;
        uint256[] periodic;
        uint256[] sparse;
        uint256 generator;
        uint256[] w;
        uint256 shift;
        Tree[] trees;
        uint256 m;
        uint256 bits;
        uint256 slots;
        bytes vk;
        uint256[267] sums;
    }

    function _layout(State memory t) private pure {
        unchecked {
            uint256 d = t.bits;
            t.trees = new Tree[](t.m == 4 ? 7 : 8);
            uint256 pos = 1;
            for (uint256 i; i < t.trees.length; ++i) {
                uint256 width = i == 0 ? 185 : i == 1 ? 59 : i == 2 ? 21 : i == 3 ? 27 : i == 7 && t.m == 16 ? 12 : 24;
                uint256 depth = i == 1 ? 19 : i < 4 ? d : i == 7 ? 12 : d - 3 * (i - 3);
                if (i != 1) ++pos;
                uint256 end = pos + width / 6 + 1 + depth;
                t.trees[i] = Tree(pos, end, width, depth);
                pos = end + 1;
            }
            t.slots = t.m == 4 ? 206 : t.m == 16 ? 235 : 243;
            assert(pos == t.slots);
        }
    }

    function _points(State memory t) private pure {
        unchecked {
            t.periodic = new uint256[](t.slots);
            // 28 query starts interleaved with 28 fixed-root checks.
            uint256[] memory s = new uint256[](56);
            s[0] = 1;
            s[1] = A.pow(0x1544ef2335d17997, t.trees[1].end);

            t.sparse = s;
        }
    }

    // adj(x-w) is quadratic in w. Precompute its product with (x^n-1)/n.
    // norm(x-w) is cubic over the base field. Batch just these scalar inverses.
    function _weights(uint256 x, uint256 bits) private pure returns (uint256[6] memory poly) {
        unchecked {
            uint256 a = x >> 128;
            uint256 b = (x >> 64) & MASK;
            uint256 c = x & MASK;
            uint256 u = addmod(a * a, P - mulmod(b + b, c, P), P);
            uint256 v = addmod(2 * c * c, P - mulmod(a, b, P), P);
            uint256 w = addmod(b * b, P - mulmod(a, c, P), P);
            uint256 f = U.mulBase(U.sub(A.squareN(x, bits), A.ONE), P - ((P - 1) >> bits));

            poly[0] = F.mul(f, F.pack(u, v, w));
            poly[1] = F.mul(f, F.pack((P - a) * 2 % P, b, c));
            poly[2] = f;
            poly[3] = (a * u + 2 * (b * w + c * v)) % P;
            poly[4] = P - (3 * u) % P;
            poly[5] = 3 * a % P;
        }
    }

    function _batch(uint256[] memory points, uint256[6] memory poly, uint256 product) private pure returns (uint256) {
        assembly ("memory-safe") {
            // Generate the geometric sequences as we accumulate the
            // product. The output array temporarily packs x, x*prefix and
            // norm into a single word, avoiding a separate scratch array.
            function run(start, end, x, step, coeff, v) -> out {
                let a := mload(add(coeff, 96))
                let b := mload(add(coeff, 128))
                let c := add(P, mload(add(coeff, 160)))
                out := v
                // Periodic lengths 206, 235 and 243 all have a two-point
                // remainder after the optional leading point.
                if and(sub(end, start), 32) {
                    let n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(start, or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
                    out := mulmod(out, n, P)
                    x := mulmod(x, step, P)
                    start := add(start, 32)
                }
                {
                    let n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(start, or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
                    out := mulmod(out, n, P)
                    x := mulmod(x, step, P)
                    n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(add(start, 32), or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
                    out := mulmod(out, n, P)
                    x := mulmod(x, step, P)
                    start := add(start, 64)
                }
                for {} lt(start, end) { start := add(start, 128) } {
                    let n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(start, or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
                    out := mulmod(out, n, P)
                    x := mulmod(x, step, P)
                    n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(add(start, 32), or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
                    out := mulmod(out, n, P)
                    x := mulmod(x, step, P)
                    n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(add(start, 64), or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
                    out := mulmod(out, n, P)
                    x := mulmod(x, step, P)
                    n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(add(start, 96), or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
                    out := mulmod(out, n, P)
                    x := mulmod(x, step, P)
                }
            }
            let start := add(points, 32)
            let end := add(start, shl(5, mload(points)))
            switch gt(mload(points), 56)
            case 1 { product := run(start, end, 1, 0xbf79143ce60ca966, poly, product) }
            default {
                // Interleave the segment starts and fixed-root points.
                let a := mload(add(poly, 96))
                let b := mload(add(poly, 128))
                let c := add(P, mload(add(poly, 160)))
                let x := mload(start)
                let y := mload(add(start, 32))
                for {} lt(start, end) { start := add(start, 64) } {
                    let n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(start, or(shl(128, x), or(shl(64, mulmod(product, x, P)), n)))
                    product := mulmod(product, n, P)
                    x := mulmod(x, 0x3fffffffc000, P)
                    n := mod(add(a, mul(y, add(b, mul(y, sub(c, y))))), P)
                    mstore(add(start, 32), or(shl(128, y), or(shl(64, mulmod(product, y, P)), n)))
                    product := mulmod(product, n, P)
                    y := mulmod(y, 0x3fffffffc000, P)
                }
            }
        }
        return product;
    }

    function _evaluateAll(uint256[] memory points, uint256[6] memory poly, uint256 product)
        private
        pure
        returns (uint256)
    {
        assembly ("memory-safe") {
            function evaluateAll(base, coeff, inv) -> remaining {
                let a0 := shr(128, mload(coeff))
                let a1 := and(shr(64, mload(coeff)), MASK)
                let a2 := and(mload(coeff), MASK)
                let b0 := shr(128, mload(add(coeff, 32)))
                let b1 := and(shr(64, mload(add(coeff, 32))), MASK)
                let b2 := and(mload(add(coeff, 32)), MASK)
                let c0 := shr(128, mload(add(coeff, 64)))
                let c1 := and(shr(64, mload(add(coeff, 64))), MASK)
                let c2 := and(mload(add(coeff, 64)), MASK)
                remaining := inv
                let i := add(base, shl(5, mload(base)))
                if and(mload(base), 1) {
                    let v := mload(i)
                    let k := mulmod(remaining, and(shr(64, v), MASK), P)
                    remaining := mulmod(remaining, and(v, MASK), P)
                    let x := shr(128, v)
                    v := shl(128, mulmod(k, add(a0, mul(x, add(b0, mul(x, c0)))), P))
                    v := or(v, shl(64, mulmod(k, add(a1, mul(x, add(b1, mul(x, c1)))), P)))
                    mstore(i, or(v, mulmod(k, add(a2, mul(x, add(b2, mul(x, c2)))), P)))
                    i := sub(i, 32)
                }
                for {} gt(i, base) { i := sub(i, 64) } {
                    {
                        let v := mload(i)
                        let k := mulmod(remaining, and(shr(64, v), MASK), P)
                        remaining := mulmod(remaining, and(v, MASK), P)
                        let x := shr(128, v)
                        v := shl(128, mulmod(k, add(a0, mul(x, add(b0, mul(x, c0)))), P))
                        v := or(v, shl(64, mulmod(k, add(a1, mul(x, add(b1, mul(x, c1)))), P)))
                        mstore(i, or(v, mulmod(k, add(a2, mul(x, add(b2, mul(x, c2)))), P)))
                    }
                    let v := mload(sub(i, 32))
                    let k := mulmod(remaining, and(shr(64, v), MASK), P)
                    remaining := mulmod(remaining, and(v, MASK), P)
                    let x := shr(128, v)
                    v := shl(128, mulmod(k, add(a0, mul(x, add(b0, mul(x, c0)))), P))
                    v := or(v, shl(64, mulmod(k, add(a1, mul(x, add(b1, mul(x, c1)))), P)))
                    mstore(sub(i, 32), or(v, mulmod(k, add(a2, mul(x, add(b2, mul(x, c2)))), P)))
                }
            }
            product := evaluateAll(points, poly, product)
        }
        return product;
    }

    // Three independent words per register. The linear sums fit in 139 bits.
    // The factored leaves add at most 5 * 40 triple products per lane (< 2^200).
    function _reduce(State memory t) private pure {
        uint256[267] memory sums = t.sums;
        uint256[119] memory r = t.r;
        assembly ("memory-safe") {
            for { let i := 160 } lt(i, 2848) { i := add(i, 32) } {
                let d := add(sums, mul(i, 3))
                mstore(
                    add(r, i),
                    or(shl(170, mod(mload(d), P)), or(shl(85, mod(mload(add(d, 32)), P)), mod(mload(add(d, 64)), P)))
                )
            }
        }
    }

    function _constant(uint256[119] memory r, uint256 i, uint256 v) private pure {
        assembly ("memory-safe") {
            let d := add(r, shl(5, i))
            mstore(d, shl(170, shr(128, v)))
            mstore(add(d, 32), shl(170, and(shr(64, v), MASK)))
            mstore(add(d, 64), shl(170, and(v, MASK)))
        }
    }

    function _constants(State memory t, bytes calldata p, L1Derived calldata d) private pure {
        unchecked {
            t.w = new uint256[](297);

            uint256 sumA;
            uint256 sumB;
            assembly ("memory-safe") {
                function pack(a, b, c) -> r { r := or(shl(128, a), or(shl(64, b), c)) }
                function times(u, v) -> r {
                    let a := shr(128, u)
                    let b := and(shr(64, u), MASK)
                    let c := and(u, MASK)
                    let x := shr(128, v)
                    let y := and(shr(64, v), MASK)
                    let z := and(v, MASK)
                    r := pack(
                        mod(add(mul(a, x), shl(1, add(mul(b, z), mul(c, y)))), P),
                        mod(add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z))), P),
                        mod(add(add(mul(a, z), mul(b, y)), mul(c, x)), P)
                    )
                }
                // The first two leaves only need every sixth power, except
                // for the short final blocks. Fill just those positions.
                function powers(dst, first, last, stride, rho) {
                    let x := shr(128, rho)
                    let y := and(shr(64, rho), MASK)
                    let z := and(rho, MASK)
                    let twiceZ := shl(1, z)
                    let seed := mload(add(dst, first))
                    let a := shr(128, seed)
                    let b := and(shr(64, seed), MASK)
                    let c := and(seed, MASK)
                    // Each unreduced limb is at most five 64-by-64 products (< 2^131).
                    let end := add(dst, last)
                    for { let j := add(add(dst, first), stride) } iszero(gt(j, end)) { j := add(j, stride) } {
                        let u := mod(add(mul(a, x), shl(1, add(mul(b, z), mul(c, y)))), P)
                        let v := mod(add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)), P)
                        c := mod(add(add(mul(a, z), mul(b, y)), mul(c, x)), P)
                        a := u
                        b := v
                        mstore(j, or(shl(128, a), or(shl(64, b), c)))
                    }
                }
                function horner(src, n, rho) -> result {
                    let x := shr(128, rho)
                    let y := and(shr(64, rho), MASK)
                    let z := and(rho, MASK)
                    let twiceZ := shl(1, z)
                    let a := 0
                    let b := 0
                    let c := 0
                    // A transcript always has 64-bit limbs. Preserve the old
                    // wrapping arithmetic for direct calls with oversized rho.
                    let crossMod := P
                    if gt(x, MASK) { crossMod := not(0) }
                    // Seed with the top two (38) or three (259) terms so
                    // that the remaining count is a multiple of four.
                    let i := sub(add(src, mul(n, 24)), 48)
                    if and(n, 1) {
                        i := sub(i, 24)
                        let k := calldataload(add(i, 48))
                        a := shr(192, k)
                        b := and(shr(128, k), MASK)
                        c := and(shr(64, k), MASK)
                    }
                    // With M = 2^64, reducing the first cross sum bounds
                    // (a,b,c) by (M²+3M, 4M², 3M²), hence each < 2^130.
                    // The next step is at most 15M³ + 3M² + M < 2^196.
                    // Always reduce all three limbs before the next pair.
                    {
                        {
                            let k := calldataload(add(i, 24))
                            let cross := mod(add(mul(b, z), mul(c, y)), crossMod)
                            let u := add(shr(192, k), add(mul(a, x), shl(1, cross)))
                            let v := add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)))
                            c := add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                            a := u
                            b := v
                        }
                        let k := calldataload(i)
                        let u := mod(add(shr(192, k), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)
                        let v := mod(add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ))), P)
                        c := mod(add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                        a := u
                        b := v
                    }
                    for {} gt(i, src) {} {
                        i := sub(i, 96)
                        {
                            {
                                let k := calldataload(add(i, 72))
                                let cross := mod(add(mul(b, z), mul(c, y)), crossMod)
                                let u := add(shr(192, k), add(mul(a, x), shl(1, cross)))
                                let v := add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)))
                                c := add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                                a := u
                                b := v
                            }
                            let k := calldataload(add(i, 48))
                            let u := mod(add(shr(192, k), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)
                            let v := mod(add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ))), P)
                            c := mod(add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                            a := u
                            b := v
                        }
                        {
                            let k := calldataload(add(i, 24))
                            let cross := mod(add(mul(b, z), mul(c, y)), crossMod)
                            let u := add(shr(192, k), add(mul(a, x), shl(1, cross)))
                            let v := add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)))
                            c := add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                            a := u
                            b := v
                        }
                        let k := calldataload(i)
                        let u := mod(add(shr(192, k), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)
                        let v := mod(add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ))), P)
                        c := mod(add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                        a := u
                        b := v
                    }
                    result := pack(a, b, c)
                }
                let dst := add(mload(add(t, 128)), 32)
                let rho := calldataload(add(d, 32))
                mstore(dst, shl(128, 1))
                powers(dst, 0, 192, 32, rho)
                let step := mload(add(dst, 192))
                // Main blocks start at 0, fixed blocks at 185. Store every
                // power from the fixed tail through the shifted openings.
                powers(dst, 192, mul(180, 32), 192, step)
                powers(dst, mul(180, 32), mul(185, 32), 32, rho)
                powers(dst, mul(185, 32), mul(239, 32), 192, step)
                powers(dst, mul(239, 32), mul(296, 32), 32, rho)
                sumA := horner(add(p.offset, 336), 259, rho)
                sumB := times(horner(add(p.offset, add(336, mul(259, 24))), 38, rho), mload(add(dst, mul(259, 32))))
            }
            uint256 z = d.z;
            _constant(t.r, 89, z);
            _constant(t.r, 92, U.mulBase(z, t.shift));
            _constant(t.r, 95, d.linear);
            _constant(t.r, 116, d.eta);
            _constant(t.r, 98, sumA);
            _constant(t.r, 101, sumB);
            for (uint256 i; i < 4; ++i) {
                _constant(t.r, 104 + 3 * i, d.beta[i]);
            }
        }
    }

    // Factor complete base-field blocks by rho^6. Each of three columns
    // of the resulting tensor is then multiplied by the six lane powers.
    function _leaf(State memory t, uint256 i, Tree memory tree) private pure {
        assembly ("memory-safe") {
            function triple(d, w, v) {
                let wx := shr(128, w)
                let y := and(shr(64, w), MASK)
                let z := and(w, MASK)
                {
                    let k := shr(128, v)
                    mstore(d, add(mload(d), mul(k, wx)))
                    mstore(add(d, 32), add(mload(add(d, 32)), mul(k, y)))
                    mstore(add(d, 64), add(mload(add(d, 64)), mul(k, z)))
                }
                {
                    let k := and(shr(64, v), MASK)
                    mstore(add(d, 96), add(mload(add(d, 96)), mul(k, wx)))
                    mstore(add(d, 128), add(mload(add(d, 128)), mul(k, y)))
                    mstore(add(d, 160), add(mload(add(d, 160)), mul(k, z)))
                }
                {
                    let k := and(v, MASK)
                    mstore(add(d, 192), add(mload(add(d, 192)), mul(k, wx)))
                    mstore(add(d, 224), add(mload(add(d, 224)), mul(k, y)))
                    mstore(add(d, 256), add(mload(add(d, 256)), mul(k, z)))
                }
            }

            function combine(d, m, v) {
                let x := shr(128, v)
                let y := and(shr(64, v), MASK)
                let z := and(v, MASK)
                column(d, m, x, y, z)
                column(add(d, 32), add(m, 32), x, y, z)
                column(add(d, 64), add(m, 64), x, y, z)
            }
            function column(d, m, x, y, z) {
                let a := mload(m)
                let b := mload(add(m, 96))
                let c := mload(add(m, 192))
                mstore(d, add(mload(d), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))))
                mstore(add(d, 96), add(mload(add(d, 96)), add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))))
                mstore(add(d, 192), add(mload(add(d, 192)), add(add(mul(a, z), mul(b, y)), mul(c, x))))
            }
            // Keep the 3x3 outer product on the stack in two passes.
            // Each sum contains at most 30 products of 64-bit limbs.
            function firstRows(tmp, w, l, end) {
                let ax := 0
                let ay := 0
                let az := 0
                let bx := 0
                let by := 0
                let bz := 0
                for {} lt(l, end) {
                    l := add(l, 32)
                    w := add(w, 192)
                } {
                    let h := mload(l)
                    let a := shr(128, h)
                    let b := and(shr(64, h), MASK)
                    let v := mload(w)
                    let k := shr(128, v)
                    ax := add(ax, mul(a, k))
                    bx := add(bx, mul(b, k))
                    k := and(shr(64, v), MASK)
                    ay := add(ay, mul(a, k))
                    by := add(by, mul(b, k))
                    k := and(v, MASK)
                    az := add(az, mul(a, k))
                    bz := add(bz, mul(b, k))
                }
                mstore(tmp, ax)
                mstore(add(tmp, 32), bx)
                mstore(add(tmp, 96), ay)
                mstore(add(tmp, 128), by)
                mstore(add(tmp, 192), az)
                mstore(add(tmp, 224), bz)
            }
            function lastRow(tmp, w, l, end) -> even, middle {
                let cx := 0
                let cy := 0
                let cz := 0
                for {} lt(l, end) {
                    l := add(l, 32)
                    w := add(w, 192)
                } {
                    let h := mload(l)
                    even := add(even, and(h, E))
                    middle := add(middle, and(h, M1))
                    let c := and(h, MASK)
                    let v := mload(w)
                    cx := add(cx, mul(c, shr(128, v)))
                    cy := add(cy, mul(c, and(shr(64, v), MASK)))
                    cz := add(cz, mul(c, and(v, MASK)))
                }
                mstore(add(tmp, 64), cx)
                mstore(add(tmp, 160), cy)
                mstore(add(tmp, 256), cz)
            }
            function baseRows(r, weights, l, end, col) {
                let tmp := mload(64)
                // Temporary scratch. The two passes write all nine words before combine.
                {
                    let w := add(weights, shl(5, col))
                    firstRows(tmp, w, l, end)
                    let even, middle := lastRow(tmp, w, l, end)
                    // Only the fixed tree starts with a head instead of a continuation.
                    if col {
                        let head := mload(l)
                        addWeight(add(r, 480), head)
                        even := sub(even, and(head, E))
                        middle := sub(middle, and(head, M1))
                    }
                    addRows(add(r, 576), even, middle)
                }
                r := add(r, 2784)
                for { let k := 0 } lt(k, 6) { k := add(k, 1) } {
                    combine(add(r, mul(288, k)), tmp, mload(add(weights, shl(5, k))))
                }
            }
            function addWeight(dst, w) {
                mstore(dst, add(mload(dst), shr(128, w)))
                mstore(add(dst, 32), add(mload(add(dst, 32)), and(shr(64, w), MASK)))
                mstore(add(dst, 64), add(mload(add(dst, 64)), and(w, MASK)))
            }
            function addRows(dst, even, middle) {
                mstore(dst, add(mload(dst), shr(128, even)))
                mstore(add(dst, 32), add(mload(add(dst, 32)), shr(64, middle)))
                mstore(add(dst, 64), add(mload(add(dst, 64)), and(even, LOW128)))
            }
            // Reuse the leaf sum for the FRI controls. A full group has
            // six selectors (one beyond the last row), a short group only
            // the odd three. The final selector starts the boundary sum.
            function friControls(r, index, l, last, even, middle) {
                let dst := add(r, 6720)
                let boundary := add(r, 7872)
                switch eq(sub(last, l), 64)
                case 1 {
                    addWeight(add(dst, 96), mload(l))
                    addWeight(add(dst, 288), mload(add(l, 32)))
                    addWeight(add(dst, 480), mload(last))
                    addRows(add(r, 7680), even, middle)
                }
                default {
                    last := add(last, 32)
                    let extra := mload(last)
                    even := add(even, and(extra, E))
                    middle := add(middle, and(extra, M1))
                    addWeight(dst, mload(l))
                    addWeight(add(dst, 96), mload(add(l, 32)))
                    addWeight(add(dst, 192), mload(add(l, 64)))
                    addWeight(add(dst, 288), mload(add(l, 96)))
                    addWeight(add(dst, 384), mload(add(l, 128)))
                    addWeight(add(dst, 480), extra)
                    addWeight(boundary, mload(add(last, 64)))
                }
                addRows(add(add(r, 6912), mul(index, 96)), even, middle)
                addWeight(boundary, mload(last))
                addWeight(boundary, mload(add(last, 32)))
            }
            function extensionRows(r, index, l, last, weights) {
                // Every extension/FRI row contributes to both selectors.
                // Sum at most five rows, including the final padding row.
                let even := 0
                let middle := 0
                for { let ptr := l } iszero(gt(ptr, last)) { ptr := add(ptr, 32) } {
                    let w := mload(ptr)
                    even := add(even, and(w, E))
                    middle := add(middle, and(w, M1))
                }
                addRows(add(r, 576), even, middle)
                addRows(add(r, 6240), even, middle)
                switch lt(index, 4)
                case 0 { friControls(r, index, l, last, even, middle) }
                default {
                    // Two cubic columns per full row. Only tree 2 contributes
                    // its last column. Tree 3 ends with a salt control.
                    let v := add(weights, shl(5, add(244, mul(7, eq(index, 3)))))
                    for {} lt(l, last) { l := add(l, 32) } {
                        let w := mload(l)
                        triple(add(r, 2784), w, mload(v))
                        triple(add(r, 3648), w, mload(add(v, 32)))
                        v := add(v, 64)
                    }
                    if eq(index, 2) { triple(add(r, 2784), mload(last), mload(v)) }
                }
            }
            let r := mload(add(t, 352))
            let l := add(add(mload(add(t, 32)), 32), shl(5, mload(tree)))
            let width := mload(add(tree, 64))
            let tail := mod(width, 6)
            let weights := add(mload(add(t, 128)), 32)
            let last := add(l, shl(5, div(width, 6)))
            switch lt(i, 2)
            case 1 {
                // Both base trees have a five-element tail.
                let col := mul(i, 185)
                let n := sub(width, tail)
                baseRows(r, weights, l, last, col)
                let w := mload(last)
                addWeight(add(r, 576), w)
                let v := add(weights, shl(5, add(col, n)))
                for { let dst := add(r, 2784) } lt(dst, add(r, 4224)) { dst := add(dst, 288) } {
                    triple(dst, w, mload(v))
                    v := add(v, 32)
                }
            }
            default {
                extensionRows(r, i, l, last, weights)
            }
            let w := mload(last)
            addWeight(add(add(r, 2208), mul(96, tail)), w)
            for { let dst := add(add(r, 1632), mul(96, tail)) } lt(dst, add(r, 2208)) { dst := add(dst, 96) } {
                addWeight(dst, w)
            }
        }
    }

    function _query(State memory t, bytes calldata p) private pure {
        t.r[4] = A.wide(t.periodic[0]);
        bytes memory indices = C.L1B_NEXT;
        assembly ("memory-safe") {
            function addPacked(d, even, middle) {
                mstore(d, add(mload(d), shr(128, even)))
                mstore(add(d, 32), add(mload(add(d, 32)), shr(64, middle)))
                mstore(add(d, 64), add(mload(add(d, 64)), and(even, LOW128)))
            }
            // Split the path into a prefix A and a (possibly empty) six-bit
            // suffix B. Weight each from bit zero, then rotate just the totals.
            // At most 24 terms shifted by <= 23 give lanes < 2^92. The high
            // outer limb ends below 2^220 and the middle below 2^156.
            function path(r, l, end, depth, i) {
                let rotation := mul(6, lt(i, 4))
                let split := sub(end, shl(5, rotation))
                let even := 0
                let middle := 0
                let ae := 0
                let am := 0
                for { let bit := 0 } lt(l, split) {
                    l := add(l, 32)
                    bit := add(bit, 1)
                } {
                    let v := mload(l)
                    let e := and(v, E)
                    let m := and(v, M1)
                    even := add(even, e)
                    middle := add(middle, m)
                    ae := add(ae, shl(bit, e))
                    am := add(am, shl(bit, m))
                }
                let be := 0
                let bm := 0
                for { let bit := 0 } lt(l, end) {
                    l := add(l, 32)
                    bit := add(bit, 1)
                } {
                    let v := mload(l)
                    let e := and(v, E)
                    let m := and(v, M1)
                    even := add(even, e)
                    middle := add(middle, m)
                    be := add(be, shl(bit, e))
                    bm := add(bm, shl(bit, m))
                }
                addPacked(add(r, 672), even, middle)
                addPacked(add(r, 864), add(shl(rotation, ae), be), add(shl(rotation, am), bm))
                if iszero(eq(i, 1)) {
                    let shift := sub(depth, rotation)
                    addPacked(add(r, 7776), add(ae, shl(shift, be)), add(am, shl(shift, bm)))
                }
            }
            function accumulate(dst, w, k) {
                mstore(dst, add(mload(dst), mul(k, shr(128, w))))
                mstore(add(dst, 32), add(mload(add(dst, 32)), mul(k, and(shr(64, w), MASK))))
                mstore(add(dst, 64), add(mload(add(dst, 64)), mul(k, and(w, MASK))))
            }
            function prefixControls(r, q, tree, i, tag) {
                let prefix := add(q, shl(5, sub(mload(tree), 1)))
                let w := mload(prefix)
                let oracle := add(0x400, sub(i, 4))
                if lt(i, 4) { oracle := shl(8, add(i, iszero(i))) }
                accumulate(add(r, 480), w, 1)
                accumulate(add(r, 768), w, 1)
                accumulate(add(r, 864), w, sub(add(tag, oracle), 1))
                accumulate(add(r, 1728), w, 1)
                accumulate(add(r, 2304), w, mload(add(tree, 64)))
                if eq(i, 3) { accumulate(add(r, 768), mload(add(prefix, 160)), 1) }
            }
            function triple(d, w, v) {
                let wx := shr(128, w)
                let y := and(shr(64, w), MASK)
                let z := and(w, MASK)
                {
                    let k := shr(128, v)
                    mstore(d, add(mload(d), mul(k, wx)))
                    mstore(add(d, 32), add(mload(add(d, 32)), mul(k, y)))
                    mstore(add(d, 64), add(mload(add(d, 64)), mul(k, z)))
                }
                {
                    let k := and(shr(64, v), MASK)
                    mstore(add(d, 96), add(mload(add(d, 96)), mul(k, wx)))
                    mstore(add(d, 128), add(mload(add(d, 128)), mul(k, y)))
                    mstore(add(d, 160), add(mload(add(d, 160)), mul(k, z)))
                }
                {
                    let k := and(v, MASK)
                    mstore(add(d, 192), add(mload(add(d, 192)), mul(k, wx)))
                    mstore(add(d, 224), add(mload(add(d, 224)), mul(k, y)))
                    mstore(add(d, 256), add(mload(add(d, 256)), mul(k, z)))
                }
            }

            // The six root limbs form two consecutive three-column blocks.
            function roots(r, w, hi, lo) {
                triple(add(r, 1056), w, shr(64, hi))
                triple(add(r, 1344), w, shr(64, lo))
            }

            let r := mload(add(t, 352))
            let q := add(mload(add(t, 32)), 32)
            let trees := mload(add(t, 192))
            let weights := add(add(mload(add(t, 128)), 32), mul(259, 32))
            for { let j := 0 } lt(j, mload(indices)) { j := add(j, 1) } {
                let col := byte(0, mload(add(add(indices, 32), j)))
                let start := 2
                if iszero(lt(col, 244)) {
                    col := mul(sub(col, 244), 3)
                    start := mload(mload(add(trees, 96)))
                }
                let l := mload(add(q, shl(5, add(start, div(col, 6)))))
                triple(add(add(r, 4512), mul(mod(col, 6), 288)), l, mload(add(weights, shl(5, j))))
            }
            let m := mload(add(t, 224))
            let tag := add(0x51030000, shl(16, add(gt(m, 4), gt(m, 16))))
            for { let i := 0 } lt(i, mload(trees)) { i := add(i, 1) } {
                let tree := mload(add(add(trees, 32), shl(5, i)))
                let depth := mload(add(tree, 96))
                let end := add(q, shl(5, mload(add(tree, 32))))
                let l := sub(end, shl(5, depth))
                accumulate(add(r, 768), mload(l), 1)
                path(r, l, end, depth, i)
                let w := mload(end)
                accumulate(add(r, 960), w, 1)
                if gt(i, 2) { accumulate(add(r, add(6336, mul(96, gt(i, 3)))), w, 1) }
                if eq(add(i, 1), mload(trees)) { accumulate(add(r, 6528), w, 1) }
                switch i
                case 1 {
                    accumulate(add(r, 6624), w, 1)
                    let ptr := add(mload(add(t, 320)), 32)
                    roots(r, w, mload(ptr), mload(add(ptr, 24)))
                }
                default {
                    prefixControls(r, q, tree, i, tag)
                    if gt(i, 3) { accumulate(add(r, 7776), w, shl(depth, 1)) }
                    let ptr := add(p.offset, mul(48, sub(add(i, iszero(i)), 1)))
                    roots(r, w, calldataload(ptr), calldataload(add(ptr, 24)))
                }
            }
        }
        for (uint256 i; i < t.trees.length; ++i) {
            _leaf(t, i, t.trees[i]);
        }
    }

    function _applyDraws(State memory t, L1Derived calldata derived, bytes calldata p) private pure {
        uint256[96] memory powers = A.powers(t.generator);
        uint256 rounds = t.bits - 12;
        uint256[267] memory d = t.sums;
        uint256[] memory sparse = t.sparse;
        uint256 even;
        uint256 middle;
        unchecked {
            for (uint256 j; j < 28; ++j) {
                uint256 id = derived.draws[j];
                uint256 x = A.point(powers, id);
                uint256 w;
                assembly ("memory-safe") {
                    let slot := add(add(sparse, 32), shl(6, j))
                    w := mload(slot)
                    even := add(even, and(w, E))
                    middle := add(middle, and(w, M1))
                    {
                        let other := mload(add(slot, 32))
                        let low := and(id, 0x7ffff)
                        let a := add(mul(id, shr(128, w)), mul(low, shr(128, other)))
                        let b := add(mul(id, and(shr(64, w), MASK)), mul(low, and(shr(64, other), MASK)))
                        let c := add(mul(id, and(w, MASK)), mul(low, and(other, MASK)))
                        mstore(add(d, 8064), add(mload(add(d, 8064)), a))
                        mstore(add(d, 8096), add(mload(add(d, 8096)), b))
                        mstore(add(d, 8128), add(mload(add(d, 8128)), c))
                    }
                    mstore(add(d, 8160), add(mload(add(d, 8160)), mul(x, shr(128, w))))
                    mstore(add(d, 8192), add(mload(add(d, 8192)), mul(x, and(shr(64, w), MASK))))
                    mstore(add(d, 8224), add(mload(add(d, 8224)), mul(x, and(w, MASK))))
                    // 9, 11 or 12 squarings. Only the arity-four
                    // final group stops after the second square.
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    x := mulmod(x, x, P)
                    if gt(rounds, 9) {
                        x := mulmod(x, x, P)
                        x := mulmod(x, x, P)
                        if eq(rounds, 12) { x := mulmod(x, x, P) }
                    }
                }
                uint256 value = Fri.finalValue(p, Wire.L1_FINAL_START, x);
                assembly ("memory-safe") {
                    function triple(dst, weight, v) {
                        let wx := shr(128, weight)
                        let y := and(shr(64, weight), MASK)
                        let z := and(weight, MASK)
                        {
                            let k := shr(128, v)
                            mstore(dst, add(mload(dst), mul(k, wx)))
                            mstore(add(dst, 32), add(mload(add(dst, 32)), mul(k, y)))
                            mstore(add(dst, 64), add(mload(add(dst, 64)), mul(k, z)))
                        }
                        {
                            let k := and(shr(64, v), MASK)
                            mstore(add(dst, 96), add(mload(add(dst, 96)), mul(k, wx)))
                            mstore(add(dst, 128), add(mload(add(dst, 128)), mul(k, y)))
                            mstore(add(dst, 160), add(mload(add(dst, 160)), mul(k, z)))
                        }
                        {
                            let k := and(v, MASK)
                            mstore(add(dst, 192), add(mload(add(dst, 192)), mul(k, wx)))
                            mstore(add(dst, 224), add(mload(add(dst, 224)), mul(k, y)))
                            mstore(add(dst, 256), add(mload(add(dst, 256)), mul(k, z)))
                        }
                    }

                    triple(add(d, 8256), w, value)
                }
            }
        }
        // Only draws contribute to register 83. Each of its 28-term sums fits in 69 bits.
        assembly ("memory-safe") {
            mstore(add(d, 7968), shr(128, even))
            mstore(add(d, 8000), shr(64, middle))
            mstore(add(d, 8032), and(even, LOW128))
        }
    }

    function _binding(bytes calldata data, uint256 m, uint256 z, L1Derived calldata derived)
        private
        pure
        returns (uint256[119] memory)
    {
        require(
            (m == 4 || m == 16 || m == 32) && data.length == Wire.CONTEXT_BYTES && F.isCanonical(z) && (z & MASK) != 0
        );
        State memory t;
        t.m = m;
        t.bits = m == 4 ? 21 : m == 16 ? 23 : 24;
        t.vk = m == 4 ? C.QUORUM_VK_4 : m == 16 ? C.QUORUM_VK_16 : C.QUORUM_VK_32;
        t.generator = m == 4 ? 0xf502aef532322654 : m == 16 ? 0xea9d5a1336fbc98b : 0x86cdcc31c307e171;
        t.shift = m == 4 ? 0xf6b2cffe2306baac : m == 16 ? 0xabd0a6e8aa3d8a0e : 0x81281a7b05f9beac;
        _layout(t);
        _points(t);
        uint256 y = U.mulBase(z, 0xe4ce2f3569f8ec06);
        {
            uint256[6] memory periodic = _weights(A.squareN(y, 5), 8);
            uint256[6] memory sparse = _weights(y, 13);
            uint256 product = _batch(t.periodic, periodic, 1);
            product = _batch(t.sparse, sparse, product);
            // All norms are canonical and nonzero.
            // forge-lint: disable-next-line(unsafe-typecast)
            product = _evaluateAll(t.sparse, sparse, G.inverse(uint64(product)));
            _evaluateAll(t.periodic, periodic, product);
        }
        uint256 phase = A.squareN(z, 13);
        for (uint256 i; i < 4; ++i) {
            t.r[i] =
                A.wide(U.mulBase(F.mul(U.add(A.ONE, phase), U.add(A.ONE, F.mul(phase, phase))), P - ((P - 1) >> 2)));
            phase = U.mulBase(phase, 0xfffeffff00000001);
        }
        _constants(t, data, derived);
        _query(t, data);
        _applyDraws(t, derived, data);
        _reduce(t);
        return t.r;
    }

    /// The caller validates context limbs and recomputes the L1 transcript.
    function evaluate(bytes calldata ctx9032, uint256 m, uint256 z2, L1Derived calldata derived)
        external
        pure
        returns (uint256[119] memory)
    {
        return _binding(ctx9032, m, z2, derived);
    }
}
