// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";
import {GoldilocksExt2 as G} from "stark-lib/GoldilocksExt2.sol";
import {Cubic as U} from "stark-lib/Cubic.sol";
import {RecursiveAir as A} from "stark-lib/RecursiveAir.sol";
import {IQuorumWrapBinding, L1Derived} from "../src/IQuorumEvaluator.sol";
import {QuorumSaltedFri as Fri} from "../src/QuorumSaltedFri.sol";
import {QuorumWire as Wire} from "../src/QuorumWire.sol";
import {QuorumPrecomputed as C} from "../src/generated/QuorumPrecomputed.sol";

/// Public columns on phase three. Registers 0..3 select a phase, 4..82
/// repeat on the query period, 83..88 are sparse, 89..118 are constants.
// Frozen v0.5.0 binding. Only the contract name and relative imports differ.
contract QuorumWrapBindingV050 is IQuorumWrapBinding {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;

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
                // Peel a possible odd point, then process pairs.
                if and(sub(end, start), 32) {
                    let n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(start, or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
                    out := mulmod(out, n, P)
                    x := mulmod(x, step, P)
                    start := add(start, 32)
                }
                for {} lt(start, end) { start := add(start, 64) } {
                    {
                        let n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                        mstore(start, or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
                        out := mulmod(out, n, P)
                        x := mulmod(x, step, P)
                    }
                    let n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(add(start, 32), or(shl(128, x), or(shl(64, mulmod(out, x, P)), n)))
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
                let limit := add(start, 1792)
                for { let i := start } lt(i, limit) { i := add(i, 32) } {
                    let x := mload(i)
                    if lt(add(i, 64), limit) { mstore(add(i, 64), mulmod(x, 0x3fffffffc000, P)) }
                    let n := mod(add(a, mul(x, add(b, mul(x, sub(c, x))))), P)
                    mstore(i, or(shl(128, x), or(shl(64, mulmod(product, x, P)), n)))
                    product := mulmod(product, n, P)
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
                for { let i := add(base, shl(5, mload(base))) } gt(i, base) { i := sub(i, 32) } {
                    let v := mload(i)
                    let k := mulmod(remaining, and(shr(64, v), MASK), P)
                    remaining := mulmod(remaining, and(v, MASK), P)
                    let x := shr(128, v)
                    v := shl(128, mulmod(k, add(a0, mul(x, add(b0, mul(x, c0)))), P))
                    v := or(v, shl(64, mulmod(k, add(a1, mul(x, add(b1, mul(x, c1)))), P)))
                    mstore(i, or(v, mulmod(k, add(a2, mul(x, add(b2, mul(x, c2)))), P)))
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
                    let v := mload(add(dst, first))
                    for { let j := add(first, stride) } iszero(gt(j, last)) { j := add(j, stride) } {
                        v := times(v, rho)
                        mstore(add(dst, j), v)
                    }
                }
                function horner(src, n, rho) -> result {
                    let x := shr(128, rho)
                    let y := and(shr(64, rho), MASK)
                    let z := and(rho, MASK)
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
                    for {} gt(i, src) {} {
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
                for { let j := 0 } lt(j, 96) { j := add(j, 32) } {
                    let a := mload(add(m, j))
                    let b := mload(add(add(m, j), 96))
                    let c := mload(add(add(m, j), 192))
                    mstore(d, add(mload(d), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))))
                    mstore(add(d, 96), add(mload(add(d, 96)), add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))))
                    mstore(add(d, 192), add(mload(add(d, 192)), add(add(mul(a, z), mul(b, y)), mul(c, x))))
                    d := add(d, 32)
                }
            }
            function baseRows(r, weights, l, n, col) {
                let tmp := mload(64)
                mstore(64, add(tmp, 288))
                calldatacopy(tmp, calldatasize(), 288)
                let w := add(weights, shl(5, col))
                // Both base trees have at least one full block. Accumulate
                // the head and continuation selectors on this same pass.
                let h := mul(mload(l), iszero(iszero(col)))
                mstore(add(r, 480), add(mload(add(r, 480)), shr(128, h)))
                mstore(add(r, 512), add(mload(add(r, 512)), and(shr(64, h), MASK)))
                mstore(add(r, 544), add(mload(add(r, 544)), and(h, MASK)))
                // The first iteration cancels these subtractions modulo 2^256.
                // Only subsequent blocks contribute to the continuation sums.
                let a := sub(mload(add(r, 576)), shr(128, h))
                let b := sub(mload(add(r, 608)), and(shr(64, h), MASK))
                let c := sub(mload(add(r, 640)), and(h, MASK))
                for { let k := 0 } lt(k, n) { k := add(k, 6) } {
                    h := mload(l)
                    triple(tmp, h, mload(w))
                    a := add(a, shr(128, h))
                    b := add(b, and(shr(64, h), MASK))
                    c := add(c, and(h, MASK))
                    w := add(w, 192)
                    l := add(l, 32)
                }
                mstore(add(r, 576), a)
                mstore(add(r, 608), b)
                mstore(add(r, 640), c)
                r := add(r, 2784)
                for { let k := 0 } lt(k, 6) { k := add(k, 1) } {
                    combine(add(r, mul(288, k)), tmp, mload(add(weights, shl(5, k))))
                }
            }
            let r := mload(add(t, 352))
            let l := add(add(mload(add(t, 32)), 32), shl(5, mload(tree)))
            let width := mload(add(tree, 64))
            let n := sub(width, mod(width, 6))
            let weights := add(mload(add(t, 128)), 32)
            let col := 0
            switch i
            case 1 { col := 185 }
            case 2 { col := 244 }
            case 3 { col := 251 }
            let j := 0
            if lt(i, 2) {
                baseRows(r, weights, l, n, col)
                j := n
                l := add(l, shl(5, div(n, 6)))
            }
            for {} iszero(gt(j, width)) { j := add(j, 6) } {
                let w := mload(l)
                {
                    let dstPtr := add(r, add(480, mul(96, iszero(and(eq(i, 1), iszero(j))))))
                    mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                    mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                    mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                }
                if gt(i, 1) {
                    {
                        let dstPtr := add(r, 6240)
                        mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                    }
                }
                if and(and(lt(i, 4), iszero(and(eq(i, 3), eq(j, 24)))), or(gt(i, 1), eq(j, n))) {
                    for { let k := 0 } lt(k, 6) { k := add(k, add(1, mul(2, gt(i, 1)))) } {
                        if iszero(lt(add(j, k), width)) { break }
                        let pos := add(j, k)
                        if gt(i, 1) { pos := div(pos, 3) }
                        triple(add(add(r, 2784), mul(k, 288)), w, mload(add(weights, shl(5, add(col, pos)))))
                    }
                }
                if eq(j, n) {
                    let tail := sub(width, n)
                    {
                        let dstPtr := add(add(r, 2208), mul(96, tail))
                        mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                    }
                    for { let k := tail } lt(k, 6) { k := add(k, 1) } {
                        {
                            let dstPtr := add(add(r, 1632), mul(k, 96))
                            mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                            mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                            mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                        }
                    }
                }
                l := add(l, 32)
            }
        }
    }

    function _query(State memory t, bytes calldata p) private pure {
        t.r[4] = A.wide(t.periodic[0]);
        bytes memory indices = C.L1B_NEXT;
        assembly ("memory-safe") {
            // Sum path weights on the stack. Path lengths are at most
            // 24, so sums fit in 69 bits and bit-weighted sums in 88.
            function path(r, l, end, bit, depth) {
                let a := 0
                let b := 0
                let c := 0
                let x := 0
                let y := 0
                let z := 0
                for {} lt(l, end) { l := add(l, 32) } {
                    let v := mload(l)
                    let h := shr(128, v)
                    let k := and(shr(64, v), MASK)
                    let u := and(v, MASK)
                    a := add(a, h)
                    b := add(b, k)
                    c := add(c, u)
                    x := add(x, shl(bit, h))
                    y := add(y, shl(bit, k))
                    z := add(z, shl(bit, u))
                    bit := mod(add(bit, 1), depth)
                }
                mstore(add(r, 672), add(mload(add(r, 672)), a))
                mstore(add(r, 704), add(mload(add(r, 704)), b))
                mstore(add(r, 736), add(mload(add(r, 736)), c))
                mstore(add(r, 864), add(mload(add(r, 864)), x))
                mstore(add(r, 896), add(mload(add(r, 896)), y))
                mstore(add(r, 928), add(mload(add(r, 928)), z))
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
            for { let i := 0 } lt(i, mload(trees)) { i := add(i, 1) } {
                let tree := mload(add(add(trees, 32), shl(5, i)))
                let depth := mload(add(tree, 96))
                let end := add(q, shl(5, mload(add(tree, 32))))
                let bit := mul(6, lt(i, 4))
                let l := sub(end, shl(5, depth))
                {
                    let dstPtr := add(r, 768)
                    let weight := mload(l)
                    mstore(dstPtr, add(mload(dstPtr), shr(128, weight)))
                    mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, weight), MASK)))
                    mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(weight, MASK)))
                }
                path(r, l, end, bit, depth)
                let w := mload(end)
                {
                    let dstPtr := add(r, 960)
                    mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                    mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                    mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                }
                if gt(i, 2) {
                    {
                        let dstPtr := add(r, add(6336, mul(96, gt(i, 3))))
                        mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                    }
                }
                if eq(add(i, 1), mload(trees)) {
                    {
                        let dstPtr := add(r, 6528)
                        mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                    }
                }
                let ptr := add(p.offset, mul(48, sub(add(i, iszero(i)), 1)))
                for { let j := 0 } lt(j, 48) { j := add(j, 8) } {
                    let v := calldataload(add(ptr, j))
                    if eq(i, 1) { v := mload(add(add(mload(add(t, 320)), 32), j)) }
                    {
                        let dstPtr := add(add(r, 1056), mul(12, j))
                        let scalar := shr(192, v)
                        mstore(dstPtr, add(mload(dstPtr), mul(scalar, shr(128, w))))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), mul(scalar, and(shr(64, w), MASK))))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), mul(scalar, and(w, MASK))))
                    }
                }
            }
        }
        for (uint256 i; i < t.trees.length; ++i) {
            _leaf(t, i, t.trees[i]);
            if (i != 1) _saltControls(t, i, t.trees[i]);
        }
    }

    function _saltControls(State memory t, uint256 i, Tree memory tree) private pure {
        uint256 layer = t.m == 4 ? 3 : t.m == 16 ? 4 : 5;
        uint256 oracle = i < 4 ? (i == 0 ? 1 : i) << 8 : 0x400 + i - 4;
        uint256 tag = 0x51000000 + (layer << 16) + oracle;
        assembly ("memory-safe") {
            function accumulate(r, j, w, k) {
                let dst := add(r, mul(add(4, j), 96))
                mstore(dst, add(mload(dst), mul(k, shr(128, w))))
                mstore(add(dst, 32), add(mload(add(dst, 32)), mul(k, and(shr(64, w), MASK))))
                mstore(add(dst, 64), add(mload(add(dst, 64)), mul(k, and(w, MASK))))
            }
            let r := mload(add(t, 352))
            let base := add(mload(add(t, 32)), 32)
            let prefix := add(base, shl(5, sub(mload(tree), 1)))
            let w := mload(prefix)
            accumulate(r, 1, w, 1)
            accumulate(r, 4, w, 1)
            accumulate(r, 5, w, sub(tag, 1))
            accumulate(r, 14, w, 1)
            accumulate(r, 20, w, mload(add(tree, 64)))
            if eq(i, 3) { accumulate(r, 4, mload(add(prefix, 160)), 1) }
            let end := add(base, shl(5, mload(add(tree, 32))))
            let ptr := sub(end, shl(5, mload(add(tree, 96))))
            for { let k := 1 } lt(ptr, end) {
                ptr := add(ptr, 32)
                k := shl(1, k)
            } {
                accumulate(r, 77, mload(ptr), k)
            }
        }
    }

    function _controls(State memory t) private pure {
        assembly ("memory-safe") {
            let r := add(mload(add(t, 352)), 6624)
            let q := add(mload(add(t, 32)), 32)
            let trees := mload(add(t, 192))
            {
                let dstPtr := r
                let weight := mload(add(q, shl(5, mload(add(mload(add(trees, 64)), 32)))))
                mstore(dstPtr, add(mload(dstPtr), shr(128, weight)))
                mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, weight), MASK)))
                mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(weight, MASK)))
            }
            for { let i := 4 } lt(i, mload(trees)) { i := add(i, 1) } {
                let tree := mload(add(add(trees, 32), shl(5, i)))
                let p := add(q, shl(5, mload(tree)))
                let short := eq(mload(add(tree, 64)), 12)
                let end := add(p, sub(160, mul(96, short)))
                for { let j := 0 } iszero(gt(p, end)) {
                    p := add(p, 32)
                    j := add(j, 1)
                } {
                    let w := mload(p)
                    let dest := j
                    if short { dest := add(add(j, j), 1) }
                    {
                        let dstPtr := add(add(r, 96), mul(dest, 96))
                        mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                    }
                    {
                        let dstPtr := add(add(r, 288), mul(i, 96))
                        mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                    }
                    if short {
                        {
                            let dstPtr := add(r, 1056)
                            mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                            mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                            mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                        }
                    }
                }
                {
                    let dstPtr := add(r, 1152)
                    let weight := mload(add(q, shl(5, mload(add(tree, 32)))))
                    let scalar := shl(mload(add(tree, 96)), 1)
                    mstore(dstPtr, add(mload(dstPtr), mul(scalar, shr(128, weight))))
                    mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), mul(scalar, and(shr(64, weight), MASK))))
                    mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), mul(scalar, and(weight, MASK))))
                }
                {
                    let dstPtr := add(r, 1248)
                    let weight := mload(end)
                    mstore(dstPtr, add(mload(dstPtr), shr(128, weight)))
                    mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, weight), MASK)))
                    mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(weight, MASK)))
                }
                {
                    let dstPtr := add(r, 1248)
                    let weight := mload(add(end, 32))
                    mstore(dstPtr, add(mload(dstPtr), shr(128, weight)))
                    mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, weight), MASK)))
                    mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(weight, MASK)))
                }
                if iszero(short) {
                    {
                        let dstPtr := add(r, 1248)
                        let weight := mload(add(end, 64))
                        mstore(dstPtr, add(mload(dstPtr), shr(128, weight)))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, weight), MASK)))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(weight, MASK)))
                    }
                }
            }
        }
    }

    function _draws(State memory t, bytes calldata p, L1Derived calldata derived) private pure {
        _controls(t);

        _applyDraws(t, derived, p);
    }

    function _applyDraws(State memory t, L1Derived calldata derived, bytes calldata p) private pure {
        uint256[96] memory powers = A.powers(t.generator);
        uint256 rounds = t.bits - 12;
        unchecked {
            for (uint256 j; j < 28; ++j) {
                uint256 id = derived.draws[j];
                uint256 x = A.point(powers, id);
                assembly ("memory-safe") {
                    let d := mload(add(t, 352))
                    let slot := add(add(mload(add(t, 64)), 32), shl(6, j))
                    let w := mload(slot)
                    {
                        let dstPtr := add(d, 7968)
                        mstore(dstPtr, add(mload(dstPtr), shr(128, w)))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), and(shr(64, w), MASK)))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), and(w, MASK)))
                    }
                    {
                        let dstPtr := add(d, 8064)
                        let scalar := id
                        mstore(dstPtr, add(mload(dstPtr), mul(scalar, shr(128, w))))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), mul(scalar, and(shr(64, w), MASK))))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), mul(scalar, and(w, MASK))))
                    }
                    {
                        let dstPtr := add(d, 8064)
                        let weight := mload(add(slot, 32))
                        let scalar := and(id, 0x7ffff)
                        mstore(dstPtr, add(mload(dstPtr), mul(scalar, shr(128, weight))))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), mul(scalar, and(shr(64, weight), MASK))))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), mul(scalar, and(weight, MASK))))
                    }
                    {
                        let dstPtr := add(d, 8160)
                        let scalar := x
                        mstore(dstPtr, add(mload(dstPtr), mul(scalar, shr(128, w))))
                        mstore(add(dstPtr, 32), add(mload(add(dstPtr, 32)), mul(scalar, and(shr(64, w), MASK))))
                        mstore(add(dstPtr, 64), add(mload(add(dstPtr, 64)), mul(scalar, and(w, MASK))))
                    }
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

                    let w := mload(add(add(mload(add(t, 64)), 32), shl(6, j)))
                    triple(add(mload(add(t, 352)), 8256), w, value)
                }
            }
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
        _draws(t, data, derived);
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
