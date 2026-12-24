// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumFp4Field as F} from "./QuorumFp4Field.sol";
import {QuorumFp4Precomputed as C} from "./generated/QuorumFp4Precomputed.sol";

library QuorumFp4SaltedFri {
    struct Challenges {
        uint256 alpha;
        uint256 z;
        uint256 rho;
        uint256 linear;
        uint256 eta;
        uint256[3] beta;
        uint256[] draws;
        uint8 bits;
    }

    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;

    // As in K384Multiproof, use the unused suffix as an insertion sentinel.
    // Main and joint use coset-major storage for both L2 domains.
    function positions(uint256[] memory draws, uint256 size, uint256 width, uint256 start, bool cosets)
        internal
        pure
        returns (Merkle.Level memory l)
    {
        l = Merkle.Level(new uint256[](draws.length), 0, start, size, width);
        assembly ("memory-safe") {
            let base := add(mload(l), 32)
            let end := base
            let limit := add(add(draws, 32), shl(5, mload(draws)))
            for { let d := add(draws, 32) } lt(d, limit) { d := add(d, 32) } {
                let id := and(mload(d), sub(size, 1))
                if cosets {
                    let b := shr(15, size)
                    id := or(shl(15, and(id, sub(b, 1))), div(id, b))
                }
                mstore(end, size)
                let ptr := base
                for {} lt(mload(ptr), id) { ptr := add(ptr, 32) } {}
                if eq(mload(ptr), id) { continue }
                mcopy(add(ptr, 32), ptr, sub(end, ptr))
                mstore(ptr, id)
                end := add(end, 32)
            }
            mstore(add(l, 32), shr(5, sub(end, base)))
        }
    }

    function index(Merkle.Level memory l, uint256 draw, bool cosets) internal pure returns (uint256 i) {
        assembly ("memory-safe") {
            let size := mload(add(l, 96))
            let id := and(draw, sub(size, 1))
            if cosets {
                let b := shr(15, size)
                id := or(shl(15, and(id, sub(b, 1))), div(id, b))
            }
            let ptr := add(mload(l), 32)
            let end := mload(add(l, 32))
            // Lower bound among at most 26 projected leaf indices.
            for { let bit := 16 } bit { bit := shr(1, bit) } {
                let j := add(i, bit)
                if iszero(gt(j, end)) {
                    if lt(mload(add(ptr, shl(5, sub(j, 1)))), id) { i := j }
                }
            }
            if iszero(lt(i, end)) { revert(0, 0) }
            if iszero(eq(mload(add(ptr, shl(5, i))), id)) { revert(0, 0) }
        }
    }

    function authenticate(bytes calldata p, Challenges memory c, Merkle.Level[5] memory levels)
        internal
        pure
        returns (bool)
    {
        uint256 at = 6136;
        uint256 size = uint256(1) << c.bits;
        for (uint256 j; j < 5; ++j) {
            if (j >= 2) size >>= 3;
            if (j == 1) levels[j] = Merkle.Level(levels[0].ids, levels[0].count, at, size, 320);
            else levels[j] = positions(c.draws, size, j == 0 ? 712 : 288, at, j == 0);
            at = read(p, levels[j], j, j < 2 ? j * 48 : 3904 + 48 * (j - 2));
            if (at == 0) return false;
        }
        return at == p.length;
    }

    struct Deep {
        uint256[119] powers;
        uint256 current;
        uint256 shifted;
        uint256 hz;
        uint256[8] roots;
        uint256[476] limbs;
    }

    function prepare(bytes calldata p, Challenges memory c) private pure returns (Deep memory d) {
        uint256[119] memory powers = d.powers;
        uint256 dst;
        assembly ("memory-safe") { dst := powers }
        (d.current, d.shifted) = F.prepare(p, 96, 93, 119, c.rho, dst);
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
                d.roots[i] = mulmod(d.roots[i - 1], C.ROOT_3, P);
            }
        }
    }

    // Base columns need only four scalar products per power. At most
    // 85 products per lane (< 2^135), so reduce just once per sum.
    function dots(bytes calldata p, uint256 main, Deep memory d) private pure returns (uint256 a, uint256 h) {
        uint256[476] memory limbs = d.limbs;
        assembly ("memory-safe") {
            function dot(src, w, n, gap) -> value {
                let u := 0
                let v := 0
                let r := 0
                let t := 0
                let end := add(w, shl(7, n))
                for {} iszero(gt(add(w, 512), end)) { w := add(w, 512) } {
                    if eq(w, gap) { src := add(src, 472) }
                    let k := shr(192, calldataload(add(src, 0)))
                    u := add(u, mul(k, mload(add(w, 0))))
                    v := add(v, mul(k, mload(add(w, 32))))
                    r := add(r, mul(k, mload(add(w, 64))))
                    t := add(t, mul(k, mload(add(w, 96))))
                    k := shr(192, calldataload(add(src, 8)))
                    u := add(u, mul(k, mload(add(w, 128))))
                    v := add(v, mul(k, mload(add(w, 160))))
                    r := add(r, mul(k, mload(add(w, 192))))
                    t := add(t, mul(k, mload(add(w, 224))))
                    k := shr(192, calldataload(add(src, 16)))
                    u := add(u, mul(k, mload(add(w, 256))))
                    v := add(v, mul(k, mload(add(w, 288))))
                    r := add(r, mul(k, mload(add(w, 320))))
                    t := add(t, mul(k, mload(add(w, 352))))
                    k := shr(192, calldataload(add(src, 24)))
                    u := add(u, mul(k, mload(add(w, 384))))
                    v := add(v, mul(k, mload(add(w, 416))))
                    r := add(r, mul(k, mload(add(w, 448))))
                    t := add(t, mul(k, mload(add(w, 480))))
                    src := add(src, 32)
                }
                for {} lt(w, end) { w := add(w, 128) } {
                    let k := shr(192, calldataload(src))
                    u := add(u, mul(k, mload(w)))
                    v := add(v, mul(k, mload(add(w, 32))))
                    r := add(r, mul(k, mload(add(w, 64))))
                    t := add(t, mul(k, mload(add(w, 96))))
                    src := add(src, 8)
                }
                value := or(or(shl(192, mod(u, P)), shl(128, mod(v, P))), or(shl(64, mod(r, P)), mod(t, P)))
            }
            main := add(p.offset, main)
            a := dot(main, limbs, 85, 0)
            // codegen asserts NEXT_COLS = 0..11, 71..84. Jump over
            // the 59 intervening columns after the third group of four.
            h := dot(main, add(limbs, 11904), 26, add(limbs, 13440))
        }
    }

    function deep(bytes calldata p, Challenges memory c, Deep memory d, uint256 x, uint256 main, uint256 joint)
        internal
        pure
        returns (uint256)
    {
        (uint256 a, uint256 h) = dots(p, main, d);
        unchecked {
            for (uint256 i; i < 8; ++i) {
                a = F.add(a, F.mul(d.powers[85 + i], F.load(p, joint + 32 * i)));
            }
        }
        x = F.fromBase(x);
        uint256 u = F.sub(x, c.z);
        uint256 v = F.sub(x, d.hz);
        a = F.mul(F.sub(a, d.current), v);
        h = F.mul(F.sub(h, d.shifted), u);
        uint256 factor = F.mul(c.eta, F.add(x, c.linear));
        factor = F.mul(factor, F.inverse(F.mul(u, v)));
        return F.add(F.load(p, joint + 256), F.mul(factor, F.add(a, h)));
    }

    // Radix-eight inverse DFT from QuorumSaltedFri, with 32-byte rows.
    function fold(uint256 at, uint256 ratio) internal pure returns (uint256 acc) {
        uint256 scratch;
        assembly ("memory-safe") {
            // Four-point IFFT with stride two. Inputs are below 2^50 P.
            // omega4^-1 = -2^48. Biases avoid unsigned wrap and vanish mod P.
            function four(dst, a, b, c, d) {
                let u := add(a, c)
                let v := add(b, d)
                mstore(dst, add(u, v))
                mstore(add(dst, 512), sub(add(shl(52, P), u), v))
                let k := sub(add(shl(102, P), a), c)
                let l := shl(48, b)
                let h := shl(48, d)
                mstore(add(dst, 256), sub(add(k, h), l))
                mstore(add(dst, 768), sub(add(k, l), h))
            }
            function pair(src) -> sum, diff {
                let lo := shr(192, calldataload(src))
                let hi := shr(192, calldataload(add(src, 128)))
                sum := add(lo, hi)
                diff := sub(add(P, lo), hi)
            }
            function lane(dst, src) {
                let a, e := pair(src)
                let b, f := pair(add(src, 32))
                let c, g := pair(add(src, 64))
                let d, h := pair(add(src, 96))
                four(dst, a, b, c, d)
                four(add(dst, 128), e, sub(shl(40, f), shl(8, f)), shl(48, sub(shl(1, P), g)), shl(24, h))
            }
            scratch := mload(64)
            lane(scratch, at)
            lane(add(scratch, 32), add(at, 8))
            lane(add(scratch, 64), add(at, 16))
            lane(add(scratch, 96), add(at, 24))
        }
        // A DFT coefficient fits in 167 bits. Multiply by a canonical
        // limb and reduce after summing each output (< 2^236).
        assembly ("memory-safe") {
            function horner(p, z) -> result {
                let x := shr(192, z)
                let y := and(shr(128, z), MASK)
                let u := and(shr(64, z), MASK)
                let v := and(z, MASK)
                let i := add(p, 896)
                let a := mload(i)
                let b := mload(add(i, 32))
                let c := mload(add(i, 64))
                let d := mload(add(i, 96))
                for {} gt(i, p) {} {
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
                let inv := 0xdfffffff20000001
                result := or(
                    or(shl(192, mulmod(a, inv, P)), shl(128, mulmod(b, inv, P))),
                    or(shl(64, mulmod(c, inv, P)), mulmod(d, inv, P))
                )
            }
            acc := horner(scratch, ratio)
        }
    }

    function check(bytes calldata p, Challenges memory c, Deep memory d, Merkle.Level[5] memory levels, uint256 id)
        private
        pure
        returns (bool)
    {
        uint256 x = mulmod(7, F.fpPow(c.bits == 26 ? C.ROOT_26 : C.ROOT_16, id), P);
        unchecked {
            uint256 v;
            {
                uint256 i = index(levels[0], id, true);
                v = deep(p, c, d, x, levels[0].start + 32 + 712 * i, levels[1].start + 32 + 320 * i);
            }
            (, uint256 inv) = F.fpInv(x);
            for (uint256 j; j < 3; ++j) {
                Merkle.Level memory l = levels[j + 2];
                uint256 at = l.start + 32 + index(l, id, false) * 288;
                uint256 lane = (id / l.size) & 7;
                if (F.load(p, at + 32 * lane) != v) return false;
                assembly ("memory-safe") { at := add(p.offset, at) }
                v = fold(at, F.scale(c.beta[j], mulmod(inv, d.roots[lane], P)));
                assembly ("memory-safe") {
                    function eighth(t) -> r {
                        r := mulmod(t, t, P)
                        r := mulmod(r, r, P)
                        r := mulmod(r, r, P)
                    }
                    x := eighth(x)
                    inv := eighth(inv)
                }
            }
            return v == F.polynomial(p, 4048, 65, x);
        }
    }

    function verify(bytes calldata p, Challenges memory c) internal pure returns (bool) {
        Merkle.Level[5] memory levels;
        if (c.eta == 0 || !authenticate(p, c, levels)) return false;
        Deep memory d = prepare(p, c);
        for (uint256 i; i < c.draws.length; ++i) {
            if (!check(p, c, d, levels, c.draws[i])) return false;
        }
        return true;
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

        // At most 26 nodes. hashLeaves initializes all three words of each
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
        uint256 tag = tree == 0 ? 0x52060100 : tree == 1 ? 0x52060300 : 0x52060400 + tree - 2;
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
