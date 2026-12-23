// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumFp4Field as F} from "./QuorumFp4Field.sol";
import {QuorumFp4Precomputed as C} from "./generated/QuorumFp4Precomputed.sol";

import {QuorumFp4SaltedFri as Common} from "./QuorumFp4SaltedFri.sol";

library QuorumCompact128Fri {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant ROOT_4 = 17293822564807737345;

    function authenticate(bytes calldata p, Common.Challenges memory c, Merkle.Level[4] memory levels)
        internal
        pure
        returns (bool)
    {
        uint256 at = 8104;
        uint256 size = uint256(1) << c.bits;
        for (uint256 j; j < 4; ++j) {
            if (j >= 2) size >>= 4;
            if (j == 1) levels[j] = Merkle.Level(levels[0].ids, levels[0].count, at, size, 288);
            else levels[j] = Common.positions(c.draws, size, j == 0 ? 680 : 512, at, j == 0);
            at = read(p, levels[j], j, j < 2 ? j * 40 : 3888 + 40 * (j - 2));
            if (at == 0) return false;
        }
        return at == p.length;
    }

    function prepare(bytes calldata p, Common.Challenges memory c) private pure returns (Common.Deep memory d) {
        uint256[119] memory powers = d.powers;
        uint256 dst;
        assembly ("memory-safe") { dst := powers }
        (d.current, d.shifted) = F.prepare(p, 80, 93, 119, c.rho, dst);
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
                d.roots[i] = mulmod(d.roots[i - 1], ROOT_4, P);
            }
        }
    }

    // Evaluate the two degree-seven interpolants on the even and odd
    // cosets. At t, the selector for the even coset is (1 + t^8)/2.
    function fold(uint256 at, uint256 t) private pure returns (uint256) {
        uint256 even = radixEight(at, t);
        uint256 odd = radixEight(at + 32, F.scale(t, 1 << 36)); // inverse 16th root
        uint256 u = F.mul(t, t);
        u = F.mul(u, u);
        u = F.mul(u, u);
        return F.scale(F.add(F.add(even, odd), F.mul(u, F.sub(even, odd))), 0x7fffffff80000001);
    }

    // Radix-eight inverse DFT from QuorumSaltedFri, with stride two.
    function radixEight(uint256 at, uint256 ratio) private pure returns (uint256 acc) {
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
                let hi := shr(192, calldataload(add(src, 256)))
                sum := add(lo, hi)
                diff := sub(add(P, lo), hi)
            }
            function lane(dst, src) {
                let a, e := pair(src)
                let b, f := pair(add(src, 64))
                let c, g := pair(add(src, 128))
                let d, h := pair(add(src, 192))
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

    function check(
        bytes calldata p,
        Common.Challenges memory c,
        Common.Deep memory d,
        Merkle.Level[4] memory levels,
        uint256 id
    ) private pure returns (bool) {
        uint256 x = mulmod(7, F.fpPow(C.ROOT_25, id), P);
        unchecked {
            uint256 v;
            {
                uint256 i = Common.index(levels[0], id, true);
                v = Common.deep(p, c, d, x, levels[0].start + 680 * i, levels[1].start + 288 * i);
            }
            (, uint256 inv) = F.fpInv(x);
            for (uint256 j; j < 2; ++j) {
                Merkle.Level memory l = levels[j + 2];
                uint256 at = l.start + Common.index(l, id, false) * 512;
                uint256 lane = (id / l.size) & 15;
                if (F.load(p, at + 32 * lane) != v) return false;
                assembly ("memory-safe") { at := add(p.offset, at) }
                v = fold(at, F.scale(c.beta[j], mulmod(inv, lane < 8 ? d.roots[lane] : P - d.roots[lane - 8], P)));
                assembly ("memory-safe") {
                    function sixteenth(t) -> r {
                        r := mulmod(t, t, P)
                        r := mulmod(r, r, P)
                        r := mulmod(r, r, P)
                        r := mulmod(r, r, P)
                    }
                    x := sixteenth(x)
                    inv := sixteenth(inv)
                }
            }
            return v == F.polynomial(p, 3968, 129, x);
        }
    }

    function verify(bytes calldata p, Common.Challenges memory c) internal pure returns (bool) {
        Merkle.Level[4] memory levels;
        if (c.eta == 0 || !authenticate(p, c, levels)) return false;
        Common.Deep memory d = prepare(p, c);
        for (uint256 i; i < c.draws.length; ++i) {
            if (!check(p, c, d, levels, c.draws[i])) return false;
        }
        return true;
    }

    /// K320 uses 32 bytes from the first Keccak branch and eight from the second.
    function read(bytes calldata proof, Merkle.Level memory l, uint256 tree, uint256 root)
        internal
        pure
        returns (uint256 result)
    {
        uint256 count = l.count;
        if (l.width < 32) revert();
        uint256 cursor = l.start + count * l.width;
        if (count == 0 || cursor > proof.length || root + 40 > proof.length) return 0;

        // At most 22 nodes. hashLeaves initializes all three words of each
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
        uint256 tag = tree == 0 ? 0x52070100 : tree == 1 ? 0x52070300 : 0x52070400 + tree - 2;
        return (0x8001 << 240) | (tag << 208) | ((width >> 3) << 112);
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
                if (!Merkle.canonical(proof[at:at + width])) return false;
                uint256 id = ids[i];
                assembly ("memory-safe") {
                    let dest := add(add(nodes, 32), mul(i, 96))
                    mstore(dest, id)
                    let scratch := mload(64)
                    mstore(scratch, or(header, shl(176, id)))
                    // Hash the typed index, width and unsalted payload.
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
            function independent(start, limit, n, ptr) -> remaining, next {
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
                for { let i := start } lt(i, limit) { i := add(i, 96) } {
                    chain(i, ptr, add(ptr, span), stride)
                    ptr := add(ptr, 40)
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
                            mstore(42, mload(add(src, 32)))
                            mstore(74, mload(add(src, 64)))
                            src := add(src, 96)
                        }
                        default {
                            calldatacopy(42, cursor, 40)
                            cursor := add(cursor, 40)
                        }
                    }
                    default {
                        calldatacopy(2, cursor, 40)
                        cursor := add(cursor, 40)
                        mstore(42, mload(add(src, 32)))
                        mstore(74, mload(add(src, 64)))
                        src := add(src, 96)
                    }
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
                iszero(gt(cursor, add(proof.offset, proof.length)))
            ) { result := sub(cursor, proof.offset) }
        }
    }
}
