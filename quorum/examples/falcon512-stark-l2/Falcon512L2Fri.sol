// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumFp4Field as F} from "../../contracts/src/QuorumFp4Field.sol";
import {QuorumFp4SaltedFri as Common} from "../../contracts/src/QuorumFp4SaltedFri.sol";
import {QuorumFp4Precomputed as C} from "../../contracts/src/generated/QuorumFp4Precomputed.sol";
import {Falcon512L2Constants as Key} from "./Falcon512L2AirEval.sol";

/// @dev Openings, DEEP quotient and FRI of the Falcon-512 outer proof. The outer AIR has the
///      dimensions of QuorumSingleL2Fri, whose arithmetic is reused here. That library embeds the
///      SLH-DSA program roots in its Merkle walk, so this copy reads the generated Falcon roots.
library Falcon512L2Fri {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant ROOT_4 = 17293822564807737345;

    struct Deep {
        uint256[307] powers;
        uint256 current;
        uint256 shifted;
        uint256 hz;
        uint256[8] roots;
        uint256[1228] limbs;
    }

    function verify(bytes calldata p, Common.Challenges memory c, uint256 m) internal pure returns (bool) {
        Merkle.Level[6] memory levels;
        if (c.eta == 0 || !authenticate(p, c, levels, m)) return false;
        Deep memory d = prepare(p, c);
        for (uint256 i; i < c.draws.length; ++i) {
            if (!check(p, c, d, levels, c.draws[i])) return false;
        }
        return true;
    }

    // Trace trees commit in coset-major order.
    function traceId(uint256 i) private pure returns (uint256) {
        return ((i & 1023) << 14) | (i >> 10);
    }

    function authenticate(bytes calldata p, Common.Challenges memory c, Merkle.Level[6] memory levels, uint256 m)
        private
        pure
        returns (bool)
    {
        uint256[] memory ids = new uint256[](c.draws.length);
        for (uint256 i; i < ids.length; ++i) {
            ids[i] = traceId(c.draws[i]);
        }
        uint256[6] memory widths = [uint256(1544), 472, 224, 288, 512, 512];
        // Proof offsets of the roots. The fixed tree uses the trusted root selected by m.
        uint256[6] memory roots = [uint256(0), m, 40, 80, 9944, 9984];
        uint256 at = 12112;
        uint256 size = 1 << 24;
        for (uint256 j; j < 6; ++j) {
            if (j >= 4) size >>= 4;
            if (j > 0 && j < 4) levels[j] = Merkle.Level(levels[0].ids, levels[0].count, at, size, widths[j]);
            else levels[j] = Common.positions(j == 0 ? ids : c.draws, size, widths[j], at, false);
            at = read(p, levels[j], j, roots[j]);
            if (at == 0) return false;
        }
        return at == p.length;
    }

    /// K320 uses 32 bytes from the first Keccak branch and eight from the second.
    function read(bytes calldata proof, Merkle.Level memory l, uint256 tree, uint256 root)
        private
        pure
        returns (uint256 result)
    {
        uint256 count = l.count;
        uint256 cursor = l.start + count * l.width;
        if (count == 0 || cursor > proof.length) return 0;

        // At most 21 nodes. hashLeaves initializes all three words of each
        // node before walk reads them. Its scratch starts just past the array.
        bytes memory nodes;
        assembly ("memory-safe") {
            nodes := mload(64)
            let length := mul(count, 96)
            mstore(nodes, length)
            mstore(64, add(add(nodes, 32), length))
        }
        if (hashLeaves(proof, l, leafHeader(tree, l.width), nodes)) {
            result = walk(proof, nodes, l.size, cursor);
            if (!matches(proof, nodes, tree, root)) result = 0;
        }
        // No allocations escape, including on a non-canonical payload.
        assembly ("memory-safe") {
            mstore(64, nodes)
        }
    }

    /// The walk leaves the computed root in the first node.
    function matches(bytes calldata proof, bytes memory nodes, uint256 tree, uint256 root)
        private
        pure
        returns (bool ok)
    {
        bytes32 hi;
        uint256 lo;
        if (tree == 1) {
            (hi, lo) = Key.fixedRoot(root);
        } else {
            // verifyQuorumProof has checked the length of the whole header.
            assembly ("memory-safe") {
                hi := calldataload(add(proof.offset, root))
                lo := shr(192, calldataload(add(add(proof.offset, root), 32)))
            }
        }
        assembly ("memory-safe") {
            ok := and(eq(mload(add(nodes, 64)), hi), eq(shr(192, mload(add(nodes, 96))), lo))
        }
    }

    function leafHeader(uint256 tree, uint256 width) private pure returns (uint256) {
        if (tree == 1) return 0;
        uint256 tag = tree == 0 ? 0x52080100 : tree < 4 ? 0x52080000 + (tree << 8) : 0x52080400 + tree - 4;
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
        // read checked start + count * width <= proof.length.
        unchecked {
            for (uint256 i; i < l.count; ++i) {
                if (!Merkle.canonical(proof[at:at + width])) return false;
                uint256 id = ids[i];
                assembly ("memory-safe") {
                    let dest := add(add(nodes, 32), mul(i, 96))
                    mstore(dest, id)
                    let scratch := mload(64)
                    let head := 18
                    mstore(scratch, or(header, shl(176, id)))
                    if iszero(header) {
                        head := 2
                        mstore(scratch, shl(240, 0x8001))
                    }
                    // Hash the typed index, width and unsalted payload.
                    calldatacopy(add(scratch, head), add(proof.offset, at), width)
                    let length := add(head, width)
                    mstore(add(dest, 32), keccak256(scratch, length))
                    mstore8(scratch, 0x81)
                    mstore(add(dest, 64), keccak256(scratch, length))
                }
                at += width;
            }
        }
        return true;
    }

    /// Returns the offset after the siblings, or zero when they run past the proof.
    function walk(bytes calldata proof, bytes memory nodes, uint256 size, uint256 cursor)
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
            if iszero(gt(cursor, add(proof.offset, proof.length))) { result := sub(cursor, proof.offset) }
        }
    }

    function prepare(bytes calldata p, Common.Challenges memory c) private pure returns (Deep memory d) {
        uint256[307] memory powers = d.powers;
        uint256 dst;
        assembly ("memory-safe") { dst := powers }
        (d.current, d.shifted) = F.prepare(p, 120, 267, 307, c.rho, dst);
        unchecked {
            uint256[1228] memory limbs = d.limbs;
            assembly ("memory-safe") {
                for { let end := add(powers, 9824) } lt(powers, end) { powers := add(powers, 32) } {
                    let power := mload(powers)
                    mstore(limbs, shr(192, power))
                    mstore(add(limbs, 32), and(shr(128, power), MASK))
                    mstore(add(limbs, 64), and(shr(64, power), MASK))
                    mstore(add(limbs, 96), and(power, MASK))
                    limbs := add(limbs, 128)
                }
            }
            d.hz = F.scale(c.z, C.ROOT_14);
            d.roots[0] = 1;
            for (uint256 i = 1; i < 8; ++i) {
                d.roots[i] = mulmod(d.roots[i - 1], ROOT_4, P);
            }
        }
    }

    // Each sum contains at most 193 products of two 64-bit limbs.
    function dots(bytes calldata p, uint256 main, uint256 fixedAt, Deep memory d)
        private
        pure
        returns (uint256 a, uint256 h)
    {
        uint256[1228] memory limbs = d.limbs;
        bytes memory shifted = C.L1_NEXT;
        uint256 b;
        assembly ("memory-safe") {
            function dot(src, w, n) -> value {
                let u := 0
                let v := 0
                let r := 0
                let t := 0
                let end := add(w, shl(7, n))
                for {} iszero(gt(add(w, 512), end)) { w := add(w, 512) } {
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
            a := dot(main, limbs, 193)
            b := dot(add(p.offset, fixedAt), add(limbs, mul(193, 128)), 59)
            // The first 37 shifted taps are base limbs in the main row.
            // Read their indices from the same table as the generated AIR.
            let w := add(limbs, mul(267, 128))
            let u := 0
            let v := 0
            let r := 0
            let t := 0
            for { let j := add(shifted, 32) } lt(j, add(shifted, 106)) { j := add(j, 2) } {
                let col := shr(240, mload(j))
                let k := shr(192, calldataload(add(main, mul(col, 8))))
                u := add(u, mul(k, mload(w)))
                v := add(v, mul(k, mload(add(w, 32))))
                r := add(r, mul(k, mload(add(w, 64))))
                t := add(t, mul(k, mload(add(w, 96))))
                w := add(w, 128)
            }
            h := or(or(shl(192, mod(u, P)), shl(128, mod(v, P))), or(shl(64, mod(r, P)), mod(t, P)))
        }
        a = F.add(a, b);
    }

    function deep(
        bytes calldata p,
        Common.Challenges memory c,
        Deep memory d,
        uint256 x,
        Merkle.Level[6] memory levels,
        uint256 row
    ) private pure returns (uint256) {
        (uint256 a, uint256 h) = dots(p, levels[0].start + 1544 * row, levels[1].start + 472 * row, d);
        uint256 aux = levels[2].start + 224 * row;
        uint256 joint = levels[3].start + 288 * row;
        (a, h) = extensions(p, d, aux, joint, a, h);
        uint256 mask = F.load(p, joint + 256);
        return combine(c, x, d, a, h, mask);
    }

    function combine(Common.Challenges memory c, uint256 x, Deep memory d, uint256 a, uint256 h, uint256 mask)
        private
        pure
        returns (uint256)
    {
        x = F.fromBase(x);
        uint256 u = F.sub(x, c.z);
        uint256 v = F.sub(x, d.hz);
        a = F.mul(F.sub(a, d.current), v);
        h = F.mul(F.sub(h, d.shifted), u);
        uint256 factor = F.mul(c.eta, F.add(x, c.linear));
        factor = F.mul(factor, F.inverse(F.mul(u, v)));
        return F.add(mask, F.mul(factor, F.add(a, h)));
    }

    function extensions(bytes calldata p, Deep memory d, uint256 aux, uint256 joint, uint256 a, uint256 h)
        private
        pure
        returns (uint256, uint256)
    {
        unchecked {
            for (uint256 i; i < 7; ++i) {
                a = F.add(a, F.mul(d.powers[252 + i], F.load(p, aux + 32 * i)));
            }
            for (uint256 i; i < 8; ++i) {
                a = F.add(a, F.mul(d.powers[259 + i], F.load(p, joint + 32 * i)));
            }
            h = F.add(h, F.mul(d.powers[304], F.load(p, aux)));
            h = F.add(h, F.mul(d.powers[305], F.load(p, aux + 160)));
            h = F.add(h, F.mul(d.powers[306], F.load(p, aux + 192)));
        }

        return (a, h);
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
        Deep memory d,
        Merkle.Level[6] memory levels,
        uint256 id
    ) private pure returns (bool) {
        uint256 x = mulmod(7, F.fpPow(C.ROOT_24, id), P);
        unchecked {
            uint256 v;
            {
                uint256 i = Common.index(levels[0], traceId(id), false);
                v = deep(p, c, d, x, levels, i);
            }
            (, uint256 inv) = F.fpInv(x);
            for (uint256 j; j < 2; ++j) {
                Merkle.Level memory l = levels[j + 4];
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
            return v == F.polynomial(p, 10024, 65, x);
        }
    }
}
