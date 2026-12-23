// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumFp4Field as F} from "../../contracts/src/QuorumFp4Field.sol";
import {QuorumFp4Precomputed as C} from "../../contracts/src/generated/QuorumFp4Precomputed.sol";
import {QuorumFp4SaltedFri as Common} from "../../contracts/src/QuorumFp4SaltedFri.sol";
import {MergeLayout} from "./MergeTreeL2AirEval.sol";

/// Transparent stark-core commitments. No salts, mask column or eta challenge.
library MergeTreeL2Fri {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;

    struct Replay {
        Common.Challenges c;
        uint256 gamma;
        uint256 beta;
        uint256 digest;
        uint256 finalAt;
        uint256 nonceAt;
    }

    // l.ids is sorted after the projection to this tree. Store each live
    // vertex as (index, hi, lo), compacting parents in place at every height.
    function read(bytes calldata p, Merkle.Level memory l, uint256 root, uint256 digest)
        private
        pure
        returns (uint256)
    {
        uint256 cursor = l.start + l.count * l.width;
        if (cursor > p.length || !Merkle.canonical(p[l.start:cursor])) return 0;
        bytes memory nodes = new bytes(96 * l.count);
        assembly ("memory-safe") {
            let buf := mload(64)
            let ids := add(mload(l), 32)
            let src := add(p.offset, mload(add(l, 64)))
            let width := mload(add(l, 128))
            for { let dst := add(nodes, 32) } lt(dst, add(add(nodes, 32), mload(nodes))) { dst := add(dst, 96) } {
                mstore(dst, mload(ids))
                ids := add(ids, 32)
                mstore(buf, shl(240, 0x8001))
                calldatacopy(add(buf, 2), src, width)
                mstore(add(dst, 32), keccak256(buf, add(width, 2)))
                mstore8(buf, 0x81)
                mstore(add(dst, 64), keccak256(buf, add(width, 2)))
                src := add(src, width)
            }
        }
        return walk(p, nodes, l.size, cursor, root, digest);
    }

    function walk(bytes calldata p, bytes memory nodes, uint256 size, uint256 cursor, uint256 root, uint256 digest)
        private
        pure
        returns (uint256 result)
    {
        assembly ("memory-safe") {
            let buf := mload(64)
            let left := add(buf, 2)
            let right := add(left, digest)
            let len := add(2, shl(1, digest))
            mstore8(add(buf, 1), 2)
            let base := add(nodes, 32)
            let end := add(base, mload(nodes))
            cursor := add(cursor, p.offset)
            for {} gt(size, 1) { size := shr(1, size) } {
                let dst := base
                for { let src := base } lt(src, end) {} {
                    let id := mload(src)
                    switch and(id, 1)
                    case 0 {
                        mcopy(left, add(src, 32), digest)
                        src := add(src, 96)
                        switch and(lt(src, end), eq(mload(src), add(id, 1)))
                        case 1 {
                            mcopy(right, add(src, 32), digest)
                            src := add(src, 96)
                        }
                        default {
                            calldatacopy(right, cursor, digest)
                            cursor := add(cursor, digest)
                        }
                    }
                    default {
                        calldatacopy(left, cursor, digest)
                        cursor := add(cursor, digest)
                        mcopy(right, add(src, 32), digest)
                        src := add(src, 96)
                    }
                    mstore(dst, shr(1, id))
                    mstore8(buf, 0x80)
                    mstore(add(dst, 32), keccak256(buf, len))
                    mstore8(buf, 0x81)
                    mstore(add(dst, 64), keccak256(buf, len))
                    dst := add(dst, 96)
                }
                end := dst
            }
            root := add(root, p.offset)
            let shift := shl(3, sub(64, digest))
            if and(
                eq(mload(add(base, 32)), calldataload(root)),
                eq(shr(shift, mload(add(base, 64))), shr(shift, calldataload(add(root, 32))))
            ) {
                if iszero(gt(cursor, add(p.offset, p.length))) { result := sub(cursor, p.offset) }
            }
        }
    }

    function traceId(uint256 i, uint8 bits) private pure returns (uint256) {
        uint256 logN = bits == 16 ? 12 : 15;
        uint256 b = 1 << (bits - logN);
        return ((i & (b - 1)) << logN) | (i / b);
    }

    // p starts with the independently checked fixed root, followed by main,
    // auxiliary, quotient, OOD, three FRI roots, final polynomial and nonce.
    function authenticate(bytes calldata p, Replay memory r, Merkle.Level[7] memory levels)
        private
        pure
        returns (bool)
    {
        uint256[] memory ids = new uint256[](r.c.draws.length);
        for (uint256 i; i < ids.length; ++i) {
            ids[i] = traceId(r.c.draws[i], r.c.bits);
        }
        uint256[7] memory widths = [uint256(2224), 568, 160, 224, 256, 256, 256];
        uint256 at = r.nonceAt + 8;
        uint256 size = uint256(1) << r.c.bits;
        for (uint256 j; j < 7; ++j) {
            if (j >= 4) size >>= 3;
            if (j > 0 && j < 4) levels[j] = Merkle.Level(levels[0].ids, levels[0].count, at, size, widths[j]);
            else levels[j] = Common.positions(j == 0 ? ids : r.c.draws, size, widths[j], at, false);
            uint256 root = j < 2 ? (1 - j) * r.digest : j < 4 ? j * r.digest : 13184 + j * r.digest;
            at = read(p, levels[j], root, r.digest);
            if (at == 0) return false;
        }
        return at == p.length;
    }

    struct Deep {
        uint256[412] powers;
        uint256 current;
        uint256 shifted;
        uint256 hz;
    }

    function prepare(bytes calldata p, Replay memory r) private pure returns (Deep memory d) {
        uint256[412] memory powers = d.powers;
        uint256 dst;
        assembly ("memory-safe") { dst := powers }
        (d.current, d.shifted) = F.prepare(p, 4 * r.digest, 361, 412, r.c.rho, dst);
        d.hz = F.scale(r.c.z, r.c.bits == 16 ? MergeLayout.ROOT_12 : MergeLayout.ROOT_15);
    }

    // Main and fixed are base-field rows. Each lane accumulates at most
    // 349 products of 64-bit limbs before reduction.
    function dots(bytes calldata p, Deep memory d, uint256 main, uint256 fixedAt)
        private
        pure
        returns (uint256 a, uint256 h)
    {
        bytes memory next = MergeLayout.NEXT;
        uint256[412] memory powers = d.powers;
        assembly ("memory-safe") {
            function dot(src, second, w, count, cols) -> value {
                let u := 0
                let v := 0
                let s := 0
                let t := 0
                for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                    let at := add(src, shl(3, i))
                    switch cols
                    case 0 {
                        if iszero(lt(i, 278)) { at := add(second, shl(3, sub(i, 278))) }
                    }
                    default { at := add(src, shl(3, shr(240, mload(add(cols, shl(1, i)))))) }
                    let k := shr(192, calldataload(at))
                    let x := mload(w)
                    w := add(w, 32)
                    u := add(u, mul(k, shr(192, x)))
                    v := add(v, mul(k, and(shr(128, x), MASK)))
                    s := add(s, mul(k, and(shr(64, x), MASK)))
                    t := add(t, mul(k, and(x, MASK)))
                }
                value := or(or(shl(192, mod(u, P)), shl(128, mod(v, P))), or(shl(64, mod(s, P)), mod(t, P)))
            }
            main := add(p.offset, main)
            a := dot(main, add(p.offset, fixedAt), powers, 349, 0)
            h := dot(main, 0, add(powers, 11552), 50, add(next, 32))
        }
    }

    function deep(bytes calldata p, Deep memory d, Merkle.Level[7] memory levels, uint256 row)
        private
        pure
        returns (uint256 a, uint256 h)
    {
        (a, h) = dots(p, d, levels[0].start + 2224 * row, levels[1].start + 568 * row);
        uint256 aux = levels[2].start + 160 * row;
        uint256 q = levels[3].start + 224 * row;
        for (uint256 i; i < 5; ++i) {
            a = F.add(a, F.mul(d.powers[349 + i], F.load(p, aux + 32 * i)));
        }
        for (uint256 i; i < 7; ++i) {
            a = F.add(a, F.mul(d.powers[354 + i], F.load(p, q + 32 * i)));
        }
        h = F.add(h, F.mul(d.powers[411], F.load(p, aux)));
    }

    function combine(Common.Challenges memory c, Deep memory d, uint256 x, uint256 a, uint256 h)
        private
        pure
        returns (uint256)
    {
        x = F.fromBase(x);
        uint256 u = F.sub(x, c.z);
        uint256 v = F.sub(x, d.hz);
        a = F.mul(F.sub(a, d.current), v);
        h = F.mul(F.sub(h, d.shifted), u);
        return F.mul(F.add(a, h), F.mul(F.add(x, c.linear), F.inverse(F.mul(u, v))));
    }

    function check(bytes calldata p, Replay memory r, Deep memory d, Merkle.Level[7] memory levels, uint256 id)
        private
        pure
        returns (bool)
    {
        uint8 bits = r.c.bits;
        uint256 x = mulmod(7, F.fpPow(bits == 16 ? C.ROOT_16 : bits == 24 ? C.ROOT_24 : C.ROOT_26, id), P);
        uint256 value;
        {
            (uint256 a, uint256 h) = deep(p, d, levels, Common.index(levels[0], traceId(id, bits), false));
            value = combine(r.c, d, x, a, h);
        }
        return rounds(p, r, levels, Cursor(id, x, value));
    }

    struct Cursor {
        uint256 id;
        uint256 x;
        uint256 value;
    }

    function finish(bytes calldata p, Replay memory r, Cursor memory draw) private pure returns (bool) {
        uint256 finalValue;
        for (uint256 at = r.nonceAt; at > r.finalAt;) {
            at -= 32;
            finalValue = F.add(F.scale(finalValue, draw.x), F.load(p, at));
        }
        return draw.value == finalValue;
    }

    function rounds(bytes calldata p, Replay memory r, Merkle.Level[7] memory levels, Cursor memory draw)
        private
        pure
        returns (bool)
    {
        (, uint256 inv) = F.fpInv(draw.x);
        for (uint256 j; j < 3; ++j) {
            Merkle.Level memory l = levels[j + 4];
            uint256 at = l.start + 256 * Common.index(l, draw.id, false);
            uint256 lane = (draw.id / l.size) & 7;
            if (F.load(p, at + 32 * lane) != draw.value) return false;
            assembly ("memory-safe") { at := add(p.offset, at) }
            draw.value = Common.fold(at, F.scale(r.c.beta[j], mulmod(inv, F.fpPow(C.ROOT_3, lane), P)));
            for (uint256 k; k < 3; ++k) {
                draw.x = mulmod(draw.x, draw.x, P);
                inv = mulmod(inv, inv, P);
            }
        }
        return finish(p, r, draw);
    }

    function verify(bytes calldata p, Replay memory r) internal pure returns (bool) {
        Merkle.Level[7] memory levels;
        if (!authenticate(p, r, levels)) return false;
        Deep memory d = prepare(p, r);
        for (uint256 i; i < r.c.draws.length; ++i) {
            if (!check(p, r, d, levels, r.c.draws[i])) return false;
        }
        return true;
    }
}
