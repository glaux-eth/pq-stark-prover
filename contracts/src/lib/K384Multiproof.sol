// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

library K384Multiproof {
    function canonical(bytes calldata data) internal pure returns (bool ok) {
        if (data.length % 8 != 0) return false;
        assembly ("memory-safe") {
            // A limb >= P wraps when adding 2^32-1. Its high bit changes
            // from one to zero. A carry between lanes can only follow an
            // already invalid limb, so the first invalid limb is decisive.
            let bias := 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff
            let flags := 0
            let end := add(data.offset, data.length)
            let i := data.offset
            for {} iszero(gt(add(i, 384), end)) { i := add(i, 384) } {
                {
                    let v := calldataload(add(i, 0))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 32))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 64))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 96))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 128))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 160))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 192))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 224))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 256))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 288))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 320))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
                {
                    let v := calldataload(add(i, 352))
                    flags := or(flags, and(v, not(add(v, bias))))
                }
            }
            for {} iszero(gt(add(i, 32), end)) { i := add(i, 32) } {
                let v := calldataload(i)
                flags := or(flags, and(v, not(add(v, bias))))
            }
            ok := iszero(and(flags, 0x8000000000000000800000000000000080000000000000008000000000000000))
            for {} lt(i, end) { i := add(i, 8) } {
                if iszero(lt(shr(192, calldataload(i)), 0xffffffff00000001)) {
                    ok := 0
                    break
                }
            }
        }
    }

    struct Level {
        uint256[] ids;
        uint256 count;
        uint256 start;
        uint256 size;
        uint256 width;
    }

    // Deduplicate only after mapping the distinct draws to this tree.
    function positions(uint256[] memory draws, uint256 size, uint256 width, uint256 start)
        internal
        pure
        returns (Level memory l)
    {
        require(draws.length == 17);
        l = Level(new uint256[](17), 0, start, size, width);
        assembly ("memory-safe") {
            let base := add(mload(l), 32)
            let end := base
            let limit := add(add(draws, 32), shl(5, mload(draws)))
            for { let d := add(draws, 32) } lt(d, limit) { d := add(d, 32) } {
                let draw := mload(d)
                let id := and(draw, sub(size, 1))
                if eq(size, 16777216) { id := or(shl(15, and(draw, 511)), shr(9, draw)) }
                // Each input can append at most one element, so the
                // sentinel always fits in the unused suffix of ids.
                mstore(end, size)
                let ptr := base
                for {} lt(mload(ptr), id) { ptr := add(ptr, 32) } {}
                if eq(mload(ptr), id) { continue }
                mcopy(add(ptr, 32), ptr, sub(end, ptr))
                mstore(ptr, id)
                end := add(end, 32)
            }
            mstore(add(l, 32), shr(5, sub(end, base)))
            for { let bound := add(base, 544) } lt(end, bound) { end := add(end, 32) } { mstore(end, size) }
        }
    }

    function offset(Level memory l, uint256 draw) internal pure returns (uint256 result) {
        assembly ("memory-safe") {
            let size := mload(add(l, 96))
            let id := and(draw, sub(size, 1))
            if eq(size, 16777216) { id := or(shl(15, and(draw, 511)), shr(9, draw)) }
            let base := add(mload(l), 32)
            // All four tables have exactly 17 allocated positions. Pad
            // unused slots with size so lower_bound works after collisions.
            let ptr := base
            if lt(mload(add(ptr, 480)), id) { ptr := add(ptr, 512) }
            if eq(ptr, base) {
                ptr := add(ptr, shl(8, lt(mload(add(ptr, 224)), id)))
                ptr := add(ptr, shl(7, lt(mload(add(ptr, 96)), id)))
                ptr := add(ptr, shl(6, lt(mload(add(ptr, 32)), id)))
                ptr := add(ptr, shl(5, lt(mload(ptr), id)))
            }
            if iszero(eq(mload(ptr), id)) { revert(0, 0) }
            result := add(mload(add(l, 64)), mul(shr(5, sub(ptr, base)), mload(add(l, 128))))
        }
    }

    /// Nodes use three words (position, digest high, left-aligned digest low).
    function read(bytes calldata proof, Level memory l, uint256 root) internal pure returns (uint256) {
        uint256 at = l.start;
        uint256 cursor = at + l.count * l.width;
        if (l.count == 0 || cursor > proof.length || root + 48 > proof.length || !canonical(proof[at:cursor])) {
            return 0;
        }
        bytes memory nodes = new bytes(l.count * 96);
        uint256 scratch;
        bool valid;
        assembly ("memory-safe") {
            scratch := mload(64)
            let width := mload(add(l, 128))
            mstore(64, add(scratch, and(add(145, width), not(31))))
            let dest := add(nodes, 32)
            let end := add(dest, mload(nodes))
            let ids := add(mload(l), 32)
            at := add(at, proof.offset)
            valid := 1
            for {} lt(dest, end) { dest := add(dest, 96) } {
                let id := mload(ids)
                if or(
                    iszero(lt(id, mload(add(l, 96)))),
                    and(gt(dest, add(nodes, 32)), iszero(gt(id, mload(sub(ids, 32)))))
                ) {
                    valid := 0
                }
                ids := add(ids, 32)
                mstore(dest, id)
                mstore(scratch, shl(240, 0x8001))
                calldatacopy(add(scratch, 2), at, width)
                mstore(add(dest, 32), keccak256(scratch, add(2, width)))
                mstore8(scratch, 0x81)
                mstore(add(dest, 64), keccak256(scratch, add(2, width)))
                at := add(at, width)
            }
        }
        if (!valid) return 0;
        return walk(proof, nodes, l.size, cursor, root);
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
                // Process four path bits per iteration before the short tail.
                for { let limit := sub(upper, mul(stride, 3)) } and(lt(ptr, limit), lt(limit, upper)) {} {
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
                    mstore8(0, 0x80)
                    hi := keccak256(0, 98)
                    mstore8(0, 0x81)
                    lo := keccak256(0, 98)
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
                    mstore8(0, 0x80)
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
                    mstore8(0, 0x80)
                    hi := keccak256(0, 98)
                    mstore8(0, 0x81)
                    lo := keccak256(0, 98)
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
