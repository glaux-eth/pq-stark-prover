// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";

/// Frozen v0.5.0 (a14bcaa) salted opening reader. Only read's visibility changes.
library QuorumMerkleV050 {
    /// Salt bytes are opaque. Only payload words have field encodings.
    function read(bytes calldata proof, Merkle.Level memory l, uint256 tree, uint256 root)
        internal
        pure
        returns (uint256)
    {
        uint256 cursor = l.start + l.count * l.width;
        if (l.count == 0 || cursor > proof.length || root + 48 > proof.length) return 0;
        bytes memory nodes = new bytes(l.count * 96);
        uint256 tag = tree == 0 ? 0x51060100 : tree == 1 ? 0x51060300 : 0x51060400 + tree - 2;
        for (uint256 i; i < l.count; ++i) {
            uint256 at = l.start + i * l.width;
            if (!Merkle.canonical(proof[at + 32:at + l.width])) return 0;
            hashLeaf(proof[at:at + l.width], nodes, i, l.ids[i], tag);
        }
        return walk(proof, nodes, l.size, cursor, root);
    }

    function hashLeaf(bytes calldata leaf, bytes memory nodes, uint256 i, uint256 id, uint256 tag) private pure {
        assembly ("memory-safe") {
            let dest := add(add(nodes, 32), mul(i, 96))
            mstore(dest, id)
            let scratch := mload(64)
            let width := leaf.length
            mstore(scratch, or(shl(240, 0x8001), or(shl(208, tag), or(shl(176, id), shl(112, shr(3, sub(width, 32)))))))
            calldatacopy(add(scratch, 18), leaf.offset, width)
            mstore(add(dest, 32), keccak256(scratch, add(18, width)))
            mstore8(scratch, 0x81)
            mstore(add(dest, 64), keccak256(scratch, add(18, width)))
        }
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
