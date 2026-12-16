// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

library BatchBridgeSlh {
    bytes32 internal constant OP_TAG_V2 = keccak256("glaux.stark.op.v2");
    bytes32 internal constant SIG_TAG = keccak256("glaux.stark.sig.v1");
    uint256 internal constant HEADER_VERSION = 2;
    uint256 internal constant SCHEME_ID = 1;
    bytes32 internal constant SLH_PROGRAM_ID = keccak256("glaux.slh.sha2_128s.stark.v1.scheme1");

    struct Statement {
        uint256 end;
        uint256 slots;
        bytes data;
    }

    function word(bytes calldata p, uint256 i) private pure returns (uint256 v) {
        assembly ("memory-safe") { v := calldataload(add(p.offset, i)) }
    }

    function parse(bytes calldata p, bytes32 program, bytes32 publicHash, Statement memory s)
        internal
        pure
        returns (bool)
    {
        if (
            p.length < 352 || word(p, 0) != HEADER_VERSION || word(p, 32) >> 64 != 0 || word(p, 64) >> 160 != 0
                || word(p, 96) >> 160 != 0 || word(p, 128) == 0 || word(p, 128) >> 64 != 0 || word(p, 224) == 0
                || word(p, 256) == 0 || word(p, 256) >> 48 != 0 || bytes32(word(p, 288)) != program
                || program != SLH_PROGRAM_ID
        ) return false;
        uint256 count = word(p, 192);
        if (count == 0 || count > 128 || keccak256(p[:352]) != publicHash) {
            return false;
        }
        uint256 width = 1;
        while (width < count) width *= 2;
        bytes32[] memory nodes = new bytes32[](width);
        // Reserve one extra word before the length for K384's 50-byte prefix.
        bytes memory data = new bytes(32 + 96 * 128);
        assembly ("memory-safe") {
            data := add(data, 32)
            mstore(add(s, 64), data)
        }
        if (!_records(p, s, nodes, count)) return false;
        if (nodes[0] != bytes32(word(p, 224))) return false;
        uint256 size = s.slots <= 16 ? 16 : s.slots <= 64 ? 64 : 128;

        uint256 n = s.slots;
        assembly ("memory-safe") {
            let dest := add(add(data, 32), mul(96, n))
            for {} lt(n, size) { n := add(n, 1) } {
                mcopy(dest, sub(dest, 96), 96)
                dest := add(dest, 96)
            }
            mstore(data, mul(96, size))
        }
        s.slots = size;
        return true;
    }

    function _records(bytes calldata p, Statement memory s, bytes32[] memory nodes, uint256 count)
        private
        pure
        returns (bool)
    {
        bytes32 tag = OP_TAG_V2;
        bytes32 sig = SIG_TAG;
        bool valid;
        assembly ("memory-safe") {
            // Five big-endian uint48s and one uint16 in six uint64 lanes.
            // Write the overlapping tail first to stay within the 48-byte allocation.
            function expand(dst, v) {
                let mask := 0xffffffffffff
                mstore(add(dst, 16), or(shl(64, and(shr(16, v), mask)), and(v, 0xffff)))
                let a := or(shl(192, shr(208, v)), shl(128, and(shr(160, v), mask)))
                let b := or(shl(64, and(shr(112, v), mask)), and(shr(64, v), mask))
                mstore(dst, or(a, b))
            }
            // Store calldata offsets, so the all-zero userOpHash is a valid key.
            // The first and subsequent buckets use different bits of Keccak.
            // After 32 probes, linear probing must terminate at <= 50% occupancy.
            function insert(buf, op) -> ok {
                let v := calldataload(op)
                mstore(0, v)
                let h := keccak256(0, 32)
                let i := shr(243, h)
                for {} 1 {} {
                    let ptr := add(add(buf, 320), and(i, 0x1fe0))
                    let old := mload(ptr)
                    if iszero(old) {
                        mstore(ptr, op)
                        ok := 1
                        leave
                    }
                    if eq(calldataload(old), v) { leave }
                    h := shl(8, h)
                    i := add(add(i, 32), shr(243, h))
                }
            }
            function record(buf, op, n, data, node) -> ok {
                ok := 1
                let previous := 0
                mstore(buf, 32)
                mstore(add(buf, 32), n)
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    let pk := calldataload(add(add(op, 33), shl(5, i)))
                    expand(add(data, mul(96, i)), pk)
                    mstore(add(buf, 128), pk)
                    let id := keccak256(add(buf, 128), 32)
                    if iszero(gt(id, previous)) { ok := 0 }
                    previous := id
                    mstore(add(add(buf, 64), shl(5, i)), id)
                }
                let keySet := keccak256(buf, add(64, shl(5, n)))
                mstore(buf, mload(add(buf, 224)))
                mstore(add(buf, 32), calldataload(op))
                mstore(add(buf, 64), keySet)
                let digest := keccak256(buf, 96)
                mstore(buf, mload(add(buf, 192)))
                mstore(add(buf, 32), digest)
                mstore(add(buf, 64), SCHEME_ID)
                mstore(add(buf, 96), n)
                mstore(add(buf, 128), keySet)
                let leaf := keccak256(buf, 160)
                mstore8(buf, 0)
                mstore(add(buf, 1), leaf)
                mstore(node, keccak256(buf, 33))
                expand(add(data, 48), digest)
                if eq(n, 2) { mcopy(add(data, 144), add(data, 48), 48) }
            }
            // Consecutive single-key records share the validated key set.
            // Keep separate hash preimages for the signature, operation
            // and leaf, replacing only the digest in each iteration.
            function repeat(buf, op, data, node, limit) -> done {
                let pk := calldataload(add(op, 33))
                let set := mload(add(buf, 128))
                mstore(buf, mload(add(buf, 224)))
                mstore(add(buf, 64), set)
                mstore(add(buf, 96), mload(add(buf, 192)))
                mstore(add(buf, 160), SCHEME_ID)
                mstore(add(buf, 192), 1)
                mstore(add(buf, 224), set)
                mstore8(add(buf, 256), 0)
                for {} lt(done, limit) { done := add(done, 1) } {
                    op := add(op, 65)
                    if iszero(and(eq(byte(0, calldataload(add(op, 32))), 1), eq(calldataload(add(op, 33)), pk))) {
                        break
                    }
                    if iszero(insert(buf, op)) { break }
                    mstore(add(buf, 32), calldataload(op))
                    let digest := keccak256(buf, 96)
                    mstore(add(buf, 128), digest)
                    mstore(add(buf, 257), keccak256(add(buf, 96), 160))
                    node := add(node, 32)
                    mstore(node, keccak256(add(buf, 256), 33))
                    data := add(data, 96)
                    mcopy(data, sub(data, 96), 48)
                    expand(add(data, 48), digest)
                }
                mstore(add(buf, 192), mload(add(buf, 96)))
                mstore(add(buf, 224), mload(buf))
            }
            // The scratch buffer and duplicate table live only inside this assembly block.
            let buf := mload(64)
            calldatacopy(add(buf, 320), calldatasize(), 8192)

            mstore(add(buf, 192), tag)
            mstore(add(buf, 224), sig)
            let op := add(p.offset, 352)
            let slot := 0
            valid := 1
            for { let j := 0 } lt(j, count) { j := add(j, 1) } {
                if iszero(insert(buf, op)) {
                    valid := 0
                    break
                }
                let n := byte(0, calldataload(add(op, 32)))
                if or(gt(sub(n, 1), 1), gt(add(slot, n), 128)) {
                    valid := 0
                    break
                }
                let data := add(add(mload(add(s, 64)), 32), mul(96, slot))
                let node := add(add(nodes, 32), shl(5, j))
                valid := and(valid, record(buf, op, n, data, node))
                if eq(n, 1) {
                    let limit := sub(count, add(j, 1))
                    if gt(add(slot, limit), 127) { limit := sub(127, slot) }
                    let more := repeat(buf, op, data, node, limit)
                    j := add(j, more)
                    slot := add(slot, more)
                    op := add(op, mul(65, more))
                }
                slot := add(slot, n)
                op := add(add(op, 33), shl(5, n))
            }
            if gt(op, add(p.offset, p.length)) { valid := 0 }
            mstore(s, sub(op, p.offset))
            mstore(add(s, 32), slot)
            mstore8(buf, 1)
            let base := add(nodes, 32)
            for { let size := shl(5, mload(nodes)) } gt(size, 32) { size := shr(1, size) } {
                for { let i := 0 } lt(i, size) { i := add(i, 64) } {
                    mcopy(add(buf, 1), add(base, i), 64)
                    mstore(add(base, shr(1, i)), keccak256(buf, 65))
                }
            }
        }
        return valid;
    }
}
