// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

library BatchBridgeV2 {
    bytes32 internal constant OP_TAG_V2 = keccak256("glaux.stark.op.v2");
    bytes32 internal constant SIG_TAG = keccak256("glaux.stark.sig.v1");
    uint256 internal constant HEADER_VERSION = 2;
    uint256 internal constant SCHEME_ID = 3;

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
                || word(p, 256) == 0 || word(p, 256) >> 48 != 0 || bytes32(word(p, 288)) != program || program == 0
        ) return false;
        uint256 count = word(p, 192);
        if (count == 0 || count > 128 || keccak256(abi.encode(program, keccak256(p[:352]))) != publicHash) {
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
            function spread(v) -> out {
                v := and(or(v, shl(64, v)), 0xffffffffffffffff0000000000000000ffffffffffffffff)
                out := and(or(v, shl(32, v)), 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff)
            }
            function record(buf, op, n, data, node) -> ok {
                ok := 1
                let previous := 0
                mstore(buf, 32)
                mstore(add(buf, 32), n)
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    let src := add(op, mul(33, add(i, 1)))
                    if iszero(eq(byte(0, calldataload(src)), 0xa2)) { ok := 0 }
                    let pk := calldataload(add(src, 1))
                    let mask := 0xffffffffffffffff0000000000000000ffffffffffffffff
                    let bias := 0xffffffff000000000000000000000000ffffffff
                    let carry := or(add(and(pk, mask), bias), add(and(shr(64, pk), mask), bias))
                    if and(carry, 0x1000000000000000000000000000000010000000000000000) { ok := 0 }
                    let dest := add(data, mul(96, i))
                    mstore(dest, pk)
                    calldatacopy(add(buf, 128), src, 33)
                    let id := keccak256(add(buf, 128), 33)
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
                // Separate adjacent uint32 limbs by 32 zero bits.
                let ptr := add(data, 32)
                mstore(ptr, spread(shr(128, digest)))
                mstore(add(ptr, 32), spread(and(digest, 0xffffffffffffffffffffffffffffffff)))
                if eq(n, 2) { mcopy(add(ptr, 96), ptr, 64) }
            }
            // Consecutive single-key records share the validated key set.
            // Keep separate hash preimages for the signature, operation
            // and leaf, replacing only the digest in each iteration.
            function repeat(buf, op, data, node, limit) -> done {
                let pk := mload(data)
                let set := mload(add(buf, 128))
                mstore(buf, mload(add(buf, 224)))
                mstore(add(buf, 64), set)
                mstore(add(buf, 96), mload(add(buf, 192)))
                mstore(add(buf, 160), SCHEME_ID)
                mstore(add(buf, 192), 1)
                mstore(add(buf, 224), set)
                mstore8(add(buf, 256), 0)
                for {} lt(done, limit) { done := add(done, 1) } {
                    op := add(op, 66)
                    if iszero(and(eq(shr(240, calldataload(add(op, 32))), 0x01a2), eq(calldataload(add(op, 34)), pk))) {
                        break
                    }
                    mstore(add(buf, 32), calldataload(op))
                    let digest := keccak256(buf, 96)
                    mstore(add(buf, 128), digest)
                    mstore(add(buf, 257), keccak256(add(buf, 96), 160))
                    node := add(node, 32)
                    mstore(node, keccak256(add(buf, 256), 33))
                    data := add(data, 96)
                    mstore(data, pk)
                    mstore(add(data, 32), spread(shr(128, digest)))
                    mstore(add(data, 64), spread(and(digest, 0xffffffffffffffffffffffffffffffff)))
                }
                mstore(add(buf, 192), mload(add(buf, 96)))
                mstore(add(buf, 224), mload(buf))
            }
            let buf := mload(64)
            mstore(64, add(buf, 320))

            mstore(add(buf, 192), tag)
            mstore(add(buf, 224), sig)
            let op := add(p.offset, 352)
            let slot := 0
            valid := 1
            for { let j := 0 } lt(j, count) { j := add(j, 1) } {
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
                    op := add(op, mul(66, more))
                }
                slot := add(slot, n)
                op := add(op, mul(33, add(1, n)))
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
