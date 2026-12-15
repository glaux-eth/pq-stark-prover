// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Wire digest = hi (first Keccak, 32 bytes) || big-endian lo (first
/// 16 bytes of the second Keccak). bytes16 inputs are left aligned on
/// the stack. uint128 outputs are right aligned.
library K384 {
    uint8 internal constant LEAF = 1;
    uint8 internal constant INNER = 2;
    uint8 internal constant INIT = 3;
    uint8 internal constant ABSORB = 4;
    uint8 internal constant SQUEEZE = 5;
    uint8 internal constant QUERY = 6;
    uint8 internal constant POW = 7;
    uint8 internal constant PUBLIC_INPUTS = 8;
    uint8 internal constant ABSORB_FP = 9;
    uint8 internal constant ABSORB_FP3 = 10;
    uint8 internal constant ABSORB_FP_SLICE = 11;
    uint8 internal constant ABSORB_FP3_SLICE = 12;

    struct State {
        bytes32 hi;
        uint128 lo;
    }

    function hash(uint8 tag, bytes memory data) internal pure returns (bytes32 hi, uint128 lo) {
        assembly ("memory-safe") {
            let n := mload(data)
            let p := add(data, 30)
            // Temporarily borrow the last two bytes of the length word.
            mstore8(p, 0x80)
            mstore8(add(p, 1), tag)
            hi := keccak256(p, add(n, 2))
            mstore8(p, 0x81)
            lo := shr(128, keccak256(p, add(n, 2)))
            mstore(data, n)
        }
    }

    function hashWords(uint8 tag, bytes32[] memory words) internal pure returns (bytes32 hi, uint128 lo) {
        assembly ("memory-safe") {
            let n := mload(words)
            let len := add(shl(5, n), 2)
            let p := add(words, 30)
            mstore8(p, 0x80)
            mstore8(add(p, 1), tag)
            hi := keccak256(p, len)
            mstore8(p, 0x81)
            lo := shr(128, keccak256(p, len))
            mstore(words, n)
        }
    }

    /// Reusable buffer for Merkle walks. The first word is scratch and
    /// words 1..3 contain two consecutive 48-byte children in wire order.
    function hashPair(uint8 tag, bytes32[4] memory nodes) internal pure returns (bytes32 hi, uint128 lo) {
        assembly ("memory-safe") {
            let p := add(nodes, 30)
            mstore8(p, 0x80)
            mstore8(add(p, 1), tag)
            hi := keccak256(p, 98)
            mstore8(p, 0x81)
            lo := shr(128, keccak256(p, 98))
        }
    }

    function hashPair(uint8 tag, bytes32 leftHi, bytes16 leftLo, bytes32 rightHi, bytes16 rightLo)
        internal
        pure
        returns (bytes32 hi, uint128 lo)
    {
        assembly ("memory-safe") {
            // Scratch 0..113. Restore both the free pointer and the zero slot.
            let free := mload(0x40)
            mstore8(0, 0x80)
            mstore8(1, tag)
            mstore(2, leftHi)
            mstore(34, leftLo)
            mstore(50, rightHi)
            mstore(82, rightLo)
            hi := keccak256(0, 98)
            mstore8(0, 0x81)
            lo := shr(128, keccak256(0, 98))
            mstore(0x40, free)
            mstore(0x60, 0)
        }
    }

    function init(bytes memory domain) internal pure returns (State memory s) {
        (s.hi, s.lo) = hash(INIT, domain);
    }

    function step(State memory s, uint8 tag, bytes memory data) private pure {
        assembly ("memory-safe") {
            let buf := mload(64)
            let n := mload(data)
            mstore(64, add(buf, and(add(n, 97), not(31))))
            mstore8(buf, 0x80)
            mstore8(add(buf, 1), tag)
            mstore(add(buf, 2), mload(s))
            mstore(add(buf, 34), shl(128, mload(add(s, 32))))
            mcopy(add(buf, 50), add(data, 32), n)
            mstore(s, keccak256(buf, add(n, 50)))
            mstore8(buf, 0x81)
            mstore(add(s, 32), shr(128, keccak256(buf, add(n, 50))))
        }
    }

    /// The bridge reserves one extra word before the length.
    function absorbStatement(State memory s, bytes memory data) internal pure {
        assembly ("memory-safe") {
            let n := mload(data)
            let buf := sub(data, 18)
            mstore(buf, shl(240, 0x800b))
            mstore(data, mload(add(s, 32)))
            mstore(add(buf, 2), mload(s))
            mstore(s, keccak256(buf, add(50, n)))
            mstore8(buf, 0x81)
            mstore(add(s, 32), shr(128, keccak256(buf, add(50, n))))
            mstore(data, n)
            mstore(sub(data, 32), 0)
        }
    }

    function prefix(bytes memory raw) internal pure returns (State memory s) {
        assembly ("memory-safe") {
            mstore(s, mload(add(raw, 32)))
            mstore(add(s, 32), shr(128, mload(add(raw, 64))))
        }
    }

    // Hash directly from a single transient buffer after the free pointer.
    function absorbCalldata(State memory s, uint8 tag, bytes calldata data) internal pure {
        assembly ("memory-safe") {
            let buf := mload(64)
            mstore(buf, shl(240, or(0x8000, tag)))
            mstore(add(buf, 2), mload(s))
            mstore(add(buf, 34), shl(128, mload(add(s, 32))))
            calldatacopy(add(buf, 50), data.offset, data.length)
            mstore(s, keccak256(buf, add(data.length, 50)))
            mstore8(buf, 0x81)
            mstore(add(s, 32), shr(128, keccak256(buf, add(data.length, 50))))
        }
    }

    // Split each eight bytes into two big-endian u32 values lifted to Fp.
    function stateToFp12(State memory s) internal pure returns (bytes memory words) {
        words = new bytes(96);
        assembly ("memory-safe") {
            function split(v) -> r {
                r := or(
                    shl(192, shr(96, v)),
                    or(
                        shl(128, and(shr(64, v), 0xffffffff)),
                        or(shl(64, and(shr(32, v), 0xffffffff)), and(v, 0xffffffff))
                    )
                )
            }
            mstore(add(words, 32), split(shr(128, mload(s))))
            mstore(add(words, 64), split(and(mload(s), 0xffffffffffffffffffffffffffffffff)))
            mstore(add(words, 96), split(mload(add(s, 32))))
            mstore(words, 96)
        }
    }

    function draw(State memory s, uint256 tag, uint256 precision) private pure returns (uint256 x) {
        assembly ("memory-safe") {
            mstore(0, shl(240, add(0x8000, tag)))
            mstore(32, shl(112, mload(add(s, 32))))
            mstore(2, mload(s))
            mstore8(50, precision)
            let n := add(50, eq(tag, 6))
            let hi := keccak256(0, n)
            mstore8(0, 0x81)
            mstore(s, hi)
            mstore(add(s, 32), shr(128, keccak256(0, n)))
            x := shr(192, hi)
        }
    }

    function absorb(State memory s, bytes memory data) internal pure {
        step(s, ABSORB, data);
    }

    function absorbFp(State memory s, uint64 x) internal pure {
        step(s, ABSORB_FP, abi.encodePacked(x));
    }

    function absorbFp3(State memory s, uint192 x) internal pure {
        step(s, ABSORB_FP3, abi.encodePacked(x));
    }

    /// Consecutive big-endian uint64 limbs without ABI padding.
    function absorbFpSlice(State memory s, bytes memory data) internal pure {
        require(data.length % 8 == 0);
        step(s, ABSORB_FP_SLICE, data);
    }

    /// Consecutive big-endian uint192 elements without ABI padding.
    function absorbFp3Slice(State memory s, bytes memory data) internal pure {
        require(data.length % 24 == 0);
        step(s, ABSORB_FP3_SLICE, data);
    }

    function squeeze(State memory s) internal pure returns (uint256 x) {
        do {
            x = draw(s, SQUEEZE, 0);
        } while (x >= 0xffffffff00000001);
    }

    function squeezeFp3(State memory s) internal pure returns (uint256) {
        uint256 a = squeeze(s);
        uint256 b = squeeze(s);
        return (a << 128) | (b << 64) | squeeze(s);
    }

    function query(State memory s, uint8 precision) internal pure returns (uint256) {
        require(precision <= 32);
        uint256 x = draw(s, QUERY, precision);
        // The query mask selects the requested number of low bits.
        // forge-lint: disable-next-line(incorrect-shift)
        return x & ((1 << precision) - 1);
    }

    // Both query lists are terminal. Keep the 48-byte state in scratch,
    // leaving the caller's post-nonce state available for the outer prefix.
    function queries(State memory state, uint8 precision, uint256[28] memory draws) internal pure {
        assembly ("memory-safe") {
            mstore(32, shl(112, mload(add(state, 32))))
            mstore(2, mload(state))
            mstore8(1, QUERY)
            mstore8(50, precision)
            let mask := sub(shl(precision, 1), 1)
            for { let end := add(draws, 896) } lt(draws, end) { draws := add(draws, 32) } {
                mstore8(0, 0x80)
                let hi := keccak256(0, 51)
                mstore8(0, 0x81)
                mstore(32, shr(16, keccak256(0, 51)))
                mstore(2, hi)
                mstore8(50, precision)
                mstore(draws, and(shr(192, hi), mask))
            }
        }
    }

    function validNonce(State memory s, uint64 nonce, uint8 bits) internal pure returns (bool) {
        require(bits <= 32);
        return uint256(keccak256(abi.encodePacked(uint8(0x80), POW, s.hi, s.lo, nonce))) >> (256 - uint256(bits)) == 0;
    }
}
