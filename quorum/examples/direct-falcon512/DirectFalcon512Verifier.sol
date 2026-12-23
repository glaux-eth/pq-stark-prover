// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IFalcon512Verifier {
    /// @param pk 897-byte canonical public key (header 0x09, then 512 big-endian 14-bit coefficients).
    /// @param message Exact message bytes. The caller supplies any domain separation.
    /// @param sig 666-byte padded signature (header 0x39, 40-byte nonce, compressed s2, zero padding).
    function verify(bytes calldata pk, bytes calldata message, bytes calldata sig) external view returns (bool);
}

/// @title Falcon-512 verifier for the NIST Round-3 padded profile
/// @notice Accepts iff s1 = c - s2*h mod (X^512 + 1, 12289) and ||s1||^2 + ||s2||^2 <= 34,034,726, where c is sampled
///         from SHAKE256(nonce || message). Every malformed pk or sig returns false. Malformed ABI encoding reverts.
/// @dev Unaudited research software. This is NOT FN-DSA: draft FIPS 206 changes the transcript.
///      Integer arithmetic only, with no storage, external calls, precompiles or fork-specific opcodes.
///
///      Polynomials occupy 64 words of eight 32-bit lanes, coefficient 0 in the most significant lane. A scalar
///      multiplies a whole word at once, and lane products stay below 2^32. `redc` below denotes the lane-wise
///      Montgomery step with R = 2^16
///          redc(v) = (v + ((v & 0xffff) * 12287 & 0xffff) * q) >> 16,   12287 = -q^-1 mod 2^16,
///      which is exact (the low 16 bits cancel) and gives redc(v) < v / 2^16 + q for v < 2^32 - 2^16 * q.
///
///      The private functions use fixed memory from 0x80 on. That is sound only because `verify` is external and
///      reserves the region before anything else allocates. They must not be reused in another context.
contract DirectFalcon512Verifier is IFalcon512Verifier {
    uint256 public constant PUBLIC_KEY_BYTES = 897;
    uint256 public constant SIGNATURE_BYTES = 666;
    uint256 public constant NORM_BOUND = 34_034_726;

    // ---------------------------------------------------------------- memory map
    // 0x0400 Keccak state, 0x0800 its scratch copy. `_keccakF` addresses both with literals.
    uint256 private constant STATE = 0x0400;
    uint256 private constant STATE_RATE_END = 0x0620;
    uint256 private constant ROUND_CONSTANTS = 0x0c00;
    uint256 private constant ROUND_CONSTANTS_END = 0x0f00;
    uint256 private constant TWIDDLES = 0x1000;
    uint256 private constant KEY = 0x1800;
    uint256 private constant KEY_END = 0x2000;
    uint256 private constant S2 = 0x2000;
    uint256 private constant S2_END = 0x2800;
    // The final squeezed block can overrun the challenge by at most 68 lanes plus one word.
    uint256 private constant CHALLENGE = 0x2800;
    uint256 private constant CHALLENGE_END = 0x3000;
    uint256 private constant BUFFER = 0x3200;

    // ---------------------------------------------------------------- field
    uint256 private constant Q = 12289;
    uint256 private constant Q_NEG_INV = 12287;

    // ---------------------------------------------------------------- lane masks
    uint256 private constant LOW3 = 0x0000000700000007000000070000000700000007000000070000000700000007;
    uint256 private constant LOW8 = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;
    uint256 private constant LOW16 = 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff;
    uint256 private constant ODD = 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff;
    uint256 private constant PAIRS = 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff;
    uint256 private constant HALF = 0x00000000000000000000000000000000ffffffffffffffffffffffffffffffff;
    uint256 private constant LANE1 = 0x00000000ffffffff000000000000000000000000000000000000000000000000;
    uint256 private constant LANE3 = 0x000000000000000000000000ffffffff00000000000000000000000000000000;
    uint256 private constant LANE5 = 0x0000000000000000000000000000000000000000ffffffff0000000000000000;
    uint256 private constant LANES23 = 0x0000000000000000ffffffffffffffff00000000000000000000000000000000;
    uint256 private constant ONES = 0x0000000100000001000000010000000100000001000000010000000100000001;
    uint256 private constant TOP_BITS = 0x8000000080000000800000008000000080000000800000008000000080000000;
    uint256 private constant LOW6 = 0x0000003f0000003f0000003f0000003f0000003f0000003f0000003f0000003f;
    // Adding 2^31 - q sets a lane's top bit iff the lane is at least q.
    uint256 private constant CHECK_Q = 0x7fffcfff7fffcfff7fffcfff7fffcfff7fffcfff7fffcfff7fffcfff7fffcfff;

    // Multiples of q that keep lane subtractions nonnegative.
    uint256 private constant Q5 = 0x0000f0050000f0050000f0050000f0050000f0050000f0050000f0050000f005;
    uint256 private constant Q5_HALF = 0x000000000000000000000000000000000000f0050000f0050000f0050000f005;
    uint256 private constant Q5_PAIRS = 0x00000000000000000000f0050000f00500000000000000000000f0050000f005;
    uint256 private constant Q5_ODD = 0x000000000000f005000000000000f005000000000000f005000000000000f005;
    uint256 private constant Q8 = 0x0001800800018008000180080001800800018008000180080001800800018008;
    uint256 private constant Q4_HALF = 0x000000000000000000000000000000000000c0040000c0040000c0040000c004;
    uint256 private constant Q2_PAIRS = 0x0000000000000000000060020000600200000000000000000000600200006002;
    uint256 private constant Q1_ODD = 0x0000000000003001000000000000300100000000000030010000000000003001;
    // 2q + 6145, used to center the residual.
    uint256 private constant CENTERING = 0x0000780300007803000078030000780300007803000078030000780300007803;

    // ---------------------------------------------------------------- Keccak
    uint256 private constant LANE64 = 0xffffffffffffffff;
    // Multiplying a 64-bit lane by this word repeats it four times.
    uint256 private constant COPIES = 0x0000000000000001000000000000000100000000000000010000000000000001;

    /// @inheritdoc IFalcon512Verifier
    function verify(bytes calldata pk, bytes calldata message, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        if (pk.length != PUBLIC_KEY_BYTES || sig.length != SIGNATURE_BYTES) return false;
        if (pk[0] != 0x09 || sig[0] != 0x39) return false;

        // Reserve the fixed region, the padded sponge input and one word of read slack.
        assembly ("memory-safe") {
            mstore(0x40, add(BUFFER, and(add(message.length, 255), not(31))))
        }
        if (!_decodePublicKey(pk)) return false;
        (bool valid, uint256 norm) = _decodeSignature(sig);
        if (!valid) return false;
        _hashToPoint(message, sig);

        _computeTwiddles();
        _forward(KEY);
        _forward(S2);
        _pointwise();
        _inverse(S2);
        return norm + _residualNorm() <= NORM_BOUND;
    }

    // ================================================================ codecs

    /// @dev Expands 896 bytes into 512 lanes and rejects any coefficient of at least q.
    function _decodePublicKey(bytes calldata pk) private pure returns (bool valid) {
        assembly ("memory-safe") {
            let ptr := add(pk.offset, 1)
            let flags := 0
            for { let out := KEY } lt(out, KEY_END) { out := add(out, 0x40) } {
                // 28 bytes hold sixteen coefficients. Spread each group of eight by repeated halving.
                let w := calldataload(ptr)
                let x := shr(144, w)
                x := and(or(x, shl(72, x)), 0x000000000000000000ffffffffffffff000000000000000000ffffffffffffff)
                x := and(or(x, shl(36, x)), 0x000000000fffffff000000000fffffff000000000fffffff000000000fffffff)
                x := and(or(x, shl(18, x)), 0x00003fff00003fff00003fff00003fff00003fff00003fff00003fff00003fff)
                flags := or(flags, add(x, CHECK_Q))
                mstore(out, x)
                x := and(shr(32, w), 0xffffffffffffffffffffffffffff)
                x := and(or(x, shl(72, x)), 0x000000000000000000ffffffffffffff000000000000000000ffffffffffffff)
                x := and(or(x, shl(36, x)), 0x000000000fffffff000000000fffffff000000000fffffff000000000fffffff)
                x := and(or(x, shl(18, x)), 0x00003fff00003fff00003fff00003fff00003fff00003fff00003fff00003fff)
                flags := or(flags, add(x, CHECK_Q))
                mstore(add(out, 0x20), x)
                ptr := add(ptr, 28)
            }
            valid := iszero(and(flags, TOP_BITS))
        }
    }

    /// @dev Decodes s2 into residues below q and returns ||s2||^2. Rejects negative zero, magnitudes above 2047,
    ///      codewords past bit 5000 and nonzero padding.
    function _decodeSignature(bytes calldata sig) private pure returns (bool valid, uint256 norm) {
        uint256 pos;
        assembly ("memory-safe") {
            // Finishes a codeword whose unary part starts with at least five zeros. Returns the codeword length,
            // or 25 for an invalid run of sixteen zeros.
            function longCodeword(w) -> n {
                n := 14
                w := shl(13, w)
                for {} and(lt(n, 25), iszero(shr(255, w))) {} {
                    n := add(n, 1)
                    w := shl(1, w)
                }
            }

            let base := add(sig.offset, 41)
            // Each lane gets (length << 8) | (sign << 7) | low7. Ascending writes overwrite the previous word's tail.
            // The table maps the five bits after low7 to the codeword length, with 14 for a longer run.
            for { let ptr := S2 } lt(ptr, S2_END) { ptr := add(ptr, 0x10) } {
                let w := shl(and(pos, 7), calldataload(add(base, shr(3, pos))))
                let n := byte(and(shr(243, w), 31), 0x0e0d0c0c0b0b0b0b0a0a0a0a0a0a0a0a09090909090909090909090909090909)
                if eq(n, 14) { n := longCodeword(w) }
                mstore(ptr, shl(224, or(shr(248, w), shl(8, n))))
                pos := add(pos, n)

                w := shl(and(pos, 7), calldataload(add(base, shr(3, pos))))
                n := byte(and(shr(243, w), 31), 0x0e0d0c0c0b0b0b0b0a0a0a0a0a0a0a0a09090909090909090909090909090909)
                if eq(n, 14) { n := longCodeword(w) }
                mstore(add(ptr, 4), shl(224, or(shr(248, w), shl(8, n))))
                pos := add(pos, n)

                w := shl(and(pos, 7), calldataload(add(base, shr(3, pos))))
                n := byte(and(shr(243, w), 31), 0x0e0d0c0c0b0b0b0b0a0a0a0a0a0a0a0a09090909090909090909090909090909)
                if eq(n, 14) { n := longCodeword(w) }
                mstore(add(ptr, 8), shl(224, or(shr(248, w), shl(8, n))))
                pos := add(pos, n)

                w := shl(and(pos, 7), calldataload(add(base, shr(3, pos))))
                n := byte(and(shr(243, w), 31), 0x0e0d0c0c0b0b0b0b0a0a0a0a0a0a0a0a09090909090909090909090909090909)
                if eq(n, 14) { n := longCodeword(w) }
                mstore(add(ptr, 12), shl(224, or(shr(248, w), shl(8, n))))
                pos := add(pos, n)
            }

            // Reading past the payload is harmless: any overrun is rejected here.
            let bad := gt(pos, 5000)
            for {} lt(pos, 5000) { pos := add(pos, 248) } {
                let w := shl(and(pos, 7), calldataload(add(base, shr(3, pos))))
                let left := sub(5000, pos)
                switch lt(left, 248)
                case 1 { w := shr(sub(256, left), w) }
                default { w := shr(8, w) }
                bad := or(bad, w)
            }

            let flags := 0
            for { let ptr := S2 } lt(ptr, S2_END) { ptr := add(ptr, 0x20) } {
                let x := mload(ptr)
                let t := and(shr(7, x), ONES)
                // Magnitude = low7 + 128 * (length - 9).
                let m := and(x, 0x0000007f0000007f0000007f0000007f0000007f0000007f0000007f0000007f)
                m := add(m, shr(1, and(x, 0x00001f0000001f0000001f0000001f0000001f0000001f0000001f0000001f00)))
                m := sub(m, 0x0000048000000480000004800000048000000480000004800000048000000480)
                // Top bit set iff m >= 2048.
                flags := or(flags, add(m, 0x7ffff8007ffff8007ffff8007ffff8007ffff8007ffff8007ffff8007ffff800))
                // Residue = sign ? q - m : m. Only negative zero reaches q.
                x := sub(add(m, mul(t, Q)), shl(1, and(m, mul(t, 0xffffffff))))
                flags := or(flags, add(x, CHECK_Q))
                mstore(ptr, x)
                // The top lane of m * reverse(m) is the sum of the eight squares.
                t := or(shr(128, m), shl(128, m))
                t := or(and(shr(64, t), PAIRS), shl(64, and(t, PAIRS)))
                t := or(and(shr(32, t), ODD), shl(32, and(t, ODD)))
                norm := add(norm, shr(224, mul(m, t)))
            }
            valid := iszero(or(bad, and(flags, TOP_BITS)))
        }
    }

    // ================================================================ SHAKE256 hash-to-point

    /// @dev Samples c from SHAKE256(nonce || message). Lanes hold unreduced accepted draws below 5q = 61,445.
    function _hashToPoint(bytes calldata message, bytes calldata sig) private pure {
        uint256 total = 40 + message.length;
        uint256 end = BUFFER + (total / 136 + 1) * 136;
        assembly ("memory-safe") {
            calldatacopy(BUFFER, add(sig.offset, 1), 40)
            calldatacopy(add(BUFFER, 40), message.offset, message.length)
            // Memory after the message is still zero. Both padding bits can share one byte.
            mstore8(add(BUFFER, total), 0x1f)
            let last := sub(end, 1)
            mstore8(last, or(byte(0, mload(last)), 0x80))
        }
        _storeRoundConstants();
        for (uint256 ptr = BUFFER; ptr < end; ptr += 136) {
            _absorbBlock(ptr);
            _keccakF();
        }

        uint256 out = CHALLENGE;
        while (true) {
            out = _sampleBlock(out);
            if (out >= CHALLENGE_END) break;
            _keccakF();
        }
    }

    /// @dev XORs 17 little-endian lanes into the state, four at a time.
    function _absorbBlock(uint256 ptr) private pure {
        assembly ("memory-safe") {
            for { let lane := STATE } lt(lane, 0x0680) { lane := add(lane, 0x80) } {
                let w := mload(ptr)
                // Only the first eight bytes of the fifth word belong to this block.
                if eq(lane, 0x0600) { w := shl(192, shr(192, w)) }
                // Reverse the bytes of each 64-bit group.
                w := or(and(shr(8, w), LOW8), shl(8, and(w, LOW8)))
                w := or(and(shr(16, w), LOW16), shl(16, and(w, LOW16)))
                w := or(and(shr(32, w), ODD), shl(32, and(w, ODD)))
                mstore(lane, xor(mload(lane), mul(shr(192, w), COPIES)))
                let next := add(lane, 0x20)
                mstore(next, xor(mload(next), mul(and(shr(128, w), LANE64), COPIES)))
                next := add(lane, 0x40)
                mstore(next, xor(mload(next), mul(and(shr(64, w), LANE64), COPIES)))
                next := add(lane, 0x60)
                mstore(next, xor(mload(next), mul(and(w, LANE64), COPIES)))
                ptr := add(ptr, 0x20)
            }
        }
    }

    /// @dev Rejection-samples the 68 big-endian draws of one block. A rejected draw is overwritten by the next one.
    function _sampleBlock(uint256 out) private pure returns (uint256) {
        assembly ("memory-safe") {
            for { let lane := STATE } lt(lane, STATE_RATE_END) { lane := add(lane, 0x20) } {
                let d := mload(lane)
                d := or(and(shr(8, d), 0x00ff00ff00ff00ff), shl(8, and(d, 0x00ff00ff00ff00ff)))
                let t := and(d, 0xffff)
                mstore(out, shl(224, t))
                out := add(out, shl(2, lt(t, 61445)))
                t := and(shr(16, d), 0xffff)
                mstore(out, shl(224, t))
                out := add(out, shl(2, lt(t, 61445)))
                t := and(shr(32, d), 0xffff)
                mstore(out, shl(224, t))
                out := add(out, shl(2, lt(t, 61445)))
                t := shr(48, d)
                mstore(out, shl(224, t))
                out := add(out, shl(2, lt(t, 61445)))
            }
        }
        return out;
    }

    function _storeRoundConstants() private pure {
        assembly ("memory-safe") {
            mstore(0x0c00, mul(0x0000000000000001, COPIES))
            mstore(0x0c20, mul(0x0000000000008082, COPIES))
            mstore(0x0c40, mul(0x800000000000808a, COPIES))
            mstore(0x0c60, mul(0x8000000080008000, COPIES))
            mstore(0x0c80, mul(0x000000000000808b, COPIES))
            mstore(0x0ca0, mul(0x0000000080000001, COPIES))
            mstore(0x0cc0, mul(0x8000000080008081, COPIES))
            mstore(0x0ce0, mul(0x8000000000008009, COPIES))
            mstore(0x0d00, mul(0x000000000000008a, COPIES))
            mstore(0x0d20, mul(0x0000000000000088, COPIES))
            mstore(0x0d40, mul(0x0000000080008009, COPIES))
            mstore(0x0d60, mul(0x000000008000000a, COPIES))
            mstore(0x0d80, mul(0x000000008000808b, COPIES))
            mstore(0x0da0, mul(0x800000000000008b, COPIES))
            mstore(0x0dc0, mul(0x8000000000008089, COPIES))
            mstore(0x0de0, mul(0x8000000000008003, COPIES))
            mstore(0x0e00, mul(0x8000000000008002, COPIES))
            mstore(0x0e20, mul(0x8000000000000080, COPIES))
            mstore(0x0e40, mul(0x000000000000800a, COPIES))
            mstore(0x0e60, mul(0x800000008000000a, COPIES))
            mstore(0x0e80, mul(0x8000000080008081, COPIES))
            mstore(0x0ea0, mul(0x8000000000008080, COPIES))
            mstore(0x0ec0, mul(0x0000000080000001, COPIES))
            mstore(0x0ee0, mul(0x8000000080008008, COPIES))
        }
    }

    /// @dev Keccak-f[1600]. Every 64-bit lane is stored four times in one word, so a plain shift acts as a rotation
    ///      except near the ends of the word. Rotations by up to 28 shift left and larger ones shift right by at
    ///      most 28. Theta adds one more left shift per round, so after two rounds bits 58 to 199 are correct.
    ///      The second round therefore takes bits 64 to 127 and repeats them again.
    ///      In row r of rho-pi, column x reads lane i = (x + 3r) % 5 + 5x.
    function _keccakF() private pure {
        assembly ("memory-safe") {
            for { let p := ROUND_CONSTANTS } lt(p, ROUND_CONSTANTS_END) { p := add(p, 0x40) } {
                // Even round: 0x0400 -> 0x0800.
                {
                    let c0 := xor(xor(xor(xor(mload(0x400), mload(0x4a0)), mload(0x540)), mload(0x5e0)), mload(0x680))
                    let c1 := xor(xor(xor(xor(mload(0x420), mload(0x4c0)), mload(0x560)), mload(0x600)), mload(0x6a0))
                    let c2 := xor(xor(xor(xor(mload(0x440), mload(0x4e0)), mload(0x580)), mload(0x620)), mload(0x6c0))
                    let c3 := xor(xor(xor(xor(mload(0x460), mload(0x500)), mload(0x5a0)), mload(0x640)), mload(0x6e0))
                    let c4 := xor(xor(xor(xor(mload(0x480), mload(0x520)), mload(0x5c0)), mload(0x660)), mload(0x700))
                    let d0 := xor(c4, shl(1, c1))
                    let d1 := xor(c0, shl(1, c2))
                    let d2 := xor(c1, shl(1, c3))
                    let d3 := xor(c2, shl(1, c4))
                    let d4 := xor(c3, shl(1, c0))
                    let rc := mload(p)
                    {
                        let b0 := xor(mload(0x0400), d0)
                        let b1 := shr(20, xor(mload(0x04c0), d1))
                        let b2 := shr(21, xor(mload(0x0580), d2))
                        let b3 := shl(21, xor(mload(0x0640), d3))
                        let b4 := shl(14, xor(mload(0x0700), d4))
                        mstore(0x0800, xor(xor(b0, and(not(b1), b2)), rc))
                        mstore(0x0820, xor(b1, and(not(b2), b3)))
                        mstore(0x0840, xor(b2, and(not(b3), b4)))
                        mstore(0x0860, xor(b3, and(not(b4), b0)))
                        mstore(0x0880, xor(b4, and(not(b0), b1)))
                    }
                    {
                        let b0 := shl(28, xor(mload(0x0460), d3))
                        let b1 := shl(20, xor(mload(0x0520), d4))
                        let b2 := shl(3, xor(mload(0x0540), d0))
                        let b3 := shr(19, xor(mload(0x0600), d1))
                        let b4 := shr(3, xor(mload(0x06c0), d2))
                        mstore(0x08a0, xor(b0, and(not(b1), b2)))
                        mstore(0x08c0, xor(b1, and(not(b2), b3)))
                        mstore(0x08e0, xor(b2, and(not(b3), b4)))
                        mstore(0x0900, xor(b3, and(not(b4), b0)))
                        mstore(0x0920, xor(b4, and(not(b0), b1)))
                    }
                    {
                        let b0 := shl(1, xor(mload(0x0420), d1))
                        let b1 := shl(6, xor(mload(0x04e0), d2))
                        let b2 := shl(25, xor(mload(0x05a0), d3))
                        let b3 := shl(8, xor(mload(0x0660), d4))
                        let b4 := shl(18, xor(mload(0x0680), d0))
                        mstore(0x0940, xor(b0, and(not(b1), b2)))
                        mstore(0x0960, xor(b1, and(not(b2), b3)))
                        mstore(0x0980, xor(b2, and(not(b3), b4)))
                        mstore(0x09a0, xor(b3, and(not(b4), b0)))
                        mstore(0x09c0, xor(b4, and(not(b0), b1)))
                    }
                    {
                        let b0 := shl(27, xor(mload(0x0480), d4))
                        let b1 := shr(28, xor(mload(0x04a0), d0))
                        let b2 := shl(10, xor(mload(0x0560), d1))
                        let b3 := shl(15, xor(mload(0x0620), d2))
                        let b4 := shr(8, xor(mload(0x06e0), d3))
                        mstore(0x09e0, xor(b0, and(not(b1), b2)))
                        mstore(0x0a00, xor(b1, and(not(b2), b3)))
                        mstore(0x0a20, xor(b2, and(not(b3), b4)))
                        mstore(0x0a40, xor(b3, and(not(b4), b0)))
                        mstore(0x0a60, xor(b4, and(not(b0), b1)))
                    }
                    {
                        let b0 := shr(2, xor(mload(0x0440), d2))
                        let b1 := shr(9, xor(mload(0x0500), d3))
                        let b2 := shr(25, xor(mload(0x05c0), d4))
                        let b3 := shr(23, xor(mload(0x05e0), d0))
                        let b4 := shl(2, xor(mload(0x06a0), d1))
                        mstore(0x0a80, xor(b0, and(not(b1), b2)))
                        mstore(0x0aa0, xor(b1, and(not(b2), b3)))
                        mstore(0x0ac0, xor(b2, and(not(b3), b4)))
                        mstore(0x0ae0, xor(b3, and(not(b4), b0)))
                        mstore(0x0b00, xor(b4, and(not(b0), b1)))
                    }
                }
                // Odd round: 0x0800 -> 0x0400, restoring four clean copies.
                {
                    let c0 := xor(xor(xor(xor(mload(0x800), mload(0x8a0)), mload(0x940)), mload(0x9e0)), mload(0xa80))
                    let c1 := xor(xor(xor(xor(mload(0x820), mload(0x8c0)), mload(0x960)), mload(0xa00)), mload(0xaa0))
                    let c2 := xor(xor(xor(xor(mload(0x840), mload(0x8e0)), mload(0x980)), mload(0xa20)), mload(0xac0))
                    let c3 := xor(xor(xor(xor(mload(0x860), mload(0x900)), mload(0x9a0)), mload(0xa40)), mload(0xae0))
                    let c4 := xor(xor(xor(xor(mload(0x880), mload(0x920)), mload(0x9c0)), mload(0xa60)), mload(0xb00))
                    let d0 := xor(c4, shl(1, c1))
                    let d1 := xor(c0, shl(1, c2))
                    let d2 := xor(c1, shl(1, c3))
                    let d3 := xor(c2, shl(1, c4))
                    let d4 := xor(c3, shl(1, c0))
                    let rc := mload(add(p, 0x20))
                    {
                        let b0 := xor(mload(0x0800), d0)
                        let b1 := shr(20, xor(mload(0x08c0), d1))
                        let b2 := shr(21, xor(mload(0x0980), d2))
                        let b3 := shl(21, xor(mload(0x0a40), d3))
                        let b4 := shl(14, xor(mload(0x0b00), d4))
                        mstore(0x0400, mul(and(shr(64, xor(xor(b0, and(not(b1), b2)), rc)), LANE64), COPIES))
                        mstore(0x0420, mul(and(shr(64, xor(b1, and(not(b2), b3))), LANE64), COPIES))
                        mstore(0x0440, mul(and(shr(64, xor(b2, and(not(b3), b4))), LANE64), COPIES))
                        mstore(0x0460, mul(and(shr(64, xor(b3, and(not(b4), b0))), LANE64), COPIES))
                        mstore(0x0480, mul(and(shr(64, xor(b4, and(not(b0), b1))), LANE64), COPIES))
                    }
                    {
                        let b0 := shl(28, xor(mload(0x0860), d3))
                        let b1 := shl(20, xor(mload(0x0920), d4))
                        let b2 := shl(3, xor(mload(0x0940), d0))
                        let b3 := shr(19, xor(mload(0x0a00), d1))
                        let b4 := shr(3, xor(mload(0x0ac0), d2))
                        mstore(0x04a0, mul(and(shr(64, xor(b0, and(not(b1), b2))), LANE64), COPIES))
                        mstore(0x04c0, mul(and(shr(64, xor(b1, and(not(b2), b3))), LANE64), COPIES))
                        mstore(0x04e0, mul(and(shr(64, xor(b2, and(not(b3), b4))), LANE64), COPIES))
                        mstore(0x0500, mul(and(shr(64, xor(b3, and(not(b4), b0))), LANE64), COPIES))
                        mstore(0x0520, mul(and(shr(64, xor(b4, and(not(b0), b1))), LANE64), COPIES))
                    }
                    {
                        let b0 := shl(1, xor(mload(0x0820), d1))
                        let b1 := shl(6, xor(mload(0x08e0), d2))
                        let b2 := shl(25, xor(mload(0x09a0), d3))
                        let b3 := shl(8, xor(mload(0x0a60), d4))
                        let b4 := shl(18, xor(mload(0x0a80), d0))
                        mstore(0x0540, mul(and(shr(64, xor(b0, and(not(b1), b2))), LANE64), COPIES))
                        mstore(0x0560, mul(and(shr(64, xor(b1, and(not(b2), b3))), LANE64), COPIES))
                        mstore(0x0580, mul(and(shr(64, xor(b2, and(not(b3), b4))), LANE64), COPIES))
                        mstore(0x05a0, mul(and(shr(64, xor(b3, and(not(b4), b0))), LANE64), COPIES))
                        mstore(0x05c0, mul(and(shr(64, xor(b4, and(not(b0), b1))), LANE64), COPIES))
                    }
                    {
                        let b0 := shl(27, xor(mload(0x0880), d4))
                        let b1 := shr(28, xor(mload(0x08a0), d0))
                        let b2 := shl(10, xor(mload(0x0960), d1))
                        let b3 := shl(15, xor(mload(0x0a20), d2))
                        let b4 := shr(8, xor(mload(0x0ae0), d3))
                        mstore(0x05e0, mul(and(shr(64, xor(b0, and(not(b1), b2))), LANE64), COPIES))
                        mstore(0x0600, mul(and(shr(64, xor(b1, and(not(b2), b3))), LANE64), COPIES))
                        mstore(0x0620, mul(and(shr(64, xor(b2, and(not(b3), b4))), LANE64), COPIES))
                        mstore(0x0640, mul(and(shr(64, xor(b3, and(not(b4), b0))), LANE64), COPIES))
                        mstore(0x0660, mul(and(shr(64, xor(b4, and(not(b0), b1))), LANE64), COPIES))
                    }
                    {
                        let b0 := shr(2, xor(mload(0x0840), d2))
                        let b1 := shr(9, xor(mload(0x0900), d3))
                        let b2 := shr(25, xor(mload(0x09c0), d4))
                        let b3 := shr(23, xor(mload(0x09e0), d0))
                        let b4 := shl(2, xor(mload(0x0aa0), d1))
                        mstore(0x0680, mul(and(shr(64, xor(b0, and(not(b1), b2))), LANE64), COPIES))
                        mstore(0x06a0, mul(and(shr(64, xor(b1, and(not(b2), b3))), LANE64), COPIES))
                        mstore(0x06c0, mul(and(shr(64, xor(b2, and(not(b3), b4))), LANE64), COPIES))
                        mstore(0x06e0, mul(and(shr(64, xor(b3, and(not(b4), b0))), LANE64), COPIES))
                        mstore(0x0700, mul(and(shr(64, xor(b4, and(not(b0), b1))), LANE64), COPIES))
                    }
                }
            }
        }
    }

    // ================================================================ ring arithmetic

    /// @dev Lane k holds psi^rev9(k) * 2^16 mod q for psi = 49, a primitive 1024-th root of unity.
    ///      T[2^s + k] = T[k] * psi^(2^(8 - s)), so each pass doubles the table. Entries stay below 1.231q.
    function _computeTwiddles() private pure {
        assembly ("memory-safe") {
            mstore(TWIDDLES, 0x00000ffb00001ed000002b3400002bc800001b30000010f6000018830000261f)
            // Montgomery forms of psi^32, psi^16, psi^8, psi^4, psi^2 and psi, consumed from the low end.
            let factors := 0x0efb0dfc15c12fb2046e0637
            for { let size := 0x20 } lt(size, 0x0800) { size := shl(1, size) } {
                let w := and(factors, 0xffff)
                factors := shr(16, factors)
                let end := add(TWIDDLES, size)
                for { let ptr := TWIDDLES } lt(ptr, end) { ptr := add(ptr, 0x20) } {
                    let v := mul(mload(ptr), w)
                    v := shr(16, add(v, mul(and(mul(and(v, LOW16), Q_NEG_INV), LOW16), Q)))
                    mstore(add(ptr, size), v)
                }
            }
        }
    }

    /// @dev Negacyclic transform to bit-reversed order. Lane bounds in units of q, starting from 1:
    ///      6, 11, 16, (reduce) 7, 12, 17, (reduce) 7, 12, 17. A butterfly input y <= 17q gives
    ///      y * twiddle + 2^16 * q < 2^32 and a reduced product below 5q.
    function _forward(uint256 poly) private pure {
        _forwardLayer(poly, 1, 0x0400);
        _forwardLayer(poly, 2, 0x0200);
        _forwardLayer(poly, 4, 0x0100);
        _forwardLayerReduced(poly, 8, 0x80);
        _forwardLayer(poly, 16, 0x40);
        _forwardLayer(poly, 32, 0x20);
        _forwardWords(poly);
    }

    /// @dev Butterflies (x, y) -> (x + wy, x - wy) between words that are `len` bytes apart.
    function _forwardLayer(uint256 poly, uint256 groups, uint256 len) private pure {
        assembly ("memory-safe") {
            let tw := add(TWIDDLES, shl(2, groups))
            let end := add(poly, 0x0800)
            for { let lo := poly } lt(lo, end) { tw := add(tw, 4) } {
                let w := shr(224, mload(tw))
                for { let lim := add(lo, len) } lt(lo, lim) { lo := add(lo, 0x20) } {
                    let x := mload(lo)
                    let v := mul(mload(add(lo, len)), w)
                    v := shr(16, add(v, mul(and(mul(and(v, LOW16), Q_NEG_INV), LOW16), Q)))
                    mstore(lo, add(x, v))
                    mstore(add(lo, len), sub(add(x, Q5), v))
                }
                lo := add(lo, len)
            }
        }
    }

    /// @dev As above, but first brings x below 2q. 5460 = floor(2^26 / q) never overestimates the quotient.
    function _forwardLayerReduced(uint256 poly, uint256 groups, uint256 len) private pure {
        assembly ("memory-safe") {
            let tw := add(TWIDDLES, shl(2, groups))
            let end := add(poly, 0x0800)
            for { let lo := poly } lt(lo, end) { tw := add(tw, 4) } {
                let w := shr(224, mload(tw))
                for { let lim := add(lo, len) } lt(lo, lim) { lo := add(lo, 0x20) } {
                    let x := mload(lo)
                    x := sub(x, mul(and(shr(26, mul(x, 5460)), LOW6), Q))
                    let v := mul(mload(add(lo, len)), w)
                    v := shr(16, add(v, mul(and(mul(and(v, LOW16), Q_NEG_INV), LOW16), Q)))
                    mstore(lo, add(x, v))
                    mstore(add(lo, len), sub(add(x, Q5), v))
                }
                lo := add(lo, len)
            }
        }
    }

    /// @dev Final three layers, with 64, 128 and 256 groups, inside each word.
    function _forwardWords(uint256 poly) private pure {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 0x0800) { i := add(i, 0x20) } {
                let ptr := add(poly, i)
                let x := mload(ptr)

                // Lanes 0-3 with 4-7, one twiddle.
                let v := mul(and(x, HALF), shr(224, mload(add(add(TWIDDLES, 0x0100), shr(3, i)))))
                v := shr(16, add(v, mul(and(mul(and(v, LOW16), Q_NEG_INV), LOW16), Q)))
                x := shr(128, x)
                x := sub(x, mul(and(shr(26, mul(x, 5460)), LOW6), Q))
                x := or(shl(128, add(x, v)), sub(add(x, Q5_HALF), v))

                // Lanes 0-1 with 2-3 and 4-5 with 6-7, two twiddles.
                let t := mload(add(add(TWIDDLES, 0x0200), shr(2, i)))
                v := mul(and(x, LANES23), shr(224, t))
                v := add(v, mul(and(x, LANE64), and(shr(192, t), 0xffffffff)))
                v := shr(16, add(v, mul(and(mul(and(v, LOW16), Q_NEG_INV), LOW16), Q)))
                x := and(shr(64, x), PAIRS)
                x := or(shl(64, add(x, v)), sub(add(x, Q5_PAIRS), v))

                // Adjacent lanes, four twiddles.
                t := mload(add(add(TWIDDLES, 0x0400), shr(1, i)))
                v := mul(and(x, LANE1), shr(224, t))
                v := add(v, mul(and(x, LANE3), and(shr(192, t), 0xffffffff)))
                v := add(v, mul(and(x, LANE5), and(shr(160, t), 0xffffffff)))
                v := add(v, mul(and(x, 0xffffffff), and(shr(128, t), 0xffffffff)))
                v := shr(16, add(v, mul(and(mul(and(v, LOW16), Q_NEG_INV), LOW16), Q)))
                x := and(shr(32, x), ODD)
                mstore(ptr, or(shl(32, add(x, v)), sub(add(x, Q5_ODD), v)))
            }
        }
    }

    /// @dev S2 = S2 * KEY lane by lane, fully reduced.
    function _pointwise() private pure {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 0x0800) { i := add(i, 0x20) } {
                let a := mload(add(S2, i))
                let b := mload(add(KEY, i))
                let r := mulmod(shr(224, a), shr(224, b), Q)
                r := or(shl(32, r), mulmod(and(shr(192, a), 0xffffffff), and(shr(192, b), 0xffffffff), Q))
                r := or(shl(32, r), mulmod(and(shr(160, a), 0xffffffff), and(shr(160, b), 0xffffffff), Q))
                r := or(shl(32, r), mulmod(and(shr(128, a), 0xffffffff), and(shr(128, b), 0xffffffff), Q))
                r := or(shl(32, r), mulmod(and(shr(96, a), 0xffffffff), and(shr(96, b), 0xffffffff), Q))
                r := or(shl(32, r), mulmod(and(shr(64, a), 0xffffffff), and(shr(64, b), 0xffffffff), Q))
                r := or(shl(32, r), mulmod(and(shr(32, a), 0xffffffff), and(shr(32, b), 0xffffffff), Q))
                r := or(shl(32, r), mulmod(and(a, 0xffffffff), and(b, 0xffffffff), Q))
                mstore(add(S2, i), r)
            }
        }
    }

    /// @dev Unscaled inverse transform, so the output carries a factor 512. The inverse twiddle of group j among g is
    ///      -T[2g - 1 - j]. The butterfly (x, y) -> (x + y, (y - x) * T[2g - 1 - j]) absorbs the sign.
    ///      Lane bounds in units of q, starting from 1: 2, 4, 8, then below 5 after each word layer.
    function _inverse(uint256 poly) private pure {
        _inverseWords(poly);
        _inverseLayer(poly, 32, 0x20);
        _inverseLayer(poly, 16, 0x40);
        _inverseLayer(poly, 8, 0x80);
        _inverseLayer(poly, 4, 0x0100);
        _inverseLayer(poly, 2, 0x0200);
        _inverseLayer(poly, 1, 0x0400);
    }

    function _inverseWords(uint256 poly) private pure {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 0x0800) { i := add(i, 0x20) } {
                let ptr := add(poly, i)
                let x := mload(ptr)

                // Adjacent lanes. The top four lanes of t are T[508 - 4j .. 511 - 4j], used in reverse.
                let t := mload(sub(add(TWIDDLES, 0x07f0), shr(1, i)))
                let u := and(shr(32, x), ODD)
                x := and(x, ODD)
                let v := sub(add(x, Q1_ODD), u)
                u := add(u, x)
                x := mul(and(v, LANE1), and(shr(128, t), 0xffffffff))
                x := add(x, mul(and(v, LANE3), and(shr(160, t), 0xffffffff)))
                x := add(x, mul(and(v, LANE5), and(shr(192, t), 0xffffffff)))
                x := add(x, mul(and(v, 0xffffffff), shr(224, t)))
                x := shr(16, add(x, mul(and(mul(and(x, LOW16), Q_NEG_INV), LOW16), Q)))
                x := or(shl(32, u), x)

                // Lanes 0-1 with 2-3 and 4-5 with 6-7. The top two lanes of t are T[254 - 2j] and T[255 - 2j].
                t := mload(sub(add(TWIDDLES, 0x03f8), shr(2, i)))
                u := and(shr(64, x), PAIRS)
                x := and(x, PAIRS)
                v := sub(add(x, Q2_PAIRS), u)
                u := add(u, x)
                x := mul(and(v, LANES23), and(shr(192, t), 0xffffffff))
                x := add(x, mul(and(v, LANE64), shr(224, t)))
                x := shr(16, add(x, mul(and(mul(and(x, LOW16), Q_NEG_INV), LOW16), Q)))
                x := or(shl(64, u), x)

                // Lanes 0-3 with 4-7, twiddle T[127 - j].
                u := shr(128, x)
                x := and(x, HALF)
                v := sub(add(x, Q4_HALF), u)
                u := add(u, x)
                x := mul(v, shr(224, mload(sub(add(TWIDDLES, 0x01fc), shr(3, i)))))
                x := shr(16, add(x, mul(and(mul(and(x, LOW16), Q_NEG_INV), LOW16), Q)))
                mstore(ptr, or(shl(128, u), x))
            }
        }
    }

    function _inverseLayer(uint256 poly, uint256 groups, uint256 len) private pure {
        assembly ("memory-safe") {
            let tw := add(TWIDDLES, sub(shl(3, groups), 4))
            let end := add(poly, 0x0800)
            for { let lo := poly } lt(lo, end) { tw := sub(tw, 4) } {
                let w := shr(224, mload(tw))
                for { let lim := add(lo, len) } lt(lo, lim) { lo := add(lo, 0x20) } {
                    let x := mload(lo)
                    let y := mload(add(lo, len))
                    let v := mul(sub(add(y, Q8), x), w)
                    v := shr(16, add(v, mul(and(mul(and(v, LOW16), Q_NEG_INV), LOW16), Q)))
                    mstore(add(lo, len), v)
                    x := add(x, y)
                    mstore(lo, sub(x, mul(and(shr(26, mul(x, 5460)), LOW6), Q)))
                }
                lo := add(lo, len)
            }
        }
    }

    /// @dev Returns ||s1||^2 for the centered s1 = c - S2 / 512.
    function _residualNorm() private pure returns (uint256 norm) {
        assembly ("memory-safe") {
            let sums := 0
            for { let i := 0 } lt(i, 0x0800) { i := add(i, 0x20) } {
                // redc(128 * p) = p / 512 mod q, since 2^16 / 128 = 512.
                let v := shl(7, mload(add(S2, i)))
                v := shr(16, add(v, mul(and(mul(and(v, LOW16), Q_NEG_INV), LOW16), Q)))
                // x = c - v + 2q + 6145 lies in [1, 92167]. There floor(x * 43687 / 2^29) = floor((x - 1) / q),
                // so the remainder is s1 + 6145 with s1 in [-6144, 6144].
                let x := add(mload(add(CHALLENGE, i)), CENTERING)
                x := sub(x, v)
                x := sub(x, mul(and(shr(29, mul(x, 43687)), LOW3), Q))
                sums := add(sums, x)
                // The top lane of x * reverse(x) is the sum of the eight squares, below 2^31.
                v := or(shr(128, x), shl(128, x))
                v := or(and(shr(64, v), PAIRS), shl(64, and(v, PAIRS)))
                v := or(and(shr(32, v), ODD), shl(32, and(v, ODD)))
                norm := add(norm, shr(224, mul(x, v)))
            }
            // Sum of (x - 6145)^2 = sum of x^2 - 12290 * sum of x + 512 * 6145^2.
            norm := sub(add(norm, 19333644800), mul(12290, shr(224, mul(sums, ONES))))
        }
    }
}
