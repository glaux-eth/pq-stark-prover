// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IMlDsa65Verifier {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata sig)
        external
        view
        returns (bool);
}

/// @notice Stateless FIPS 204 ML-DSA-65 verification (pure mode), including the full on-chain ExpandA.
/// @dev Unaudited research code. Malformed input returns false.
///
///      Every 256-bit word holds four independent 64-bit lanes, lane 0 in the low bits. Keccak-f[1600] permutes four
///      states at once and each NTT transforms four polynomials at once. Lane bounds are stated where they matter.
///
///      `_verify` owns all memory from 0x100 upward and leaves the free memory pointer untouched. It relies on running
///      once per external call, because it expects fresh memory to be zero.
///
///      0x0100  Keccak state, 25 words        0x4c00  ZA: z0 z1 z2 z3
///      0x0500  alternate state, 25 words     0x6c00  ZB: z4 c t0 t1
///      0x0900  round constants, 24 words     0x8c00  ZC: t2 t3 t4 t5
///      0x0c00  zetas, 256 words              0xac00  WA: w0 w1 w2 w3
///      0x2c00  zeta quotients, 256 words     0xcc00  WB: w4 w5
///      0xec00  rho lanes, 4 words            0xf000  mu || w1Encode(w1)
///      0xf400  hash input and ExpandA candidates, open-ended
contract DirectMlDsa65Verifier is IMlDsa65Verifier {
    uint256 public constant PUBLIC_KEY_BYTES = 1952;
    uint256 public constant SIGNATURE_BYTES = 3309;

    uint256 private constant Q = 8380417;

    uint256 private constant RC = 0x0900;
    uint256 private constant ZETA = 0x0c00;
    uint256 private constant ZETAQ = 0x2c00;
    uint256 private constant ZA = 0x4c00;
    uint256 private constant ZB = 0x6c00;
    uint256 private constant ZC = 0x8c00;
    uint256 private constant WA = 0xac00;
    uint256 private constant WB = 0xcc00;
    uint256 private constant RHO = 0xec00;
    uint256 private constant OUT = 0xf000;
    uint256 private constant BUF = 0xf400;

    uint256 private constant M64 = 0xffffffffffffffff;
    uint256 private constant M128 = 0xffffffffffffffffffffffffffffffff;
    uint256 private constant LANE1 = 0xffffffffffffffff0000000000000000;

    // Lr selects the low r bits of every lane and Hr the other 64 - r bits.
    uint256 private constant L1 = 0x0000000000000001000000000000000100000000000000010000000000000001;
    uint256 private constant H1 = 0xfffffffffffffffefffffffffffffffefffffffffffffffefffffffffffffffe;
    uint256 private constant L2 = 0x0000000000000003000000000000000300000000000000030000000000000003;
    uint256 private constant H2 = 0xfffffffffffffffcfffffffffffffffcfffffffffffffffcfffffffffffffffc;
    uint256 private constant L3 = 0x0000000000000007000000000000000700000000000000070000000000000007;
    uint256 private constant H3 = 0xfffffffffffffff8fffffffffffffff8fffffffffffffff8fffffffffffffff8;
    uint256 private constant L4 = 0x000000000000000f000000000000000f000000000000000f000000000000000f;
    uint256 private constant L6 = 0x000000000000003f000000000000003f000000000000003f000000000000003f;
    uint256 private constant H6 = 0xffffffffffffffc0ffffffffffffffc0ffffffffffffffc0ffffffffffffffc0;
    uint256 private constant L7 = 0x000000000000007f000000000000007f000000000000007f000000000000007f;
    uint256 private constant L8 = 0x00000000000000ff00000000000000ff00000000000000ff00000000000000ff;
    uint256 private constant H8 = 0xffffffffffffff00ffffffffffffff00ffffffffffffff00ffffffffffffff00;
    uint256 private constant L10 = 0x00000000000003ff00000000000003ff00000000000003ff00000000000003ff;
    uint256 private constant H10 = 0xfffffffffffffc00fffffffffffffc00fffffffffffffc00fffffffffffffc00;
    uint256 private constant L13 = 0x0000000000001fff0000000000001fff0000000000001fff0000000000001fff;
    uint256 private constant L14 = 0x0000000000003fff0000000000003fff0000000000003fff0000000000003fff;
    uint256 private constant H14 = 0xffffffffffffc000ffffffffffffc000ffffffffffffc000ffffffffffffc000;
    uint256 private constant L15 = 0x0000000000007fff0000000000007fff0000000000007fff0000000000007fff;
    uint256 private constant H15 = 0xffffffffffff8000ffffffffffff8000ffffffffffff8000ffffffffffff8000;
    uint256 private constant L16 = 0x000000000000ffff000000000000ffff000000000000ffff000000000000ffff;
    uint256 private constant L17 = 0x000000000001ffff000000000001ffff000000000001ffff000000000001ffff;
    uint256 private constant L18 = 0x000000000003ffff000000000003ffff000000000003ffff000000000003ffff;
    uint256 private constant H18 = 0xfffffffffffc0000fffffffffffc0000fffffffffffc0000fffffffffffc0000;
    uint256 private constant L20 = 0x00000000000fffff00000000000fffff00000000000fffff00000000000fffff;
    uint256 private constant H20 = 0xfffffffffff00000fffffffffff00000fffffffffff00000fffffffffff00000;
    uint256 private constant L21 = 0x00000000001fffff00000000001fffff00000000001fffff00000000001fffff;
    uint256 private constant H21 = 0xffffffffffe00000ffffffffffe00000ffffffffffe00000ffffffffffe00000;
    uint256 private constant L23 = 0x00000000007fffff00000000007fffff00000000007fffff00000000007fffff;
    uint256 private constant L25 = 0x0000000001ffffff0000000001ffffff0000000001ffffff0000000001ffffff;
    uint256 private constant H25 = 0xfffffffffe000000fffffffffe000000fffffffffe000000fffffffffe000000;
    uint256 private constant L27 = 0x0000000007ffffff0000000007ffffff0000000007ffffff0000000007ffffff;
    uint256 private constant H27 = 0xfffffffff8000000fffffffff8000000fffffffff8000000fffffffff8000000;
    uint256 private constant L28 = 0x000000000fffffff000000000fffffff000000000fffffff000000000fffffff;
    uint256 private constant H28 = 0xfffffffff0000000fffffffff0000000fffffffff0000000fffffffff0000000;
    uint256 private constant L32 = 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff;
    uint256 private constant L36 = 0x0000000fffffffff0000000fffffffff0000000fffffffff0000000fffffffff;
    uint256 private constant H36 = 0xfffffff000000000fffffff000000000fffffff000000000fffffff000000000;
    uint256 private constant L39 = 0x0000007fffffffff0000007fffffffff0000007fffffffff0000007fffffffff;
    uint256 private constant H39 = 0xffffff8000000000ffffff8000000000ffffff8000000000ffffff8000000000;
    uint256 private constant L41 = 0x000001ffffffffff000001ffffffffff000001ffffffffff000001ffffffffff;
    uint256 private constant H41 = 0xfffffe0000000000fffffe0000000000fffffe0000000000fffffe0000000000;
    uint256 private constant L43 = 0x000007ffffffffff000007ffffffffff000007ffffffffff000007ffffffffff;
    uint256 private constant H43 = 0xfffff80000000000fffff80000000000fffff80000000000fffff80000000000;
    uint256 private constant L44 = 0x00000fffffffffff00000fffffffffff00000fffffffffff00000fffffffffff;
    uint256 private constant H44 = 0xfffff00000000000fffff00000000000fffff00000000000fffff00000000000;
    uint256 private constant L45 = 0x00001fffffffffff00001fffffffffff00001fffffffffff00001fffffffffff;
    uint256 private constant H45 = 0xffffe00000000000ffffe00000000000ffffe00000000000ffffe00000000000;
    uint256 private constant L55 = 0x007fffffffffffff007fffffffffffff007fffffffffffff007fffffffffffff;
    uint256 private constant H55 = 0xff80000000000000ff80000000000000ff80000000000000ff80000000000000;
    uint256 private constant L56 = 0x00ffffffffffffff00ffffffffffffff00ffffffffffffff00ffffffffffffff;
    uint256 private constant H56 = 0xff00000000000000ff00000000000000ff00000000000000ff00000000000000;
    uint256 private constant L61 = 0x1fffffffffffffff1fffffffffffffff1fffffffffffffff1fffffffffffffff;
    uint256 private constant H61 = 0xe000000000000000e000000000000000e000000000000000e000000000000000;
    uint256 private constant L62 = 0x3fffffffffffffff3fffffffffffffff3fffffffffffffff3fffffffffffffff;
    uint256 private constant H62 = 0xc000000000000000c000000000000000c000000000000000c000000000000000;

    // Byte swaps within a lane. The 32-bit step reuses L32.
    uint256 private constant SWAP8 = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;
    uint256 private constant SWAP16 = 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff;

    // Per-lane arithmetic constants.
    uint256 private constant TWO_Q = 0x0000000000ffc0020000000000ffc0020000000000ffc0020000000000ffc002;
    uint256 private constant Q_SHL_28 = 0x0007fe00100000000007fe00100000000007fe00100000000007fe0010000000;
    uint256 private constant TWO24_MINUS_Q = 0x0000000000801fff0000000000801fff0000000000801fff0000000000801fff;
    uint256 private constant TWO21 = 0x0000000000200000000000000020000000000000002000000000000000200000;

    // Column and row bytes for the four SHAKE128 streams of a batch, before adding the first column.
    uint256 private constant ROWS_0123 = 0x0000000000000300000000000000020000000000000001000000000000000000;
    uint256 private constant ROWS_45 = 0x0000000000000501000000000000040100000000000005000000000000000400;

    /// @notice Verifies a pure ML-DSA-65 signature under a context of at most 255 bytes.
    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata sig)
        external
        view
        override
        returns (bool)
    {
        return _verify(pk, message, context, sig);
    }

    /// @notice Verifies a pure ML-DSA-65 signature under the empty context.
    function verify(bytes calldata pk, bytes calldata message, bytes calldata sig) external view returns (bool) {
        return _verify(pk, message, message[:0], sig);
    }

    function _verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata sig)
        private
        pure
        returns (bool valid)
    {
        if (pk.length != PUBLIC_KEY_BYTES || sig.length != SIGNATURE_BYTES || context.length > 255) return false;

        // References to Solidity variables and constants keep solc's Yul optimizer off this block, so the stack layout
        // below is the one that gets compiled.
        assembly {
            // Reject from any depth: ABI-encoded false.
            function fail() {
                mstore(0, 0)
                return(0, 0x20)
            }

            // ------------------------------------------------------------------ Keccak

            // Four parallel Keccak-f[1600] permutations of the state at 0x100. Each iteration runs two rounds,
            // 0x100 -> 0x500 -> 0x100. Rows are emitted as soon as their inputs exist to limit stack depth.
            function keccakF() {
                for { let i := RC } lt(i, 0x0c00) { i := add(i, 0x40) } {
                    {
                        let c0 :=
                            xor(xor(xor(xor(mload(0x100), mload(0x1a0)), mload(0x240)), mload(0x2e0)), mload(0x380))
                        let c1 :=
                            xor(xor(xor(xor(mload(0x120), mload(0x1c0)), mload(0x260)), mload(0x300)), mload(0x3a0))
                        let c2 :=
                            xor(xor(xor(xor(mload(0x140), mload(0x1e0)), mload(0x280)), mload(0x320)), mload(0x3c0))
                        let c3 :=
                            xor(xor(xor(xor(mload(0x160), mload(0x200)), mload(0x2a0)), mload(0x340)), mload(0x3e0))
                        let c4 :=
                            xor(xor(xor(xor(mload(0x180), mload(0x220)), mload(0x2c0)), mload(0x360)), mload(0x400))
                        let d0 := xor(c4, or(and(shl(1, c1), H1), and(shr(63, c1), L1)))
                        let d1 := xor(c0, or(and(shl(1, c2), H1), and(shr(63, c2), L1)))
                        let d2 := xor(c1, or(and(shl(1, c3), H1), and(shr(63, c3), L1)))
                        let d3 := xor(c2, or(and(shl(1, c4), H1), and(shr(63, c4), L1)))
                        let d4 := xor(c3, or(and(shl(1, c0), H1), and(shr(63, c0), L1)))
                        {
                            let b0 := xor(mload(0x100), d0)
                            let b1 := xor(mload(0x1c0), d1)
                            b1 := or(and(shl(44, b1), H44), and(shr(20, b1), L44))
                            let b2 := xor(mload(0x280), d2)
                            b2 := or(and(shl(43, b2), H43), and(shr(21, b2), L43))
                            mstore(0x500, xor(xor(b0, and(not(b1), b2)), mload(i)))
                            let b3 := xor(mload(0x340), d3)
                            b3 := or(and(shl(21, b3), H21), and(shr(43, b3), L21))
                            mstore(0x520, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x400), d4)
                            b4 := or(and(shl(14, b4), H14), and(shr(50, b4), L14))
                            mstore(0x540, xor(b2, and(not(b3), b4)))
                            mstore(0x560, xor(b3, and(not(b4), b0)))
                            mstore(0x580, xor(b4, and(not(b0), b1)))
                        }
                        {
                            let b0 := xor(mload(0x160), d3)
                            b0 := or(and(shl(28, b0), H28), and(shr(36, b0), L28))
                            let b1 := xor(mload(0x220), d4)
                            b1 := or(and(shl(20, b1), H20), and(shr(44, b1), L20))
                            let b2 := xor(mload(0x240), d0)
                            b2 := or(and(shl(3, b2), H3), and(shr(61, b2), L3))
                            mstore(0x5a0, xor(b0, and(not(b1), b2)))
                            let b3 := xor(mload(0x300), d1)
                            b3 := or(and(shl(45, b3), H45), and(shr(19, b3), L45))
                            mstore(0x5c0, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x3c0), d2)
                            b4 := or(and(shl(61, b4), H61), and(shr(3, b4), L61))
                            mstore(0x5e0, xor(b2, and(not(b3), b4)))
                            mstore(0x600, xor(b3, and(not(b4), b0)))
                            mstore(0x620, xor(b4, and(not(b0), b1)))
                        }
                        {
                            let b0 := xor(mload(0x120), d1)
                            b0 := or(and(shl(1, b0), H1), and(shr(63, b0), L1))
                            let b1 := xor(mload(0x1e0), d2)
                            b1 := or(and(shl(6, b1), H6), and(shr(58, b1), L6))
                            let b2 := xor(mload(0x2a0), d3)
                            b2 := or(and(shl(25, b2), H25), and(shr(39, b2), L25))
                            mstore(0x640, xor(b0, and(not(b1), b2)))
                            let b3 := xor(mload(0x360), d4)
                            b3 := or(and(shl(8, b3), H8), and(shr(56, b3), L8))
                            mstore(0x660, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x380), d0)
                            b4 := or(and(shl(18, b4), H18), and(shr(46, b4), L18))
                            mstore(0x680, xor(b2, and(not(b3), b4)))
                            mstore(0x6a0, xor(b3, and(not(b4), b0)))
                            mstore(0x6c0, xor(b4, and(not(b0), b1)))
                        }
                        {
                            let b0 := xor(mload(0x180), d4)
                            b0 := or(and(shl(27, b0), H27), and(shr(37, b0), L27))
                            let b1 := xor(mload(0x1a0), d0)
                            b1 := or(and(shl(36, b1), H36), and(shr(28, b1), L36))
                            let b2 := xor(mload(0x260), d1)
                            b2 := or(and(shl(10, b2), H10), and(shr(54, b2), L10))
                            mstore(0x6e0, xor(b0, and(not(b1), b2)))
                            let b3 := xor(mload(0x320), d2)
                            b3 := or(and(shl(15, b3), H15), and(shr(49, b3), L15))
                            mstore(0x700, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x3e0), d3)
                            b4 := or(and(shl(56, b4), H56), and(shr(8, b4), L56))
                            mstore(0x720, xor(b2, and(not(b3), b4)))
                            mstore(0x740, xor(b3, and(not(b4), b0)))
                            mstore(0x760, xor(b4, and(not(b0), b1)))
                        }
                        {
                            let b0 := xor(mload(0x140), d2)
                            b0 := or(and(shl(62, b0), H62), and(shr(2, b0), L62))
                            let b1 := xor(mload(0x200), d3)
                            b1 := or(and(shl(55, b1), H55), and(shr(9, b1), L55))
                            let b2 := xor(mload(0x2c0), d4)
                            b2 := or(and(shl(39, b2), H39), and(shr(25, b2), L39))
                            mstore(0x780, xor(b0, and(not(b1), b2)))
                            let b3 := xor(mload(0x2e0), d0)
                            b3 := or(and(shl(41, b3), H41), and(shr(23, b3), L41))
                            mstore(0x7a0, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x3a0), d1)
                            b4 := or(and(shl(2, b4), H2), and(shr(62, b4), L2))
                            mstore(0x7c0, xor(b2, and(not(b3), b4)))
                            mstore(0x7e0, xor(b3, and(not(b4), b0)))
                            mstore(0x800, xor(b4, and(not(b0), b1)))
                        }
                    }
                    {
                        let c0 :=
                            xor(xor(xor(xor(mload(0x500), mload(0x5a0)), mload(0x640)), mload(0x6e0)), mload(0x780))
                        let c1 :=
                            xor(xor(xor(xor(mload(0x520), mload(0x5c0)), mload(0x660)), mload(0x700)), mload(0x7a0))
                        let c2 :=
                            xor(xor(xor(xor(mload(0x540), mload(0x5e0)), mload(0x680)), mload(0x720)), mload(0x7c0))
                        let c3 :=
                            xor(xor(xor(xor(mload(0x560), mload(0x600)), mload(0x6a0)), mload(0x740)), mload(0x7e0))
                        let c4 :=
                            xor(xor(xor(xor(mload(0x580), mload(0x620)), mload(0x6c0)), mload(0x760)), mload(0x800))
                        let d0 := xor(c4, or(and(shl(1, c1), H1), and(shr(63, c1), L1)))
                        let d1 := xor(c0, or(and(shl(1, c2), H1), and(shr(63, c2), L1)))
                        let d2 := xor(c1, or(and(shl(1, c3), H1), and(shr(63, c3), L1)))
                        let d3 := xor(c2, or(and(shl(1, c4), H1), and(shr(63, c4), L1)))
                        let d4 := xor(c3, or(and(shl(1, c0), H1), and(shr(63, c0), L1)))
                        {
                            let b0 := xor(mload(0x500), d0)
                            let b1 := xor(mload(0x5c0), d1)
                            b1 := or(and(shl(44, b1), H44), and(shr(20, b1), L44))
                            let b2 := xor(mload(0x680), d2)
                            b2 := or(and(shl(43, b2), H43), and(shr(21, b2), L43))
                            mstore(0x100, xor(xor(b0, and(not(b1), b2)), mload(add(i, 0x20))))
                            let b3 := xor(mload(0x740), d3)
                            b3 := or(and(shl(21, b3), H21), and(shr(43, b3), L21))
                            mstore(0x120, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x800), d4)
                            b4 := or(and(shl(14, b4), H14), and(shr(50, b4), L14))
                            mstore(0x140, xor(b2, and(not(b3), b4)))
                            mstore(0x160, xor(b3, and(not(b4), b0)))
                            mstore(0x180, xor(b4, and(not(b0), b1)))
                        }
                        {
                            let b0 := xor(mload(0x560), d3)
                            b0 := or(and(shl(28, b0), H28), and(shr(36, b0), L28))
                            let b1 := xor(mload(0x620), d4)
                            b1 := or(and(shl(20, b1), H20), and(shr(44, b1), L20))
                            let b2 := xor(mload(0x640), d0)
                            b2 := or(and(shl(3, b2), H3), and(shr(61, b2), L3))
                            mstore(0x1a0, xor(b0, and(not(b1), b2)))
                            let b3 := xor(mload(0x700), d1)
                            b3 := or(and(shl(45, b3), H45), and(shr(19, b3), L45))
                            mstore(0x1c0, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x7c0), d2)
                            b4 := or(and(shl(61, b4), H61), and(shr(3, b4), L61))
                            mstore(0x1e0, xor(b2, and(not(b3), b4)))
                            mstore(0x200, xor(b3, and(not(b4), b0)))
                            mstore(0x220, xor(b4, and(not(b0), b1)))
                        }
                        {
                            let b0 := xor(mload(0x520), d1)
                            b0 := or(and(shl(1, b0), H1), and(shr(63, b0), L1))
                            let b1 := xor(mload(0x5e0), d2)
                            b1 := or(and(shl(6, b1), H6), and(shr(58, b1), L6))
                            let b2 := xor(mload(0x6a0), d3)
                            b2 := or(and(shl(25, b2), H25), and(shr(39, b2), L25))
                            mstore(0x240, xor(b0, and(not(b1), b2)))
                            let b3 := xor(mload(0x760), d4)
                            b3 := or(and(shl(8, b3), H8), and(shr(56, b3), L8))
                            mstore(0x260, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x780), d0)
                            b4 := or(and(shl(18, b4), H18), and(shr(46, b4), L18))
                            mstore(0x280, xor(b2, and(not(b3), b4)))
                            mstore(0x2a0, xor(b3, and(not(b4), b0)))
                            mstore(0x2c0, xor(b4, and(not(b0), b1)))
                        }
                        {
                            let b0 := xor(mload(0x580), d4)
                            b0 := or(and(shl(27, b0), H27), and(shr(37, b0), L27))
                            let b1 := xor(mload(0x5a0), d0)
                            b1 := or(and(shl(36, b1), H36), and(shr(28, b1), L36))
                            let b2 := xor(mload(0x660), d1)
                            b2 := or(and(shl(10, b2), H10), and(shr(54, b2), L10))
                            mstore(0x2e0, xor(b0, and(not(b1), b2)))
                            let b3 := xor(mload(0x720), d2)
                            b3 := or(and(shl(15, b3), H15), and(shr(49, b3), L15))
                            mstore(0x300, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x7e0), d3)
                            b4 := or(and(shl(56, b4), H56), and(shr(8, b4), L56))
                            mstore(0x320, xor(b2, and(not(b3), b4)))
                            mstore(0x340, xor(b3, and(not(b4), b0)))
                            mstore(0x360, xor(b4, and(not(b0), b1)))
                        }
                        {
                            let b0 := xor(mload(0x540), d2)
                            b0 := or(and(shl(62, b0), H62), and(shr(2, b0), L62))
                            let b1 := xor(mload(0x600), d3)
                            b1 := or(and(shl(55, b1), H55), and(shr(9, b1), L55))
                            let b2 := xor(mload(0x6c0), d4)
                            b2 := or(and(shl(39, b2), H39), and(shr(25, b2), L39))
                            mstore(0x380, xor(b0, and(not(b1), b2)))
                            let b3 := xor(mload(0x6e0), d0)
                            b3 := or(and(shl(41, b3), H41), and(shr(23, b3), L41))
                            mstore(0x3a0, xor(b1, and(not(b2), b3)))
                            let b4 := xor(mload(0x7a0), d1)
                            b4 := or(and(shl(2, b4), H2), and(shr(62, b4), L2))
                            mstore(0x3c0, xor(b2, and(not(b3), b4)))
                            mstore(0x3e0, xor(b3, and(not(b4), b0)))
                            mstore(0x400, xor(b4, and(not(b0), b1)))
                        }
                    }
                }
            }

            // Reverse the bytes of each lane.
            function swap64(x) -> y {
                y := or(and(shr(8, x), SWAP8), shl(8, and(x, SWAP8)))
                y := or(and(shr(16, y), SWAP16), shl(16, and(y, SWAP16)))
                y := or(and(shr(32, y), L32), shl(32, and(y, L32)))
            }

            // Absorb and pad n bytes at p into lane 0 of a zero state, ending with the first squeezable block.
            // Writes the padding after the input. The other three lanes permute unused states.
            function shake256(p, n) {
                calldatacopy(0x100, calldatasize(), 0x320)
                let end := add(p, mul(add(div(n, 136), 1), 136))
                n := add(p, n)
                calldatacopy(n, calldatasize(), sub(end, n))
                mstore8(n, 0x1f)
                n := sub(end, 1)
                mstore8(n, xor(byte(0, mload(n)), 0x80))
                for {} lt(p, end) { p := add(p, 136) } {
                    for { let i := 0 } lt(i, 0x80) { i := add(i, 0x20) } {
                        let x := swap64(mload(add(p, i)))
                        let s := add(0x100, shl(2, i))
                        mstore(s, xor(mload(s), shr(192, x)))
                        mstore(add(s, 0x20), xor(mload(add(s, 0x20)), and(shr(128, x), M64)))
                        mstore(add(s, 0x40), xor(mload(add(s, 0x40)), and(shr(64, x), M64)))
                        mstore(add(s, 0x60), xor(mload(add(s, 0x60)), and(x, M64)))
                    }
                    mstore(0x300, xor(mload(0x300), shr(192, swap64(mload(add(p, 0x80))))))
                    keccakF()
                }
            }

            // Read 32 output bytes from lane 0 of four consecutive state words.
            function digestWord(s) -> x {
                x := or(shl(192, mload(s)), shl(128, and(mload(add(s, 0x20)), M64)))
                x := or(x, or(shl(64, and(mload(add(s, 0x40)), M64)), and(mload(add(s, 0x60)), M64)))
                x := swap64(x)
            }

            // ------------------------------------------------------------------ decoding

            // Canonical HintBitUnpack: cumulative counts are nondecreasing and at most omega, indices are strictly
            // increasing within each polynomial, and unused index bytes are zero.
            function checkHints(h) {
                let i := 0
                for { let row := 55 } lt(row, 61) { row := add(row, 1) } {
                    let end := byte(0, calldataload(add(h, row)))
                    if or(lt(end, i), gt(end, 55)) { fail() }
                    // One more than the previous index.
                    let next := 0
                    for {} lt(i, end) { i := add(i, 1) } {
                        let idx := byte(0, calldataload(add(h, i)))
                        if lt(idx, next) { fail() }
                        next := add(idx, 1)
                    }
                }
                for {} lt(i, 55) { i := add(i, 1) } { if byte(0, calldataload(add(h, i))) { fail() } }
            }

            // Add 256 little-endian fields of `width` bits (10 or 20), shifted left, to the words at dst.
            // Each 20-byte chunk holds 16 or 8 whole fields.
            function unpack(src, width, dst, shift) {
                let mask := sub(shl(width, 1), 1)
                for { let end := add(dst, 0x2000) } lt(dst, end) { src := add(src, 20) } {
                    let v := swap64(calldataload(src))
                    v := or(or(shr(192, v), and(shr(64, v), LANE1)), shl(128, and(shr(64, v), M64)))
                    for { let n := div(20, width) } n { n := sub(n, 1) } {
                        mstore(dst, or(mload(dst), shl(shift, and(v, mask))))
                        v := shr(width, v)
                        mstore(add(dst, 0x20), or(mload(add(dst, 0x20)), shl(shift, and(v, mask))))
                        v := shr(width, v)
                        mstore(add(dst, 0x40), or(mload(add(dst, 0x40)), shl(shift, and(v, mask))))
                        v := shr(width, v)
                        mstore(add(dst, 0x60), or(mload(add(dst, 0x60)), shl(shift, and(v, mask))))
                        v := shr(width, v)
                        mstore(add(dst, 0x80), or(mload(add(dst, 0x80)), shl(shift, and(v, mask))))
                        v := shr(width, v)
                        mstore(add(dst, 0xa0), or(mload(add(dst, 0xa0)), shl(shift, and(v, mask))))
                        v := shr(width, v)
                        mstore(add(dst, 0xc0), or(mload(add(dst, 0xc0)), shl(shift, and(v, mask))))
                        v := shr(width, v)
                        mstore(add(dst, 0xe0), or(mload(add(dst, 0xe0)), shl(shift, and(v, mask))))
                        v := shr(width, v)
                        dst := add(dst, 0x100)
                    }
                }
            }

            // Check the encoded response e = gamma1 - z and replace it by gamma1 + q - e, a positive residue of z.
            // |z| < gamma1 - beta is 197 <= e <= 2^20 - 197. Both tests carry into bit 20 of the lane.
            function decodeResponse(p, lanes) {
                let base := mul(lanes, 8904705) // gamma1 + q
                let low := mul(lanes, 1048379) // 2^20 - 197
                let high := mul(lanes, 196)
                let bad := 0
                for { let end := add(p, 0x2000) } lt(p, end) { p := add(p, 0x20) } {
                    let e := mload(p)
                    bad := or(bad, or(not(add(e, low)), add(e, high)))
                    mstore(p, sub(base, e))
                }
                if and(bad, shl(20, lanes)) { fail() }
            }

            // ------------------------------------------------------------------ NTT

            // Entry k is zeta^BitRev8(k), with floor(entry * 2^32 / q) in the second table.
            // Doubling the table from size s multiplies by 1753^(128 / s).
            function initZetas() {
                mstore(ZETA, 1)
                let size := 0x20
                for { let power := 128 } power { power := shr(1, power) } {
                    let g := 1753
                    for { let i := power } gt(i, 1) { i := shr(1, i) } { g := mulmod(g, g, Q) }
                    for { let i := 0 } lt(i, size) { i := add(i, 0x20) } {
                        let z := mulmod(mload(add(ZETA, i)), g, Q)
                        mstore(add(add(ZETA, size), i), z)
                        mstore(add(add(ZETAQ, size), i), div(shl(32, z), Q))
                    }
                    size := shl(1, size)
                }
            }

            // Four forward NTTs. For x < 2^32, x * z - floor(x * zq / 2^32) * q is a residue of x * z below 2q.
            // Inputs below 1.07q grow by at most 2q per layer, so outputs stay below 17.1q < 2^28.
            function ntt(p) {
                let k := 0x20
                for { let len := 0x1000 } gt(len, 0x10) { len := shr(1, len) } {
                    for { let s := p } lt(s, add(p, 0x2000)) { s := add(s, len) } {
                        let z := mload(add(ZETA, k))
                        let zq := mload(add(ZETAQ, k))
                        k := add(k, 0x20)
                        // Leaves s at the second half of the block.
                        for { let end := add(s, len) } lt(s, end) { s := add(s, 0x20) } {
                            let v := mload(add(s, len))
                            v := sub(mul(v, z), mul(and(shr(32, mul(v, zq)), L32), Q))
                            let u := mload(s)
                            mstore(add(s, len), sub(add(u, TWO_Q), v))
                            mstore(s, add(u, v))
                        }
                    }
                }
            }

            // Four inverse NTTs of inputs below 2q. Before the layer with half-length 2^l every value is below
            // 2^(l+1) * q, which is also the subtraction offset. The largest sum is below 512q < 2^32.
            // The final factor 2^24 mod q is 256^-1 times the 2^32 owed to `montgomery`. Outputs are canonical.
            function inverseNtt(p) {
                let offset := TWO_Q
                let k := 0x2000
                for { let len := 0x20 } lt(len, 0x2000) { len := shl(1, len) } {
                    for { let s := p } lt(s, add(p, 0x2000)) { s := add(s, len) } {
                        k := sub(k, 0x20)
                        let z := mload(add(ZETA, k))
                        let zq := mload(add(ZETAQ, k))
                        for { let end := add(s, len) } lt(s, end) { s := add(s, 0x20) } {
                            let u := mload(s)
                            let v := mload(add(s, len))
                            mstore(s, add(u, v))
                            // -zeta * (u - v)
                            v := sub(add(v, offset), u)
                            mstore(add(s, len), sub(mul(v, z), mul(and(shr(32, mul(v, zq)), L32), Q)))
                        }
                    }
                    offset := shl(1, offset)
                }
                for { let end := add(p, 0x2000) } lt(p, end) { p := add(p, 0x20) } {
                    let x := mload(p)
                    // 8395782 = floor(16382 * 2^32 / q)
                    x := sub(mul(x, 16382), mul(and(shr(32, mul(x, 8395782)), L32), Q))
                    // Subtract q from lanes in [q, 2q).
                    mstore(p, sub(x, mul(and(shr(24, add(x, TWO24_MINUS_Q)), L1), Q)))
                }
            }

            // Return a residue of x / 2^32 below x / 2^32 + q in every lane. Requires x < 2^63.
            // 4236238847 = -q^-1 mod 2^32, so the low halves of the sum vanish.
            function montgomery(x) -> y {
                y := and(mul(and(x, L32), 4236238847), L32)
                y := shr(32, add(x, mul(y, Q)))
            }

            // ------------------------------------------------------------------ sampling

            // SampleInBall into lane 1 of ZB, which must be zero. The state holds the first SHAKE256 block.
            function sampleInBall() {
                let signs := and(mload(0x100), M64)
                let pos := 8
                // i runs over 207..255 in units of words.
                for { let i := 0x19e0 } lt(i, 0x2000) { i := add(i, 0x20) } {
                    let j := 0
                    for {} 1 {} {
                        if eq(pos, 136) {
                            keccakF()
                            pos := 0
                        }
                        j := shr(shl(3, and(pos, 7)), mload(add(0x100, shl(5, shr(3, pos)))))
                        j := shl(5, and(j, 0xff))
                        pos := add(pos, 1)
                        if iszero(gt(j, i)) { break }
                    }
                    // c[i] = c[j], then c[j] = +1 or -1. c[i] is still zero, including when i = j.
                    let x := mload(add(ZB, j))
                    let cj := and(x, LANE1)
                    mstore(add(ZB, i), or(mload(add(ZB, i)), cj))
                    mstore(add(ZB, j), or(xor(x, cj), shl(64, add(1, mul(and(signs, 1), sub(Q, 2))))))
                    signs := shr(1, signs)
                }
            }

            // Write the 56 candidates of a SHAKE128 block for all four lanes. Bit 23 of a lane in `bad` is set if
            // that lane has a candidate >= q, because q + 8191 = 2^23.
            function candidates(dst) -> bad {
                for { let s := 0x100 } lt(s, 0x3a0) { s := add(s, 0x60) } {
                    let a := mload(s)
                    let b := mload(add(s, 0x20))
                    let c := mload(add(s, 0x40))
                    let v := and(a, L23)
                    mstore(dst, v)
                    bad := or(bad, add(v, L13))
                    v := and(shr(24, a), L23)
                    mstore(add(dst, 0x20), v)
                    bad := or(bad, add(v, L13))
                    v := or(and(shr(48, a), L16), shl(16, and(b, L7)))
                    mstore(add(dst, 0x40), v)
                    bad := or(bad, add(v, L13))
                    v := and(shr(8, b), L23)
                    mstore(add(dst, 0x60), v)
                    bad := or(bad, add(v, L13))
                    v := and(shr(32, b), L23)
                    mstore(add(dst, 0x80), v)
                    bad := or(bad, add(v, L13))
                    v := or(and(shr(56, b), L8), shl(8, and(c, L15)))
                    mstore(add(dst, 0xa0), v)
                    bad := or(bad, add(v, L13))
                    v := and(shr(16, c), L23)
                    mstore(add(dst, 0xc0), v)
                    bad := or(bad, add(v, L13))
                    v := and(shr(40, c), L23)
                    mstore(add(dst, 0xe0), v)
                    bad := or(bad, add(v, L13))
                    dst := add(dst, 0x100)
                }
            }

            // RejNTTPoly for the first `lanes` lanes, leaving 256 accepted coefficients per lane at BUF.
            // `nonces` holds column || row || 0x1f in every lane.
            function expand(nonces, lanes) {
                mcopy(0x100, RHO, 0x80)
                mstore(0x180, nonces)
                calldatacopy(0x1a0, calldatasize(), 0x280)
                mstore(0x380, shl(63, L1))
                // Five blocks give 280 candidates. About one polynomial in five has a rejection.
                let bad := 0
                let end := BUF
                for {} lt(end, add(BUF, 0x2300)) { end := add(end, 0x700) } {
                    keccakF()
                    bad := or(bad, candidates(end))
                }
                for { let s := 0 } lt(s, shl(6, lanes)) { s := add(s, 64) } {
                    if and(shr(add(s, 23), bad), 1) {
                        // Find the first rejection, then compact this lane past it.
                        let r := BUF
                        for {} lt(and(shr(s, mload(r)), 0x7fffff), Q) {} { r := add(r, 0x20) }
                        for { let w := r } lt(w, add(BUF, 0x2000)) {} {
                            // Squeeze until the lane is full. There is no cap on the number of blocks.
                            if eq(r, end) {
                                keccakF()
                                pop(candidates(end))
                                end := add(end, 0x700)
                            }
                            let v := and(shr(s, mload(r)), 0x7fffff)
                            r := add(r, 0x20)
                            if lt(v, Q) {
                                let x := mload(w)
                                mstore(w, xor(x, shl(s, and(xor(shr(s, x), v), 0x7fffff))))
                                w := add(w, 0x20)
                            }
                        }
                    }
                }
            }

            // dst += A * z. The matrix lanes are (BUF >> ashift) & mask, z is one lane of src.
            // Five products below 2^23 * 17.1q sum to less than 86 * q^2 < 2^53.
            function accumulate(dst, src, shift, ashift, mask) {
                for { let i := 0 } lt(i, 0x2000) { i := add(i, 0x20) } {
                    let a := and(shr(ashift, mload(add(BUF, i))), mask)
                    a := mul(a, and(shr(shift, mload(add(src, i))), M64))
                    mstore(add(dst, i), add(mload(add(dst, i)), a))
                }
            }

            // ------------------------------------------------------------------ rounding

            // Replace each hinted coefficient by UseHint(1, r) * 2 * gamma2, whose high bits are the hinted value.
            // checkHints has already validated the encoding.
            function applyHints(h) {
                let i := 0
                for { let row := 0 } lt(row, 6) { row := add(row, 1) } {
                    let end := byte(0, calldataload(add(h, add(55, row))))
                    let base := add(WA, shl(13, shr(2, row)))
                    let shift := shl(6, and(row, 3))
                    for {} lt(i, end) { i := add(i, 1) } {
                        let p := add(base, shl(5, byte(0, calldataload(add(h, i)))))
                        let r := and(shr(shift, mload(p)), 0x7fffff)
                        let r1 := and(div(add(r, 261887), 523776), 15)
                        // r0 is positive exactly when 1 <= r - r1 * 2 * gamma2 <= gamma2. The wrapped interval at
                        // the top has r1 = 0 and a large difference, and counts as negative.
                        let up := lt(sub(sub(r, mul(r1, 523776)), 1), 261888)
                        r1 := and(add(r1, sub(15, mul(14, up))), 15)
                        mstore(p, xor(mload(p), shl(shift, xor(r, mul(r1, 523776)))))
                    }
                }
            }

            // Pack HighBits of the first `rows` lanes into 128-byte rows at dst, which must be zero.
            // For canonical r, ((r + 127) >> 7) * 1025 + 2^21 >> 22 rounds r / (2 * gamma2), and 16 wraps to 0.
            function encodeHigh(src, dst, rows) {
                for { let m := 0 } lt(m, 16) { m := add(m, 1) } {
                    let acc := 0
                    for { let p := add(src, 0x200) } gt(p, src) {} {
                        p := sub(p, 0x20)
                        let x := and(shr(7, add(mload(p), L7)), L17)
                        acc := or(shl(4, acc), and(shr(22, add(mul(x, 1025), TWO21)), L4))
                    }
                    acc := swap64(acc)
                    let p := dst
                    for { let s := 0 } lt(s, shl(6, rows)) { s := add(s, 64) } {
                        mstore(p, or(mload(p), shl(192, shr(s, acc))))
                        p := add(p, 0x80)
                    }
                    src := add(src, 0x200)
                    dst := add(dst, 8)
                }
            }

            // ------------------------------------------------------------------ verification

            // Decode and range-check the signature before any hashing.
            checkHints(add(sig.offset, 3248))
            unpack(add(sig.offset, 48), 20, ZA, 0)
            unpack(add(sig.offset, 688), 20, ZA, 64)
            unpack(add(sig.offset, 1328), 20, ZA, 128)
            unpack(add(sig.offset, 1968), 20, ZA, 192)
            decodeResponse(ZA, L1)
            unpack(add(sig.offset, 2608), 20, ZB, 0)
            decodeResponse(ZB, 1)

            // t1 * 2^13 is below 2^23.
            unpack(add(pk.offset, 32), 10, ZB, 141)
            unpack(add(pk.offset, 352), 10, ZB, 205)
            unpack(add(pk.offset, 672), 10, ZC, 13)
            unpack(add(pk.offset, 992), 10, ZC, 77)
            unpack(add(pk.offset, 1312), 10, ZC, 141)
            unpack(add(pk.offset, 1632), 10, ZC, 205)

            mstore(0x900, mul(L1, 0x0000000000000001))
            mstore(0x920, mul(L1, 0x0000000000008082))
            mstore(0x940, mul(L1, 0x800000000000808a))
            mstore(0x960, mul(L1, 0x8000000080008000))
            mstore(0x980, mul(L1, 0x000000000000808b))
            mstore(0x9a0, mul(L1, 0x0000000080000001))
            mstore(0x9c0, mul(L1, 0x8000000080008081))
            mstore(0x9e0, mul(L1, 0x8000000000008009))
            mstore(0xa00, mul(L1, 0x000000000000008a))
            mstore(0xa20, mul(L1, 0x0000000000000088))
            mstore(0xa40, mul(L1, 0x0000000080008009))
            mstore(0xa60, mul(L1, 0x000000008000000a))
            mstore(0xa80, mul(L1, 0x000000008000808b))
            mstore(0xaa0, mul(L1, 0x800000000000008b))
            mstore(0xac0, mul(L1, 0x8000000000008089))
            mstore(0xae0, mul(L1, 0x8000000000008003))
            mstore(0xb00, mul(L1, 0x8000000000008002))
            mstore(0xb20, mul(L1, 0x8000000000000080))
            mstore(0xb40, mul(L1, 0x000000000000800a))
            mstore(0xb60, mul(L1, 0x800000008000000a))
            mstore(0xb80, mul(L1, 0x8000000080008081))
            mstore(0xba0, mul(L1, 0x8000000000008080))
            mstore(0xbc0, mul(L1, 0x0000000080000001))
            mstore(0xbe0, mul(L1, 0x8000000080008008))

            // tr = SHAKE256(pk, 64), mu = SHAKE256(tr || 0 || len(ctx) || ctx || message, 64)
            calldatacopy(BUF, pk.offset, 1952)
            shake256(BUF, 1952)
            mstore(BUF, digestWord(0x100))
            mstore(add(BUF, 0x20), digestWord(0x180))
            mstore8(add(BUF, 0x40), 0)
            mstore8(add(BUF, 0x41), context.length)
            calldatacopy(add(BUF, 0x42), context.offset, context.length)
            calldatacopy(add(add(BUF, 0x42), context.length), message.offset, message.length)
            shake256(BUF, add(0x42, add(context.length, message.length)))
            mstore(OUT, digestWord(0x100))
            mstore(add(OUT, 0x20), digestWord(0x180))

            calldatacopy(BUF, sig.offset, 48)
            shake256(BUF, 48)
            sampleInBall()

            initZetas()
            ntt(ZA)
            ntt(ZB)
            ntt(ZC)

            {
                let x := swap64(calldataload(pk.offset))
                mstore(RHO, mul(L1, shr(192, x)))
                mstore(add(RHO, 0x20), mul(L1, and(shr(128, x), M64)))
                mstore(add(RHO, 0x40), mul(L1, and(shr(64, x), M64)))
                mstore(add(RHO, 0x60), mul(L1, and(x, M64)))
            }

            // Rows 0..3 take one batch per column. Rows 4 and 5 take one batch per pair of columns.
            for { let col := 0 } lt(col, 5) { col := add(col, 1) } {
                expand(add(mul(L1, or(col, 0x1f0000)), ROWS_0123), 4)
                switch col
                case 4 { accumulate(WA, ZB, 0, 0, not(0)) }
                default { accumulate(WA, ZA, shl(6, col), 0, not(0)) }
            }
            for { let col := 0 } lt(col, 4) { col := add(col, 2) } {
                expand(add(mul(L1, or(col, 0x1f0000)), ROWS_45), 4)
                accumulate(WB, ZA, shl(6, col), 0, M128)
                accumulate(WB, ZA, shl(6, add(col, 1)), 128, M128)
            }
            expand(add(mul(L1, or(4, 0x1f0000)), ROWS_45), 2)
            accumulate(WB, ZB, 0, 0, M128)

            // w = A * z - c * t. With c < q the products are below 17.1 * q^2, less than the offset 2^28 * q.
            // The totals are below 118 * q^2, so the reduced lanes are below 1.3q.
            for { let i := 0 } lt(i, 0x2000) { i := add(i, 0x20) } {
                let x := mload(add(ZB, i))
                let y := mload(add(ZC, i))
                let c := mod(and(shr(64, x), M64), Q)
                x := mul(c, or(shr(128, x), shl(128, y)))
                mstore(add(WA, i), montgomery(sub(add(mload(add(WA, i)), Q_SHL_28), x)))
                y := mul(c, shr(128, y))
                mstore(add(WB, i), montgomery(sub(add(mload(add(WB, i)), Q_SHL_28), y)))
            }
            inverseNtt(WA)
            inverseNtt(WB)

            applyHints(add(sig.offset, 3248))
            encodeHigh(WA, add(OUT, 0x40), 4)
            encodeHigh(WB, add(OUT, 0x240), 2)

            // SHAKE256(mu || w1Encode(w1), 48) == c_tilde
            shake256(OUT, 832)
            valid := eq(digestWord(0x100), calldataload(sig.offset))
            valid := and(valid, eq(shr(128, digestWord(0x180)), shr(128, calldataload(add(sig.offset, 32)))))
        }
    }
}
