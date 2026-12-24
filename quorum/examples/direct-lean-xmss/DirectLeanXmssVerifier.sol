// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Pure stateless verifier interface for stateful Target-Sum leanXMSS (`GoldilocksPoseidon2W12`).
interface IDirectLeanXmssVerifier {
    /// @param height Merkle tree height `H` in `1..=32` (`2^H` one-time epochs).
    /// @param pk 56-byte canonical public key: `root` (`4 x be64 < P`) followed by `parameter` (`3 x be64 < P`).
    /// @param message 32-byte message digest signed at `sig.epoch`.
    /// @param sig Canonical signature of `1,500 + 32 * height` bytes (`2,524` bytes at `H = 32`).
    function verify(uint8 height, bytes calldata pk, bytes32 message, bytes calldata sig) external pure returns (bool);
}

/// @notice Direct EVM verifier for `lean-xmss-poseidon` (`GoldilocksPoseidon2W12`).
/// @dev Unaudited research benchmark. STATEFUL SIGNATURE SCHEME: every 32-bit epoch under a public key is a
///      one-time key. Signing two distinct messages at one epoch breaks unforgeability. This contract holds
///      zero storage (`pure`) and checks mathematical validity of `(height, pk, message, sig)` bit-for-bit
///      against `crates/lean-xmss-poseidon` (`GoldilocksPoseidon2W12`, Plonky3 `4faefa94` width-12 Poseidon2
///      over Goldilocks `P = 2^64 - 2^32 + 1`, 8 external + 22 internal rounds, `x^7` S-box, 46 Target-Sum
///      WOTS chains, `BASE = 8`, `TARGET_SUM = 200`, 122 verifier chain steps, 48 leaf sponge permutations,
///      and `height` Merkle tree steps = 203 Poseidon2-W12 permutations at `H = 32`).
contract DirectLeanXmssVerifier is IDirectLeanXmssVerifier {
    uint256 public constant GOLDILOCKS_PRIME = 0xffffffff00000001;
    uint256 public constant PUBLIC_KEY_BYTES = 56;
    uint256 public constant DIMENSION = 46;
    uint256 public constant BASE = 8;
    uint256 public constant TARGET_SUM = 200;
    uint256 public constant VERIFIER_STEPS = 122;
    uint8 public constant MAX_HEIGHT = 32;

    /// @notice Encoded byte length of a canonical signature at `height`, or `0` if `height` is unsupported.
    function signatureBytes(uint8 height) public pure returns (uint256) {
        if (height == 0 || height > MAX_HEIGHT) return 0;
        return 1500 + (uint256(height) << 5);
    }

    /// @inheritdoc IDirectLeanXmssVerifier
    function verify(uint8 height, bytes calldata pk, bytes32 message, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        if (height == 0 || height > MAX_HEIGHT) return false;
        if (pk.length != PUBLIC_KEY_BYTES || sig.length != 1500 + (uint256(height) << 5)) return false;

        assembly ("memory-safe") {
            function isCanonical4(x) -> ok {
                let lanes := 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff
                let bias := 0x000000000000000000000000ffffffff000000000000000000000000ffffffff
                let carries := 0x0000000000000001000000000000000000000000000000010000000000000000
                let even := add(and(x, lanes), bias)
                let odd := add(and(shr(64, x), lanes), bias)
                ok := iszero(and(or(even, odd), carries))
            }

            function sbox(u) -> r {
                let q := 0xffffffff00000001
                let x2 := mulmod(u, u, q)
                r := mulmod(mulmod(x2, x2, q), mulmod(x2, u, q), q)
            }

            function externalLayer() {
                {
                    let x0 := mload(0x80)
                    let x1 := mload(0xa0)
                    let x2 := mload(0xc0)
                    let x3 := mload(0xe0)
                    let s := add(add(x0, x1), add(x2, x3))
                    mstore(0x80, add(s, add(x0, shl(1, x1))))
                    mstore(0xa0, add(s, add(x1, shl(1, x2))))
                    mstore(0xc0, add(s, add(x2, shl(1, x3))))
                    mstore(0xe0, add(s, add(x3, shl(1, x0))))
                }
                {
                    let x0 := mload(0x100)
                    let x1 := mload(0x120)
                    let x2 := mload(0x140)
                    let x3 := mload(0x160)
                    let s := add(add(x0, x1), add(x2, x3))
                    mstore(0x100, add(s, add(x0, shl(1, x1))))
                    mstore(0x120, add(s, add(x1, shl(1, x2))))
                    mstore(0x140, add(s, add(x2, shl(1, x3))))
                    mstore(0x160, add(s, add(x3, shl(1, x0))))
                }
                {
                    let x0 := mload(0x180)
                    let x1 := mload(0x1a0)
                    let x2 := mload(0x1c0)
                    let x3 := mload(0x1e0)
                    let s := add(add(x0, x1), add(x2, x3))
                    mstore(0x180, add(s, add(x0, shl(1, x1))))
                    mstore(0x1a0, add(s, add(x1, shl(1, x2))))
                    mstore(0x1c0, add(s, add(x2, shl(1, x3))))
                    mstore(0x1e0, add(s, add(x3, shl(1, x0))))
                }
                let q := 0xffffffff00000001
                {
                    let a := mload(0x80)
                    let b := mload(0x100)
                    let c := mload(0x180)
                    let s := add(add(a, b), c)
                    mstore(0x80, mod(add(s, a), q))
                    mstore(0x100, mod(add(s, b), q))
                    mstore(0x180, mod(add(s, c), q))
                }
                {
                    let a := mload(0xa0)
                    let b := mload(0x120)
                    let c := mload(0x1a0)
                    let s := add(add(a, b), c)
                    mstore(0xa0, mod(add(s, a), q))
                    mstore(0x120, mod(add(s, b), q))
                    mstore(0x1a0, mod(add(s, c), q))
                }
                {
                    let a := mload(0xc0)
                    let b := mload(0x140)
                    let c := mload(0x1c0)
                    let s := add(add(a, b), c)
                    mstore(0xc0, mod(add(s, a), q))
                    mstore(0x140, mod(add(s, b), q))
                    mstore(0x1c0, mod(add(s, c), q))
                }
                {
                    let a := mload(0xe0)
                    let b := mload(0x160)
                    let c := mload(0x1e0)
                    let s := add(add(a, b), c)
                    mstore(0xe0, mod(add(s, a), q))
                    mstore(0x160, mod(add(s, b), q))
                    mstore(0x1e0, mod(add(s, c), q))
                }
            }

            function fullRound(w0, w1, w2) {
                let mask := 0xffffffffffffffff
                mstore(0x80, sbox(add(mload(0x80), shr(192, w0))))
                mstore(0xa0, sbox(add(mload(0xa0), and(shr(128, w0), mask))))
                mstore(0xc0, sbox(add(mload(0xc0), and(shr(64, w0), mask))))
                mstore(0xe0, sbox(add(mload(0xe0), and(w0, mask))))
                mstore(0x100, sbox(add(mload(0x100), shr(192, w1))))
                mstore(0x120, sbox(add(mload(0x120), and(shr(128, w1), mask))))
                mstore(0x140, sbox(add(mload(0x140), and(shr(64, w1), mask))))
                mstore(0x160, sbox(add(mload(0x160), and(w1, mask))))
                mstore(0x180, sbox(add(mload(0x180), shr(192, w2))))
                mstore(0x1a0, sbox(add(mload(0x1a0), and(shr(128, w2), mask))))
                mstore(0x1c0, sbox(add(mload(0x1c0), and(shr(64, w2), mask))))
                mstore(0x1e0, sbox(add(mload(0x1e0), and(w2, mask))))
                externalLayer()
            }

            function internalRound(c) {
                let q := 0xffffffff00000001
                let s0 := sbox(add(mload(0x80), c))
                mstore(0x80, s0)
                let sum := add(add(s0, mload(0xa0)), add(mload(0xc0), mload(0xe0)))
                sum := add(sum, add(add(mload(0x100), mload(0x120)), add(mload(0x140), mload(0x160))))
                sum := add(sum, add(add(mload(0x180), mload(0x1a0)), add(mload(0x1c0), mload(0x1e0))))
                mstore(0x80, mod(add(sum, mul(s0, 0xfffffffeffffffff)), q))
                mstore(0xa0, mod(add(sum, mload(0xa0)), q))
                mstore(0xc0, mod(add(sum, shl(1, mload(0xc0))), q))
                mstore(0xe0, mod(add(sum, mul(mload(0xe0), 0x7fffffff80000001)), q))
                mstore(0x100, mod(add(sum, mul(mload(0x100), 3)), q))
                mstore(0x120, mod(add(sum, shl(2, mload(0x120))), q))
                mstore(0x140, mod(add(sum, mul(mload(0x140), 0x7fffffff80000000)), q))
                mstore(0x160, mod(add(sum, mul(mload(0x160), 0xfffffffefffffffe)), q))
                mstore(0x180, mod(add(sum, mul(mload(0x180), 0xfffffffefffffffd)), q))
                mstore(0x1a0, mod(add(sum, mul(mload(0x1a0), 0xbfffffff40000001)), q))
                mstore(0x1c0, mod(add(sum, mul(mload(0x1c0), 0x3fffffffc0000000)), q))
                mstore(0x1e0, mod(add(sum, mul(mload(0x1e0), 0xdfffffff20000001)), q))
            }

            function permuteState() {
                externalLayer()
                fullRound(
                    0x13dcf33aba214f4630b3b654a1da6d831fc634ada6159b56937459964dc03466,
                    0xedd2ef2ca7949924ede9affde0e22f688515b9d6bac9282d6b5c07b4e9e900d8,
                    0x1ec66368838c8a089042367d80d1fbab400283564a3c37994a00be0466bca75e
                )
                fullRound(
                    0x7913beee58e3817ff545e88532237d9022f8cb87360420056f04990e247a2623,
                    0xfe22e87ba37c38cdd20e32c85ffe2815117227674048fe734e9fb7ea98a6b145,
                    0xe0866c232b8af08b00bbc779168849647031c0fb990d7116240a9e87cf35108f
                )
                fullRound(
                    0x2e6363a5a12244b35e1c3787d1b5011c4132660e2a196e8b3a013b648d3d4327,
                    0xf79839f49888ea43fe85658ebafe1439b6889825a14240bd578453605541382b,
                    0x4508cda8f6b63ce99c3ef35848684c910812bde23c87178cfe49638f7f722c14
                )
                fullRound(
                    0x8e3f688ce885cbf5b8e110acf746a87db4b2e8973a6dabef9e714c5da3d462ec,
                    0x6438f9033d3d0c1524312f7cf1a2719923f843bb47acbf719183f11a34be9f01,
                    0x839062fbb9d45dbf24b56e7e6c2e43fae1683da61c962a72a95c63971a19bfa7
                )
                internalRound(0x4adf842aa75d4316)
                internalRound(0xf8fbb871aa4ab4eb)
                internalRound(0x68e85b6eb2dd6aeb)
                internalRound(0x07a0b06b2d270380)
                internalRound(0xd94e0228bd282de4)
                internalRound(0x8bdd91d3250c5278)
                internalRound(0x209c68b88bba778f)
                internalRound(0xb5e18cdab77f3877)
                internalRound(0xb296a3e808da93fa)
                internalRound(0x8370ecbda11a327e)
                internalRound(0x3f9075283775dad8)
                internalRound(0xb78095bb23c6aa84)
                internalRound(0x3f36b9fe72ad4e5f)
                internalRound(0x69bc96780b10b553)
                internalRound(0x3f1d341f2eb7b881)
                internalRound(0x4e939e9815838818)
                internalRound(0xda366b3ae2a31604)
                internalRound(0xbc89db1e7287d509)
                internalRound(0x6102f411f9ef5659)
                internalRound(0x58725c5e7ac1f0ab)
                internalRound(0x0df5856c798883e7)
                internalRound(0xf7bb62a8da4c961b)
                fullRound(
                    0xc68be7c94882a24daf996d5d5cdaedd99717f025e7daf6a56436679e6e7216f4,
                    0x8a223d99047af267bb512e35a133ba9afbbf44097671aa03f04058ebf6811e61,
                    0x5cca84703fac7ffb9b55c7945de6469f8e05bf09808e934f2ea900de876307d7
                )
                fullRound(
                    0x7748fff2b38dfb896b99a676dd3b5d81ac4bb7c627cf7c13adb6ebe5e9e2f5ba,
                    0x2d33378cafa24ae31e5b73807543f8c209208814bfebb10f782e64b6bb5b93dd,
                    0xadd5a48eac90b50fadd4c54c736ea4b1d58dbb86ed817fd86d5ed1a533f34ddd
                )
                fullRound(
                    0x28686aa3e36b7cb9591abd3476689f36047d766678f13875a2a11112625f5b49,
                    0x21fd10a3f8304958f9b40711443b0280d2697eb8b2bde88e3493790b51731b3f,
                    0x11caf9dd737640237acfb8f72878164e744ec4db23cefc261e00e58f422c6340
                )
                fullRound(
                    0x21dd28d906a62ddaf32a46ab5f465b5fbfce13201f3f7e6bf30d2e7adb5304e2,
                    0xecdf4ee4abad48e9f94e82182d3950194ee52e3744d887c5a1341c7cac0083b2,
                    0x2302fb26c30c834aaea3c587273bf7d3f798e24961823ec7962deba3e9a2cd94
                )
            }

            function msgWord7(msgVal, start) -> w {
                let lo := or(byte(start, msgVal), shl(8, byte(add(start, 1), msgVal)))
                lo := or(lo, or(shl(16, byte(add(start, 2), msgVal)), shl(24, byte(add(start, 3), msgVal))))
                let hi := or(shl(32, byte(add(start, 4), msgVal)), shl(40, byte(add(start, 5), msgVal)))
                w := or(lo, or(hi, shl(48, byte(add(start, 6), msgVal))))
            }

            function checkAllCanonical(h, pkPtr, sigPtr) -> ok {
                if iszero(isCanonical4(calldataload(pkPtr))) { leave }
                let q := 0xffffffff00000001
                let mask := 0xffffffffffffffff
                {
                    let pw := calldataload(add(pkPtr, 32))
                    let p0 := shr(192, pw)
                    let p1 := and(shr(128, pw), mask)
                    let p2 := and(shr(64, pw), mask)
                    if iszero(and(lt(p0, q), and(lt(p1, q), lt(p2, q)))) { leave }
                    mstore(0x380, p0)
                    mstore(0x3a0, p1)
                    mstore(0x3c0, p2)
                }
                {
                    let rw := calldataload(add(sigPtr, 4))
                    let r0 := shr(192, rw)
                    let r1 := and(shr(128, rw), mask)
                    let r2 := and(shr(64, rw), mask)
                    if iszero(and(lt(r0, q), and(lt(r1, q), lt(r2, q)))) { leave }
                }
                let endPtr := add(sigPtr, add(1500, shl(5, h)))
                for { let ptr := add(sigPtr, 28) } lt(ptr, endPtr) { ptr := add(ptr, 32) } {
                    if iszero(isCanonical4(calldataload(ptr))) { leave }
                }
                ok := 1
            }

            function encodeDigits(h, epoch, msgVal, sigPtr) -> ok, packed {
                {
                    let mask := 0xffffffffffffffff
                    let rw := calldataload(add(sigPtr, 4))
                    let r0 := shr(192, rw)
                    let r1 := and(shr(128, rw), mask)
                    let r2 := and(shr(64, rw), mask)
                    let m0 := msgWord7(msgVal, 0)
                    let m1 := msgWord7(msgVal, 7)
                    mstore(0x80, r0)
                    mstore(0xa0, r1)
                    mstore(0xc0, r2)
                    mstore(0xe0, m0)
                    mstore(0x100, m1)
                    mstore(0x200, r0)
                    mstore(0x220, r1)
                    mstore(0x240, r2)
                    mstore(0x260, m0)
                    mstore(0x280, m1)
                }
                mstore(0x120, msgWord7(msgVal, 14))
                mstore(0x140, msgWord7(msgVal, 21))
                {
                    let m4 := or(byte(28, msgVal), shl(8, byte(29, msgVal)))
                    m4 := or(m4, or(shl(16, byte(30, msgVal)), shl(24, byte(31, msgVal))))
                    mstore(0x160, m4)
                }
                mcopy(0x180, 0x380, 0x60)
                mstore(0x1e0, or(0x0100000000000000, or(shl(48, h), shl(16, epoch))))
                permuteState()

                let q := 0xffffffff00000001
                let pm1 := 0xffffffff00000000
                let w := addmod(mload(0x80), mload(0x200), q)
                if eq(w, pm1) { leave }
                packed := and(w, 0x3fffffff)

                w := addmod(mload(0xa0), mload(0x220), q)
                if eq(w, pm1) { leave }
                packed := or(packed, shl(30, and(w, 0x3fffffff)))

                w := addmod(mload(0xc0), mload(0x240), q)
                if eq(w, pm1) { leave }
                packed := or(packed, shl(60, and(w, 0x3fffffff)))

                w := addmod(mload(0xe0), mload(0x260), q)
                if eq(w, pm1) { leave }
                packed := or(packed, shl(90, and(w, 0x3fffffff)))

                w := addmod(mload(0x100), mload(0x280), q)
                if eq(w, pm1) { leave }
                packed := or(packed, shl(120, and(w, 0x3ffff)))

                let digitSum := 0
                let tmp := packed
                for { let i := 0 } lt(i, 46) { i := add(i, 1) } {
                    digitSum := add(digitSum, and(tmp, 7))
                    tmp := shr(3, tmp)
                }
                ok := eq(digitSum, 200)
            }

            function walkAndSpongeLeaf(epoch, sigPtr, packed) {
                mcopy(0x80, 0x380, 0x60)
                mstore(0xe0, or(0x0300000000000000, shl(16, epoch)))
                mstore(0x100, 0)
                mstore(0x120, 0)
                mstore(0x140, 0x4c58)
                mstore(0x160, 0)
                mstore(0x180, 0)
                mstore(0x1a0, 0)
                mstore(0x1c0, 0)
                mstore(0x1e0, 0)
                permuteState()
                mcopy(0x200, 0x80, 0x180)

                let q := 0xffffffff00000001
                let mask := 0xffffffffffffffff
                for { let chain := 0 } lt(chain, 46) { chain := add(chain, 1) } {
                    let word := calldataload(add(add(sigPtr, 28), shl(5, chain)))
                    let v0 := shr(192, word)
                    let v1 := and(shr(128, word), mask)
                    let v2 := and(shr(64, word), mask)
                    let v3 := and(word, mask)
                    let digit := and(shr(mul(3, chain), packed), 7)
                    for { let pos := digit } lt(pos, 7) { pos := add(pos, 1) } {
                        mstore(0x80, v0)
                        mstore(0xa0, v1)
                        mstore(0xc0, v2)
                        mstore(0xe0, v3)
                        mstore(0x100, 0)
                        mstore(0x120, 0)
                        mstore(0x140, 0)
                        mstore(0x160, 0)
                        mcopy(0x180, 0x380, 0x60)
                        mstore(0x1e0, or(0x0200000000000000, or(shl(16, epoch), or(shl(8, chain), pos))))
                        permuteState()
                        v0 := addmod(mload(0x80), v0, q)
                        v1 := addmod(mload(0xa0), v1, q)
                        v2 := addmod(mload(0xc0), v2, q)
                        v3 := addmod(mload(0xe0), v3, q)
                    }
                    mcopy(0x80, 0x200, 0x180)
                    mstore(0x80, addmod(mload(0x80), v0, q))
                    mstore(0xa0, addmod(mload(0xa0), v1, q))
                    mstore(0xc0, addmod(mload(0xc0), v2, q))
                    mstore(0xe0, addmod(mload(0xe0), v3, q))
                    permuteState()
                    mcopy(0x200, 0x80, 0x180)
                }

                mcopy(0x80, 0x200, 0x180)
                mstore(0x80, addmod(mload(0x80), 1, q))
                permuteState()
            }

            function climbMerkle(h, epoch, pathPtr) {
                let q := 0xffffffff00000001
                let mask := 0xffffffffffffffff
                let idx := epoch
                mcopy(0x280, 0x80, 0x80)
                for { let lvl := 1 } iszero(gt(lvl, h)) { lvl := add(lvl, 1) } {
                    let sib := calldataload(pathPtr)
                    pathPtr := add(pathPtr, 32)
                    switch and(idx, 1)
                    case 0 {
                        mcopy(0x80, 0x280, 0x80)
                        mstore(0x100, shr(192, sib))
                        mstore(0x120, and(shr(128, sib), mask))
                        mstore(0x140, and(shr(64, sib), mask))
                        mstore(0x160, and(sib, mask))
                    }
                    default {
                        mstore(0x80, shr(192, sib))
                        mstore(0xa0, and(shr(128, sib), mask))
                        mstore(0xc0, and(shr(64, sib), mask))
                        mstore(0xe0, and(sib, mask))
                        mcopy(0x100, 0x280, 0x80)
                    }
                    mcopy(0x200, 0x80, 0x80)
                    idx := shr(1, idx)
                    mcopy(0x180, 0x380, 0x60)
                    mstore(0x1e0, or(0x0400000000000000, or(shl(40, lvl), idx)))
                    permuteState()
                    mstore(0x280, addmod(mload(0x80), mload(0x200), q))
                    mstore(0x2a0, addmod(mload(0xa0), mload(0x220), q))
                    mstore(0x2c0, addmod(mload(0xc0), mload(0x240), q))
                    mstore(0x2e0, addmod(mload(0xe0), mload(0x260), q))
                }
            }

            function verifyCalldata(h, pkPtr, msgVal, sigPtr) -> valid {
                let epoch := shr(224, calldataload(sigPtr))
                if shr(h, epoch) { leave }
                if iszero(checkAllCanonical(h, pkPtr, sigPtr)) { leave }
                let ok
                let packed
                ok, packed := encodeDigits(h, epoch, msgVal, sigPtr)
                if iszero(ok) { leave }
                walkAndSpongeLeaf(epoch, sigPtr, packed)
                climbMerkle(h, epoch, add(sigPtr, 1500))
                let hi := or(shl(192, mload(0x280)), shl(128, mload(0x2a0)))
                let lo := or(shl(64, mload(0x2c0)), mload(0x2e0))
                valid := eq(or(hi, lo), calldataload(pkPtr))
            }

            mstore(0x40, 0x400)
            let res := verifyCalldata(height, pk.offset, message, sig.offset)
            mstore(0x00, res)
            return(0x00, 0x20)
        }
    }
}
