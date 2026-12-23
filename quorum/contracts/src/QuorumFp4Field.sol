// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Packed quartics in ascending basis order over Goldilocks, w^4 = 7.
/// Arithmetic shared with the quartic benchmark.
library QuorumFp4Field {
    uint256 internal constant P = 0xffffffff00000001;
    uint256 internal constant P2 = 0x1fffffffe00000002;
    uint256 internal constant MASK = 0xffffffffffffffff;
    uint256 internal constant NONRESIDUE = 7;
    /// 7^((p - 1) / 4) = 2^48.
    uint256 internal constant FROBENIUS_FACTOR = 0x1000000000000;

    uint256 internal constant ZERO = 0;
    uint256 internal constant ONE = 1 << 192;
    uint256 internal constant W = 1 << 128;

    /// stark_core::root(8), its inverse powers and 1 / 8.
    uint256 internal constant OMEGA8 = 0xfffffffeff000001;
    uint256 internal constant OMEGA8_INV = 0xffffffff00;
    uint256 internal constant OMEGA8_INV2 = 0xfffeffff00000001;
    uint256 internal constant OMEGA8_INV3 = 0x1000000;
    uint256 internal constant INV8 = 0xdfffffff20000001;

    // Encoding

    function pack(uint64 a, uint64 b, uint64 c, uint64 d) internal pure returns (uint256) {
        return (uint256(a) << 192) | (uint256(b) << 128) | (uint256(c) << 64) | uint256(d);
    }

    function unpack(uint256 x) internal pure returns (uint256 a, uint256 b, uint256 c, uint256 d) {
        return (x >> 192, uint64(x >> 128), uint64(x >> 64), uint64(x));
    }

    /// True iff every limb is below p. Adding 2^64 - p = 0xffffffff to a limb carries out of the limb exactly
    /// when the limb is at least p. Limbs d and b, then c and a, are tested in two words with empty lanes in
    /// between, so each carry lands in a cleared lane at bit 64 or bit 192.
    function isCanonical(uint256 x) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            let lanes := 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff
            let bias := 0x000000000000000000000000ffffffff000000000000000000000000ffffffff
            let carries := 0x0000000000000001000000000000000000000000000000010000000000000000
            let even := add(and(x, lanes), bias)
            let odd := add(and(shr(64, x), lanes), bias)
            ok := iszero(and(or(even, odd), carries))
        }
    }

    function fromBase(uint256 a) internal pure returns (uint256) {
        return (a % P) << 192;
    }

    // Quartic arithmetic

    function add(uint256 x, uint256 y) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := shl(192, addmod(shr(192, x), shr(192, y), P))
            r := or(r, shl(128, addmod(and(shr(128, x), MASK), and(shr(128, y), MASK), P)))
            r := or(r, shl(64, addmod(and(shr(64, x), MASK), and(shr(64, y), MASK), P)))
            r := or(r, addmod(and(x, MASK), and(y, MASK), P))
        }
    }

    /// 2p - b is positive and congruent to -b for every 64-bit limb b.
    function sub(uint256 x, uint256 y) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := shl(192, addmod(shr(192, x), sub(P2, shr(192, y)), P))
            r := or(r, shl(128, addmod(and(shr(128, x), MASK), sub(P2, and(shr(128, y), MASK)), P)))
            r := or(r, shl(64, addmod(and(shr(64, x), MASK), sub(P2, and(shr(64, y), MASK)), P)))
            r := or(r, addmod(and(x, MASK), sub(P2, and(y, MASK)), P))
        }
    }

    function neg(uint256 x) internal pure returns (uint256) {
        return sub(ZERO, x);
    }

    /// Schoolbook product with w^4 = 7. Each limb product is below 2^128 and each unreduced coefficient
    /// below 2^133, so one MOD per coefficient suffices. The largest coefficient has weight 1 + 3 * 7 = 22.
    function mul(uint256 x, uint256 y) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let a0 := shr(192, x)
            let a1 := and(shr(128, x), MASK)
            let a2 := and(shr(64, x), MASK)
            let a3 := and(x, MASK)
            let b0 := shr(192, y)
            let b1 := and(shr(128, y), MASK)
            let b2 := and(shr(64, y), MASK)
            let b3 := and(y, MASK)
            let t := add(add(mul(a1, b3), mul(a2, b2)), mul(a3, b1))
            r := shl(192, mod(add(mul(a0, b0), mul(7, t)), P))
            t := add(add(mul(a0, b1), mul(a1, b0)), mul(7, add(mul(a2, b3), mul(a3, b2))))
            r := or(r, shl(128, mod(t, P)))
            t := add(add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0)), mul(7, mul(a3, b3)))
            r := or(r, shl(64, mod(t, P)))
            t := add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0)))
            r := or(r, mod(t, P))
        }
    }

    /// Ten limb products instead of sixteen.
    function square(uint256 x) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let a0 := shr(192, x)
            let a1 := and(shr(128, x), MASK)
            let a2 := and(shr(64, x), MASK)
            let a3 := and(x, MASK)
            let t := add(mul(a0, a0), mul(7, add(shl(1, mul(a1, a3)), mul(a2, a2))))
            r := shl(192, mod(t, P))
            t := add(shl(1, mul(a0, a1)), mul(14, mul(a2, a3)))
            r := or(r, shl(128, mod(t, P)))
            t := add(add(shl(1, mul(a0, a2)), mul(a1, a1)), mul(7, mul(a3, a3)))
            r := or(r, shl(64, mod(t, P)))
            r := or(r, mod(shl(1, add(mul(a0, a3), mul(a1, a2))), P))
        }
    }

    /// Multiplies every limb by the base-field scalar s.
    function scale(uint256 x, uint256 s) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := shl(192, mulmod(shr(192, x), s, P))
            r := or(r, shl(128, mulmod(and(shr(128, x), MASK), s, P)))
            r := or(r, shl(64, mulmod(and(shr(64, x), MASK), s, P)))
            r := or(r, mulmod(and(x, MASK), s, P))
        }
    }

    /// Norm from Fp4 to Fp2 = Fp[v] / (v^2 - 7) with v = w^2. Writing x = A + w B gives
    /// A^2 - v B^2 = y0 + y1 v.
    function _quadraticNorm(uint256 x) private pure returns (uint256 y0, uint256 y1) {
        assembly ("memory-safe") {
            let a0 := shr(192, x)
            let a1 := and(shr(128, x), MASK)
            let a2 := and(shr(64, x), MASK)
            let a3 := and(x, MASK)
            let u := mod(add(mul(a0, a0), mul(7, mul(a2, a2))), P)
            y0 := addmod(u, sub(P, mulmod(mul(a1, a3), 14, P)), P)
            u := mod(shl(1, mul(a0, a2)), P)
            y1 := addmod(u, sub(P, mod(add(mul(a1, a1), mul(7, mul(a3, a3))), P)), P)
        }
    }

    /// Product of the four Frobenius conjugates, y0^2 - 7 y1^2. Equal to `Fp4::norm`.
    function norm(uint256 x) internal pure returns (uint256) {
        (uint256 y0, uint256 y1) = _quadraticNorm(x);
        return addmod(mulmod(y0, y0, P), P - mulmod(7, mulmod(y1, y1, P), P), P);
    }

    /// Returns (false, 0) for zero, mirroring `Fp4::inv` returning None. It never reverts.
    /// x^-1 = (A - w B)(y0 - y1 v) / N with N = norm(x).
    function inv(uint256 x) internal pure returns (bool ok, uint256 r) {
        (uint256 y0, uint256 y1) = _quadraticNorm(x);
        uint256 n = addmod(mulmod(y0, y0, P), P - mulmod(7, mulmod(y1, y1, P), P), P);
        if (n == 0) return (false, 0);
        uint256 s = _fpPowPMinus2(n);
        assembly ("memory-safe") {
            let a0 := shr(192, x)
            let a1 := and(shr(128, x), MASK)
            let a2 := and(shr(64, x), MASK)
            let a3 := and(x, MASK)
            let z1 := mod(sub(P, y1), P)
            let t := mod(add(mul(a0, y0), mul(7, mul(a2, z1))), P)
            r := shl(192, mulmod(t, s, P))
            t := mod(add(mul(a1, y0), mul(7, mul(a3, z1))), P)
            r := or(r, shl(128, mulmod(sub(P, t), s, P)))
            t := mod(add(mul(a0, z1), mul(a2, y0)), P)
            r := or(r, shl(64, mulmod(t, s, P)))
            t := mod(add(mul(a1, z1), mul(a3, y0)), P)
            r := or(r, mulmod(sub(P, t), s, P))
        }
        ok = true;
    }

    function pow(uint256 x, uint256 e) internal pure returns (uint256 r) {
        r = ONE;
        while (e != 0) {
            if ((e & 1) != 0) r = mul(r, x);
            x = square(x);
            e >>= 1;
        }
    }

    // Base field

    function fpPow(uint256 x, uint256 e) internal pure returns (uint256 r) {
        r = 1;
        x %= P;
        while (e != 0) {
            if ((e & 1) != 0) r = mulmod(r, x, P);
            x = mulmod(x, x, P);
            e >>= 1;
        }
    }

    /// Returns (false, 0) for zero, mirroring `Fp::inv`.
    function fpInv(uint256 x) internal pure returns (bool ok, uint256 r) {
        x %= P;
        if (x == 0) return (false, 0);
        return (true, _fpPowPMinus2(x));
    }

    /// p - 2 = (2^31 - 1) 2^33 + (2^32 - 1). Unroll the fixed chain.
    function _fpPowPMinus2(uint256 x) private pure returns (uint256 r) {
        assembly ("memory-safe") {
            function square3(y) -> z {
                z := mulmod(y, y, P)
                z := mulmod(z, z, P)
                z := mulmod(z, z, P)
            }
            function square6(y) -> z {
                z := mulmod(y, y, P)
                z := mulmod(z, z, P)
                z := mulmod(z, z, P)
                z := mulmod(z, z, P)
                z := mulmod(z, z, P)
                z := mulmod(z, z, P)
            }
            let e2 := mulmod(mulmod(x, x, P), x, P)
            let e3 := mulmod(mulmod(e2, e2, P), x, P)
            let e6 := mulmod(square3(e3), e3, P)
            let e12 := mulmod(square6(e6), e6, P)
            let e24 := mulmod(square6(square6(e12)), e12, P)
            let e30 := mulmod(square6(e24), e6, P)
            let e31 := mulmod(mulmod(e30, e30, P), x, P)
            let e32 := mulmod(mulmod(e31, e31, P), x, P)
            r := mulmod(square3(square6(square6(square6(square6(square6(e31)))))), e32, P)
        }
    }

    function inverse(uint256 x) internal pure returns (uint256 r) {
        bool ok;
        (ok, r) = inv(x);
        require(ok);
    }

    function load(bytes calldata data, uint256 at) internal pure returns (uint256 r) {
        assembly ("memory-safe") { r := calldataload(add(data.offset, at)) }
    }

    // Stream the two OOD ranges in reverse while generating successive
    // rho powers for the openings. The shifted range starts at rho^split.
    // Products have at most 133 bits before adding a coefficient.
    function prepare(bytes calldata data, uint256 at, uint256 split, uint256 n, uint256 rho, uint256 dst)
        internal
        pure
        returns (uint256 current, uint256 shifted)
    {
        assembly ("memory-safe") {
            function pack(a, b, c, d) -> v {
                v := or(or(shl(192, a), shl(128, b)), or(shl(64, c), d))
            }
            function run(ptr, count, multiplier, out) -> result {
                let x := shr(192, multiplier)
                let y := and(shr(128, multiplier), MASK)
                let u := and(shr(64, multiplier), MASK)
                let v := and(multiplier, MASK)
                let a := iszero(iszero(out))
                let b := 0
                let c := 0
                let d := 0
                for {} count {} {
                    count := sub(count, 1)
                    let k := 0
                    switch out
                    case 0 { k := calldataload(add(ptr, shl(5, count))) }
                    default {
                        mstore(out, pack(a, b, c, d))
                        out := add(out, 32)
                    }
                    let aa :=
                        mod(add(shr(192, k), add(mul(a, x), mul(7, add(add(mul(b, v), mul(c, u)), mul(d, y))))), P)
                    let bb :=
                        mod(
                            add(
                                and(shr(128, k), MASK),
                                add(add(mul(a, y), mul(b, x)), mul(7, add(mul(c, v), mul(d, u))))
                            ),
                            P
                        )
                    let cc :=
                        mod(
                            add(
                                and(shr(64, k), MASK),
                                add(add(mul(a, u), mul(b, y)), add(mul(c, x), mul(7, mul(d, v))))
                            ),
                            P
                        )
                    d := mod(add(and(k, MASK), add(add(mul(a, v), mul(b, u)), add(mul(c, y), mul(d, x)))), P)
                    a := aa
                    b := bb
                    c := cc
                }
                result := pack(a, b, c, d)
            }
            at := add(data.offset, at)
            pop(run(0, n, rho, dst))
            current := run(at, split, rho, 0)
            shifted := run(add(at, shl(5, split)), sub(n, split), rho, 0)
        }
        uint256 factor;
        assembly ("memory-safe") { factor := mload(add(dst, shl(5, split))) }
        shifted = mul(shifted, factor);
    }

    // n = 8k + 1 for both final polynomials. Stream each lane from
    // calldata independently. As in QuorumSaltedFri, defer reduction up
    // to three Horner steps: M^4+M^3+M^2+M < 2^256 for M = 2^64-1.
    function polynomial(bytes calldata data, uint256 at, uint256 n, uint256 x) internal pure returns (uint256 value) {
        assembly ("memory-safe") {
            function eval(start, end, t) -> v {
                v := shr(192, calldataload(end))
                for {} gt(end, start) {} {
                    end := sub(end, 256)
                    v := mod(
                        add(
                            shr(192, calldataload(add(end, 160))),
                            mul(
                                t,
                                add(
                                    shr(192, calldataload(add(end, 192))),
                                    mul(t, add(shr(192, calldataload(add(end, 224))), mul(t, v)))
                                )
                            )
                        ),
                        P
                    )
                    v := mod(
                        add(
                            shr(192, calldataload(add(end, 64))),
                            mul(
                                t,
                                add(
                                    shr(192, calldataload(add(end, 96))),
                                    mul(t, add(shr(192, calldataload(add(end, 128))), mul(t, v)))
                                )
                            )
                        ),
                        P
                    )
                    v := mod(
                        add(shr(192, calldataload(end)), mul(t, add(shr(192, calldataload(add(end, 32))), mul(t, v)))),
                        P
                    )
                }
            }
            let start := add(data.offset, at)
            let end := add(start, shl(5, sub(n, 1)))
            value := shl(192, eval(start, end, x))
            value := or(value, shl(128, eval(add(start, 8), add(end, 8), x)))
            value := or(value, shl(64, eval(add(start, 16), add(end, 16), x)))
            value := or(value, eval(add(start, 24), add(end, 24), x))
        }
    }
}
