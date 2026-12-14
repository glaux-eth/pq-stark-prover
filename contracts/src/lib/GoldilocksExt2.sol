// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// a + b u is packed as a || b, with u^2 = 7. Operands are canonical.
library GoldilocksExt2 {
    uint256 internal constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint128 internal constant ONE = 1 << 64;

    function canonical(uint64 x) internal pure returns (bool) {
        return x < P;
    }

    function lift(uint64 x) internal pure returns (uint128) {
        return uint128(x) << 64;
    }

    function add(uint128 x, uint128 y) internal pure returns (uint128 z) {
        assembly ("memory-safe") {
            z := or(
                shl(64, addmod(and(shr(64, x), MASK), and(shr(64, y), MASK), P)),
                addmod(and(x, MASK), and(y, MASK), P)
            )
        }
    }

    function sub(uint128 x, uint128 y) internal pure returns (uint128 z) {
        assembly ("memory-safe") {
            z := or(
                shl(64, addmod(and(shr(64, x), MASK), sub(P, and(shr(64, y), MASK)), P)),
                addmod(and(x, MASK), sub(P, and(y, MASK)), P)
            )
        }
    }

    function mul(uint128 x, uint128 y) internal pure returns (uint128 z) {
        // Both unreduced sums fit in 131 bits.
        assembly ("memory-safe") {
            let a := and(shr(64, x), MASK)
            let b := and(x, MASK)
            let c := and(shr(64, y), MASK)
            let d := and(y, MASK)
            z := or(shl(64, mod(add(mul(a, c), mul(7, mul(b, d))), P)), mod(add(mul(a, d), mul(b, c)), P))
        }
    }

    function scale(uint128 x, uint64 k) internal pure returns (uint128 z) {
        assembly ("memory-safe") {
            k := and(k, MASK)
            z := or(shl(64, mulmod(and(shr(64, x), MASK), k, P)), mulmod(and(x, MASK), k, P))
        }
    }

    function square(uint128 x) internal pure returns (uint128) {
        return mul(x, x);
    }

    function pow(uint128 x, uint256 n) internal pure returns (uint128 y) {
        y = ONE;
        while (n != 0) {
            if (n & 1 != 0) y = mul(y, x);
            x = square(x);
            n >>= 1;
        }
    }

    function power(uint64 x, uint256 n) internal pure returns (uint64 y) {
        assembly ("memory-safe") {
            x := and(x, MASK)
            y := 1
            for {} n { n := shr(1, n) } {
                if and(n, 1) { y := mulmod(y, x, P) }
                x := mulmod(x, x, P)
            }
        }
    }

    /// Fermat chain. f_k = x^(2^k-1), P-2 = (2^31-1)*2^33 + (2^32-1).
    function inverse(uint64 x) internal pure returns (uint64 y) {
        assembly ("memory-safe") {
            function append(a, k, b) -> v {
                for {} k { k := sub(k, 1) } { a := mulmod(a, a, P) }
                v := mulmod(a, b, P)
            }
            x := and(x, MASK)
            let f2 := append(x, 1, x)
            let f4 := append(f2, 2, f2)
            let f8 := append(f4, 4, f4)
            let f16 := append(f8, 8, f8)
            let f24 := append(f16, 8, f8)
            let f28 := append(f24, 4, f4)
            let f31 := append(append(f28, 2, f2), 1, x)
            y := append(f31, 33, append(f31, 1, x))
        }
    }

    /// All verifier denominators are nonzero by domain construction.
    function inv(uint128 x) internal pure returns (uint128) {
        uint256 a = x >> 64;
        // Keep only the low limb of the packed pair.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint256 b = uint64(x);
        uint64 norm = uint64(addmod(a * a, P - mulmod(7, b * b, P), P));
        // The high limb has exactly 64 bits and the conjugate is canonical.
        // forge-lint: disable-next-line(unsafe-typecast)
        return scale(lift(uint64(a)) | uint128(b == 0 ? 0 : P - b), inverse(norm));
    }
}
