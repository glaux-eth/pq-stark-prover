// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {GoldilocksExt2} from "./GoldilocksExt2.sol";

/// Coefficients of 1, u, u^2 in descending 64-bit slots, u^3 = 2.
/// Check isCanonical at the input boundary. Arithmetic assumes canonical operands.
library GoldilocksExt3 {
    uint256 internal constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;

    function isCanonical(uint256 x) internal pure returns (bool) {
        return x >> 128 < P && ((x >> 64) & MASK) < P && (x & MASK) < P;
    }

    function pack(uint256 a, uint256 b, uint256 c) internal pure returns (uint256 z) {
        assembly ("memory-safe") { z := or(shl(128, a), or(shl(64, b), c)) }
    }

    function unpack(uint256 v) internal pure returns (uint256 a, uint256 b, uint256 c) {
        assembly ("memory-safe") {
            a := shr(128, v)
            b := and(shr(64, v), MASK)
            c := and(v, MASK)
        }
    }

    function fromBase(uint256 x) internal pure returns (uint256) {
        return x << 128;
    }

    function add(uint256 a, uint256 b, uint256 c, uint256 x, uint256 y, uint256 z)
        internal
        pure
        returns (uint256 r, uint256 s, uint256 t)
    {
        assembly ("memory-safe") {
            r := addmod(a, x, P)
            s := addmod(b, y, P)
            t := addmod(c, z, P)
        }
    }

    function sub(uint256 a, uint256 b, uint256 c, uint256 x, uint256 y, uint256 z)
        internal
        pure
        returns (uint256 r, uint256 s, uint256 t)
    {
        assembly ("memory-safe") {
            r := addmod(a, sub(P, x), P)
            s := addmod(b, sub(P, y), P)
            t := addmod(c, sub(P, z), P)
        }
    }

    function mul(uint256 a, uint256 b, uint256 c, uint256 x, uint256 y, uint256 z)
        internal
        pure
        returns (uint256 r, uint256 s, uint256 t)
    {
        // Each sum is at most 5*(P-1)^2, below 2^131.
        assembly ("memory-safe") {
            r := mod(add(mul(a, x), mul(2, add(mul(b, z), mul(c, y)))), P)
            s := mod(add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z))), P)
            t := mod(add(add(mul(a, z), mul(b, y)), mul(c, x)), P)
        }
    }

    function square(uint256 a, uint256 b, uint256 c) internal pure returns (uint256 r, uint256 s, uint256 t) {
        assembly ("memory-safe") {
            r := mod(add(mul(a, a), shl(2, mul(b, c))), P)
            s := mod(shl(1, add(mul(a, b), mul(c, c))), P)
            t := mod(add(shl(1, mul(a, c)), mul(b, b)), P)
        }
    }

    function mulBase(uint256 a, uint256 b, uint256 c, uint256 k)
        internal
        pure
        returns (uint256 r, uint256 s, uint256 t)
    {
        assembly ("memory-safe") {
            r := mulmod(a, k, P)
            s := mulmod(b, k, P)
            t := mulmod(c, k, P)
        }
    }

    function inv(uint256 a, uint256 b, uint256 c) internal pure returns (uint256 r, uint256 s, uint256 t) {
        uint64 norm;
        assembly ("memory-safe") {
            r := addmod(mul(a, a), sub(P, mulmod(add(b, b), c, P)), P)
            s := addmod(mul(add(c, c), c), sub(P, mulmod(a, b, P)), P)
            t := addmod(mul(b, b), sub(P, mulmod(a, c, P)), P)
            norm := mod(add(mul(a, r), shl(1, add(mul(b, t), mul(c, s)))), P)
        }
        require(norm != 0);
        return mulBase(r, s, t, GoldilocksExt2.inverse(norm));
    }

    function add(uint256 u, uint256 v) internal pure returns (uint256) {
        (uint256 a, uint256 b, uint256 c) = unpack(u);
        (uint256 x, uint256 y, uint256 z) = unpack(v);
        (a, b, c) = add(a, b, c, x, y, z);
        return pack(a, b, c);
    }

    function sub(uint256 u, uint256 v) internal pure returns (uint256) {
        (uint256 a, uint256 b, uint256 c) = unpack(u);
        (uint256 x, uint256 y, uint256 z) = unpack(v);
        (a, b, c) = sub(a, b, c, x, y, z);
        return pack(a, b, c);
    }

    function mul(uint256 u, uint256 v) internal pure returns (uint256 result) {
        assembly ("memory-safe") {
            let a := shr(128, u)
            let b := and(shr(64, u), MASK)
            let c := and(u, MASK)
            let x := shr(128, v)
            let y := and(shr(64, v), MASK)
            let z := and(v, MASK)
            result := or(
                shl(128, mod(add(mul(a, x), shl(1, add(mul(b, z), mul(c, y)))), P)),
                or(
                    shl(64, mod(add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z))), P)),
                    mod(add(add(mul(a, z), mul(b, y)), mul(c, x)), P)
                )
            )
        }
    }

    function square(uint256 u) internal pure returns (uint256) {
        (uint256 a, uint256 b, uint256 c) = unpack(u);
        (a, b, c) = square(a, b, c);
        return pack(a, b, c);
    }

    function mulBase(uint256 u, uint256 k) internal pure returns (uint256) {
        (uint256 a, uint256 b, uint256 c) = unpack(u);
        (a, b, c) = mulBase(a, b, c, k);
        return pack(a, b, c);
    }

    function inv(uint256 u) internal pure returns (uint256) {
        (uint256 a, uint256 b, uint256 c) = unpack(u);
        (a, b, c) = inv(a, b, c);
        return pack(a, b, c);
    }
}
