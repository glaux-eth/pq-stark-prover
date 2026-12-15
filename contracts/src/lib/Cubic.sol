// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Packed arithmetic on already validated words for the recursive verifier.
library Cubic {
    uint256 constant P = 0xffffffff00000001;
    uint256 constant MASK = 0xffffffffffffffff;

    function add(uint256 x, uint256 y) internal pure returns (uint256 z) {
        assembly ("memory-safe") {
            z := or(
                shl(128, mod(add(shr(128, x), shr(128, y)), P)),
                or(
                    shl(64, mod(add(and(shr(64, x), MASK), and(shr(64, y), MASK)), P)),
                    mod(add(and(x, MASK), and(y, MASK)), P)
                )
            )
        }
    }

    function sub(uint256 x, uint256 y) internal pure returns (uint256 z) {
        assembly ("memory-safe") {
            z := or(
                shl(128, mod(sub(add(P, shr(128, x)), shr(128, y)), P)),
                or(
                    shl(64, mod(sub(add(P, and(shr(64, x), MASK)), and(shr(64, y), MASK)), P)),
                    mod(sub(add(P, and(x, MASK)), and(y, MASK)), P)
                )
            )
        }
    }

    function mulBase(uint256 x, uint256 k) internal pure returns (uint256 z) {
        assembly ("memory-safe") {
            z := or(
                shl(128, mulmod(shr(128, x), k, P)),
                or(shl(64, mulmod(and(shr(64, x), MASK), k, P)), mulmod(and(x, MASK), k, P))
            )
        }
    }
}
