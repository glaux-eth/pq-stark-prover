// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {P2SpxRecursivePrecomputed as C} from "../generated/P2SpxRecursivePrecomputed.sol";

library RecursiveAir {
    uint256 constant P = 0xffffffff00000001;
    uint256 constant MASK = 0xffffffffffffffff;
    uint256 constant ONE = 1 << 128;

    // Six base-16 digits cover both the inner and outer query domains.
    function powers(uint256 g) internal pure returns (uint256[96] memory table) {
        assembly ("memory-safe") {
            for { let d := table } lt(d, add(table, 3072)) { d := add(d, 512) } {
                mstore(d, 1)
                let v := g
                mstore(add(d, 32), v)
                v := mulmod(v, g, P)
                mstore(add(d, 64), v)
                v := mulmod(v, g, P)
                mstore(add(d, 96), v)
                v := mulmod(v, g, P)
                mstore(add(d, 128), v)
                v := mulmod(v, g, P)
                mstore(add(d, 160), v)
                v := mulmod(v, g, P)
                mstore(add(d, 192), v)
                v := mulmod(v, g, P)
                mstore(add(d, 224), v)
                v := mulmod(v, g, P)
                mstore(add(d, 256), v)
                v := mulmod(v, g, P)
                mstore(add(d, 288), v)
                v := mulmod(v, g, P)
                mstore(add(d, 320), v)
                v := mulmod(v, g, P)
                mstore(add(d, 352), v)
                v := mulmod(v, g, P)
                mstore(add(d, 384), v)
                v := mulmod(v, g, P)
                mstore(add(d, 416), v)
                v := mulmod(v, g, P)
                mstore(add(d, 448), v)
                v := mulmod(v, g, P)
                mstore(add(d, 480), v)
                v := mulmod(v, g, P)
                g := v
            }
        }
    }

    function point(uint256[96] memory table, uint256 id) internal pure returns (uint256 x) {
        assembly ("memory-safe") {
            x := 7
            x := mulmod(x, mload(add(add(table, 0), shl(5, and(shr(0, id), 15)))), P)
            x := mulmod(x, mload(add(add(table, 512), shl(5, and(shr(4, id), 15)))), P)
            x := mulmod(x, mload(add(add(table, 1024), shl(5, and(shr(8, id), 15)))), P)
            x := mulmod(x, mload(add(add(table, 1536), shl(5, and(shr(12, id), 15)))), P)
            x := mulmod(x, mload(add(add(table, 2048), shl(5, and(shr(16, id), 15)))), P)
            x := mulmod(x, mload(add(add(table, 2560), shl(5, and(shr(20, id), 15)))), P)
        }
    }

    function pow(uint256 x, uint256 e) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := 1
            for {} e { e := shr(1, e) } {
                if and(e, 1) { r := mulmod(r, x, P) }
                x := mulmod(x, x, P)
            }
        }
    }

    function squareN(uint256 x, uint256 bits) internal pure returns (uint256) {
        assembly ("memory-safe") {
            let a := shr(128, x)
            let b := and(shr(64, x), MASK)
            let c := and(x, MASK)
            for {} bits { bits := sub(bits, 1) } {
                let u := mod(add(mul(a, a), shl(2, mul(b, c))), P)
                let v := mod(shl(1, add(mul(a, b), mul(c, c))), P)
                c := mod(add(shl(1, mul(a, c)), mul(b, b)), P)
                a := u
                b := v
            }
            x := or(shl(128, a), or(shl(64, b), c))
        }
        return x;
    }

    function load(bytes calldata b, uint256 at) internal pure returns (uint256 v) {
        assembly ("memory-safe") { v := shr(64, calldataload(add(b.offset, at))) }
    }

    // The AIR uses 85-bit lanes for unreduced sums. Expand openings
    // directly into their registers. Both vectors contain a multiple of four.
    function wide(uint256 v) internal pure returns (uint256 out) {
        assembly ("memory-safe") {
            out := or(shl(170, shr(128, v)), or(shl(85, and(shr(64, v), MASK)), and(v, MASK)))
        }
    }

    function loadWide(uint256[] memory r, bytes calldata ood) internal pure {
        assembly ("memory-safe") {
            function open(src) -> u {
                let v := calldataload(src)
                u := or(shl(170, shr(192, v)), or(shl(85, and(shr(128, v), MASK)), and(shr(64, v), MASK)))
            }
            let d := add(r, 32)
            for { let src := ood.offset } lt(src, add(ood.offset, ood.length)) { src := add(src, 96) } {
                mstore(d, open(src))
                mstore(add(d, 32), open(add(src, 24)))
                mstore(add(d, 64), open(add(src, 48)))
                mstore(add(d, 96), open(add(src, 72)))
                d := add(d, 128)
            }
        }
    }

    // Seven low-to-high quotient chunks. Start at the leading coefficient,
    // fuse each step with the next addition and multiply by the vanishing polynomial.
    function quotient(bytes calldata ood, uint256 start, uint256 zn) internal pure returns (uint256 value) {
        assembly ("memory-safe") {
            function step(q, x, y, z, k) -> v {
                let a := shr(128, q)
                let b := and(shr(64, q), MASK)
                let c := and(q, MASK)
                let u := mod(add(shr(128, k), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)
                let h := mod(add(and(shr(64, k), MASK), add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))), P)
                let w := mod(add(and(k, MASK), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                v := or(shl(128, u), or(shl(64, h), w))
            }
            let begin := add(ood.offset, mul(24, start))
            let x := shr(128, zn)
            let y := and(shr(64, zn), MASK)
            let z := and(zn, MASK)
            value := shr(64, calldataload(add(begin, 144)))
            for { let d := add(begin, 144) } gt(d, begin) {} {
                d := sub(d, 24)
                value := step(value, x, y, z, shr(64, calldataload(d)))
            }
            value := step(value, add(x, sub(P, 1)), y, z, 0)
        }
    }

    // Three 64-word lanes at 160, 2208 and 4256. The outer verifier
    // reserves this scratch up front. Wrap uses its first 192 registers
    // before filling them with the OOD openings and the binding.
    function reservePoly() internal pure {
        assembly ("memory-safe") {
            if iszero(eq(mload(64), 128)) { revert(0, 0) }
            mstore(64, 6304)
        }
    }

    function unpackPoly(bytes calldata p, uint256 offset) internal pure {
        assembly ("memory-safe") {
            if lt(mload(64), 6304) { revert(0, 0) }
            let src := add(p.offset, offset)
            for { let i := 160 } lt(i, 2208) { i := add(i, 32) } {
                let v := calldataload(src)
                mstore(i, shr(192, v))
                mstore(add(i, 2048), and(shr(128, v), MASK))
                mstore(add(i, 4096), and(shr(64, v), MASK))
                src := add(src, 24)
            }
        }
    }

    function horner(uint256 x) internal pure returns (uint256 value) {
        return C.horner(x);
    }
}
