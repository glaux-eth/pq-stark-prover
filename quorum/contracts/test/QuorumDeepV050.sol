// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumSaltedFri as Fri} from "../src/QuorumSaltedFri.sol";
import {RecursiveAir as A} from "stark-lib/RecursiveAir.sol";
import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";
import {Cubic as U} from "stark-lib/Cubic.sol";

/// Frozen v0.5.0 QuorumSaltedFri bodies. Only visibility and type qualification differ.
library QuorumDeepV050 {
    uint256 constant P = 0xffffffff00000001;
    uint256 constant MASK = 0xffffffffffffffff;

    function batchBase(bytes calldata p, uint256 at, Fri.Deep memory d, uint256 quotient)
        internal
        pure
        returns (uint256 main, uint256 shifted)
    {
        assembly ("memory-safe") {
            function dot(w, src, n) -> value {
                let a := 0
                let b := 0
                let c := 0
                for { let end := add(src, mul(n, 8)) } lt(src, end) { src := add(src, 8) } {
                    let v := shr(192, calldataload(src))
                    a := add(a, mul(v, mload(w)))
                    b := add(b, mul(v, mload(add(w, 3936))))
                    c := add(c, mul(v, mload(add(w, 7872))))
                    w := add(w, 32)
                }
                value := or(shl(128, mod(a, P)), or(shl(64, mod(b, P)), mod(c, P)))
            }
            let weights := mload(d)
            let src := add(p.offset, at)
            main := dot(weights, src, 70)
            // NEXT is 0..12, 36..53 and 54..70, weighted from rho^78.
            shifted := dot(add(weights, 2496), src, 12)
            function plus(u, v) -> sum {
                sum := or(
                    shl(128, addmod(shr(128, u), shr(128, v), P)),
                    or(
                        shl(64, addmod(and(shr(64, u), MASK), and(shr(64, v), MASK), P)),
                        addmod(and(u, MASK), and(v, MASK), P)
                    )
                )
            }
            shifted := plus(shifted, dot(add(weights, 2880), add(src, 288), 17))
            shifted := plus(shifted, dot(add(weights, 3424), add(src, 432), 16))
            function addQuotient(w, q, v) -> value {
                let a := shr(128, v)
                let b := and(shr(64, v), MASK)
                let z := and(v, MASK)
                for { let end := add(w, 256) } lt(w, end) { w := add(w, 32) } {
                    let word := calldataload(q)
                    q := add(q, 24)
                    let x := shr(192, word)
                    let y := and(shr(128, word), MASK)
                    let h := and(shr(64, word), MASK)
                    let r := mload(w)
                    let s := mload(add(w, 3936))
                    let t := mload(add(w, 7872))
                    a := add(a, add(mul(r, x), shl(1, add(mul(s, h), mul(t, y)))))
                    b := add(b, add(add(mul(r, y), mul(s, x)), shl(1, mul(t, h))))
                    z := add(z, add(add(mul(r, h), mul(s, y)), mul(t, x)))
                }
                value := or(shl(128, mod(a, P)), or(shl(64, mod(b, P)), mod(z, P)))
            }
            main := addQuotient(add(mload(d), 2240), add(p.offset, quotient), main)
        }
    }

    function deep(
        bytes calldata p,
        Fri.Challenges memory c,
        Fri.Deep memory d,
        uint256 at,
        uint256 quotient,
        uint256 index
    ) internal pure returns (uint256) {
        (uint256 a, uint256 b) = batchBase(p, at, d, quotient);
        uint256 result;
        assembly ("memory-safe") {
            // Compute (u-v)*(x-h) without reducing either difference.
            function term(u, v, x, h) -> r, s, t {
                let i := sub(add(P, shr(128, u)), shr(128, v))
                let j := sub(add(P, and(shr(64, u), MASK)), and(shr(64, v), MASK))
                let k := sub(add(P, and(u, MASK)), and(v, MASK))
                let p0 := sub(add(P, x), shr(128, h))
                let p1 := sub(P, and(shr(64, h), MASK))
                let p2 := sub(P, and(h, MASK))
                r := add(mul(i, p0), shl(1, add(mul(j, p2), mul(k, p1))))
                s := add(add(mul(i, p1), mul(j, p0)), shl(1, mul(k, p2)))
                t := add(add(mul(i, p2), mul(j, p1)), mul(k, p0))
            }
            function combine(u, v, st, ch, i) -> res {
                let x := mload(add(mload(add(st, 128)), i))
                let r, s, t := term(u, mload(add(st, 32)), x, mload(add(st, 96)))
                let f, g, h := term(v, mload(add(st, 64)), x, mload(add(ch, 32)))
                r := add(r, f)
                s := add(s, g)
                t := add(t, h)
                let factor := mload(add(mload(add(st, 192)), i))
                let l := shr(128, factor)
                let m := and(shr(64, factor), MASK)
                let n := and(factor, MASK)
                res := or(
                    shl(128, mod(add(mul(r, l), shl(1, add(mul(s, n), mul(t, m)))), P)),
                    or(
                        shl(64, mod(add(add(mul(r, m), mul(s, l)), shl(1, mul(t, n))), P)),
                        mod(add(add(mul(r, n), mul(s, m)), mul(t, l)), P)
                    )
                )
            }
            result := combine(a, b, d, c, shl(5, index))
        }
        return U.add(A.load(p, quotient + 192), F.mul(c.eta, result));
    }
}
