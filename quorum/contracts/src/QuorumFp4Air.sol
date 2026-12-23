// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumFp4Field as F} from "./QuorumFp4Field.sol";
import {QuorumFp4Precomputed as C} from "./generated/QuorumFp4Precomputed.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";

/// Register file shared by the generated evaluators. Only the generated contracts
/// supply instructions. All wire values are checked before entering the program.
library QuorumFp4Air {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;

    function inner(
        bytes calldata ctx,
        uint256 m,
        uint256 z,
        uint256 gamma,
        uint256 beta,
        uint256 publicEval,
        uint256 words
    ) internal pure returns (uint256[] memory r) {
        require(ctx.length == 14296 && (m == 4 || m == 16 || m == 32) && Merkle.canonical(ctx[:14288]));
        require(
            uint64(z) != 0 && F.isCanonical(z) && F.isCanonical(gamma) && F.isCanonical(beta)
                && F.isCanonical(publicEval)
        );
        r = new uint256[](words);
        assembly ("memory-safe") { calldatacopy(add(r, 32), add(ctx.offset, 336), 9824) }
        r[307] = z;
        r[308] = gamma;
        r[309] = beta;
        r[310] = publicEval;
        r[311] = F.fromBase(m);
        r[312] = F.fromBase(m == 4 ? C.LAST_4 : m == 16 ? C.LAST_16 : C.LAST_32);
    }

    function outer(uint256[86] calldata binding, bytes calldata ood, uint256 z, uint256 words)
        internal
        pure
        returns (uint256[] memory r)
    {
        require(ood.length == 3808 && Merkle.canonical(ood) && uint64(z) != 0 && F.isCanonical(z));
        r = new uint256[](words);
        assembly ("memory-safe") { calldatacopy(add(r, 32), ood.offset, 3808) }
        // K384Multiproof.canonical on the fixed 86-word calldata array.
        // Adding 2^32-1 clears the high bit exactly on overflow. A carry
        // into another limb already implies an invalid input.
        assembly ("memory-safe") {
            let bias := 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff
            let flags := 0
            for { let i := binding } lt(i, add(binding, 2752)) { i := add(i, 32) } {
                let v := calldataload(i)
                flags := or(flags, and(v, not(add(v, bias))))
            }
            if and(flags, 0x8000000000000000800000000000000080000000000000008000000000000000) { revert(0, 0) }
            calldatacopy(add(r, 3840), binding, 2752)
        }
    }

    function quotient(uint256[] memory r, uint256 start, uint256 z, uint256 n) internal pure returns (uint256 q) {
        uint256 zn = F.pow(z, n);
        for (uint256 i = 8; i != 0;) {
            q = F.add(F.mul(q, zn), r[start + --i]);
        }
        return F.mul(q, F.sub(zn, F.ONE));
    }

    function matches(uint256 base, uint256 tail, uint256 alpha, uint256 rhs) internal pure returns (bool) {
        return F.isCanonical(base) && F.isCanonical(rhs) && F.add(base, F.mul(tail, F.pow(alpha, C.BASE))) == rhs;
    }

    // Evaluate the repeated Poseidon2 expressions identified by codegen.
    // The wrap uses independent half-rounds and saves the first half's
    // state for the 12 transition residuals. Every tap uses the trace
    // value as the next input, just as in p2w12_chip.
    function poseidon(uint256[] memory r, bool wrap) internal pure {
        uint256[12] memory s;
        bytes memory rounds = C.ROUNDS;
        uint256 rc;
        assembly ("memory-safe") {
            rc := add(rounds, 32)
            mcopy(s, add(r, 32), 384)
        }
        mix(s);
        uint256 dst = 313;
        uint256 tap = 12;
        unchecked {
            for (uint256 i; i < 30; ++i) {
                if (wrap && i == 15) {
                    assembly ("memory-safe") {
                        mcopy(add(add(r, 32), shl(5, dst)), s, 384)
                        mcopy(s, add(r, 32), 384)
                    }
                    tap = 12;
                    dst += 12;
                }
                if (i < 4 || i >= 26) {
                    for (uint256 k; k < 12; ++k) {
                        s[k] = seventh(s[k], rc);
                        rc += 8;
                    }
                    mix(s);
                    assembly ("memory-safe") {
                        mcopy(add(add(r, 32), shl(5, dst)), s, 384)
                        mcopy(s, add(add(r, 32), shl(5, tap)), 384)
                    }
                    dst += 12;
                    tap += 12;
                } else {
                    r[dst++] = seventh(s[0], rc);
                    rc += 8;
                    s[0] = r[tap++];
                    partialRound(s, rounds);
                }
            }
        }
    }

    function seventh(uint256 x, uint256 rc) private pure returns (uint256) {
        assembly ("memory-safe") {
            let a := addmod(shr(192, x), shr(192, mload(rc)), P)
            x := or(shl(192, a), shr(64, shl(64, x)))
        }
        uint256 y = F.mul(F.square(x), x);
        return F.mul(F.square(y), x);
    }

    // Adapt the cubic mix to two pairs of 128-bit lanes. A mix output
    // is below 28P, so neither lane can carry into its neighbour.
    function mix(uint256[12] memory s) private pure {
        assembly ("memory-safe") {
            function quad(p) {
                let a := mload(p)
                let b := mload(add(p, 32))
                let c := mload(add(p, 64))
                let d := mload(add(p, 96))
                let t := add(add(a, b), add(c, d))
                mstore(p, add(t, add(a, shl(1, b))))
                mstore(add(p, 32), add(t, add(b, shl(1, c))))
                mstore(add(p, 64), add(t, add(c, shl(1, d))))
                mstore(add(p, 96), add(t, add(d, shl(1, a))))
            }
            function column(p) {
                let a := mload(p)
                let b := mload(add(p, 128))
                let c := mload(add(p, 256))
                let t := add(add(a, b), c)
                mstore(p, add(t, a))
                mstore(add(p, 128), add(t, b))
                mstore(add(p, 256), add(t, c))
            }
            function mix(p) {
                quad(p)
                quad(add(p, 128))
                quad(add(p, 256))
                column(p)
                column(add(p, 32))
                column(add(p, 64))
                column(add(p, 96))
            }
            let lanes := 0xffffffffffffffff0000000000000000ffffffffffffffff
            let p := mload(64)
            for { let i := 0 } lt(i, 384) { i := add(i, 32) } {
                let x := mload(add(s, i))
                mstore(add(p, i), and(x, lanes))
                mstore(add(add(p, 384), i), and(shr(64, x), lanes))
            }
            mix(p)
            mix(add(p, 384))
            for { let i := 0 } lt(i, 384) { i := add(i, 32) } {
                let x := mload(add(p, i))
                let y := mload(add(add(p, 384), i))
                let low := 0xffffffffffffffffffffffffffffffff
                mstore(
                    add(s, i),
                    or(
                        or(shl(192, mod(shr(128, y), P)), shl(128, mod(shr(128, x), P))),
                        or(shl(64, mod(and(y, low), P)), mod(and(x, low), P))
                    )
                )
            }
        }
    }

    function partialRound(uint256[12] memory s, bytes memory rounds) private pure {
        assembly ("memory-safe") {
            let lanes := 0xffffffffffffffff0000000000000000ffffffffffffffff
            let lo := 0
            let hi := 0
            let end := add(s, 384)
            for { let p := s } lt(p, end) { p := add(p, 32) } {
                let x := mload(p)
                lo := add(lo, and(x, lanes))
                hi := add(hi, and(shr(64, x), lanes))
            }
            let a := shr(128, hi)
            let b := shr(128, lo)
            let c := and(hi, 0xffffffffffffffffffffffffffffffff)
            let d := and(lo, 0xffffffffffffffffffffffffffffffff)
            // The final twelve constants follow 118 round constants.
            let rc := add(rounds, 976)
            for { let p := s } lt(p, end) { p := add(p, 32) } {
                let t := shr(192, mload(rc))
                rc := add(rc, 8)
                let x := mload(p)
                let v := shl(192, mod(add(a, mul(t, shr(192, x))), P))
                v := or(v, shl(128, mod(add(b, mul(t, and(shr(128, x), MASK))), P)))
                v := or(v, shl(64, mod(add(c, mul(t, and(shr(64, x), MASK))), P)))
                mstore(p, or(v, mod(add(d, mul(t, and(x, MASK))), P)))
            }
        }
    }

    // Generated constants, instructions and output indices are embedded
    // in the pinned runtime. The compiler checks both registers precede
    // dst, and allocates exactly inputs + literals + instructions words.
    function run(
        uint256[] memory r,
        uint256 alpha,
        uint256 inputs,
        bytes memory constants,
        bytes memory ops,
        bytes memory outputs
    ) internal pure returns (uint256 sum) {
        require(F.isCanonical(alpha));
        assembly ("memory-safe") {
            function times(x, y) -> v {
                let a := shr(192, x)
                let b := and(shr(128, x), MASK)
                let c := and(shr(64, x), MASK)
                let d := and(x, MASK)
                let e := shr(192, y)
                let f := and(shr(128, y), MASK)
                let g := and(shr(64, y), MASK)
                let h := and(y, MASK)
                v := shl(192, mod(add(mul(a, e), mul(7, add(add(mul(b, h), mul(c, g)), mul(d, f)))), P))
                v := or(v, shl(128, mod(add(add(mul(a, f), mul(b, e)), mul(7, add(mul(c, h), mul(d, g)))), P)))
                v := or(v, shl(64, mod(add(add(mul(a, g), mul(b, f)), add(mul(c, e), mul(7, mul(d, h)))), P)))
                v := or(v, mod(add(add(mul(a, h), mul(b, g)), add(mul(c, f), mul(d, e))), P))
            }
            function plus(x, y) -> v {
                v := shl(192, addmod(shr(192, x), shr(192, y), P))
                v := or(v, shl(128, addmod(and(shr(128, x), MASK), and(shr(128, y), MASK), P)))
                v := or(v, shl(64, addmod(and(shr(64, x), MASK), and(shr(64, y), MASK), P)))
                v := or(v, addmod(and(x, MASK), and(y, MASK), P))
            }
            function execute(base, k, code, dst) {
                for { let end := add(k, mload(k)) } lt(k, end) { dst := add(dst, 32) } {
                    k := add(k, 8)
                    mstore(dst, shl(192, mload(k)))
                }
                for { let end := add(code, mload(code)) } lt(code, end) { dst := add(dst, 32) } {
                    code := add(code, 4)
                    let op := mload(code)
                    let x := mload(add(base, and(shr(10, op), 0xfffe0)))
                    let y := mload(add(base, shl(5, and(op, 0x7fff))))
                    switch and(shr(30, op), 3)
                    case 0 { mstore(dst, plus(x, y)) }
                    case 2 { mstore(dst, times(x, y)) }
                    case 1 {
                        // Each limb of y is canonical, so no borrow between lanes.
                        mstore(dst, plus(x, sub(0xffffffff00000001ffffffff00000001ffffffff00000001ffffffff00000001, y)))
                    }
                    default {
                        let t := shr(192, y)
                        let v := shl(192, mulmod(shr(192, x), t, P))
                        v := or(v, shl(128, mulmod(and(shr(128, x), MASK), t, P)))
                        v := or(v, shl(64, mulmod(and(shr(64, x), MASK), t, P)))
                        mstore(dst, or(v, mulmod(and(x, MASK), t, P)))
                    }
                }
            }
            let base := add(r, 32)
            execute(base, constants, ops, add(base, shl(5, inputs)))
            for { let i := add(outputs, mload(outputs)) } gt(i, outputs) { i := sub(i, 2) } {
                let ptr := add(base, shl(5, and(mload(i), 0xffff)))
                sum := plus(times(sum, alpha), mload(ptr))
            }
        }
    }
}
