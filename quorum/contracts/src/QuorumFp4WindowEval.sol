// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumFp4Field as F} from "./QuorumFp4Field.sol";
import {QuorumFp4Precomputed as C} from "./generated/QuorumFp4Precomputed.sol";
import {Fp4Derived, IQuorumFp4WindowEval} from "./IQuorumFp4Evaluator.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";

/// First half of fp4::wrap::QuorumWrapAir public-column evaluation.
/// The verifier passes this result directly to the pinned WrapBinding
/// helper. No intermediate values come from the proof submitter.
contract QuorumFp4WindowEval is IQuorumFp4WindowEval {
    uint256 constant P = 0xffffffff00000001;
    // P duplicated at bit offsets 0 and 128 for the paired transforms.
    uint256 constant PP = 0xffffffff000000010000000000000000ffffffff00000001;
    uint256 constant MASK = 0xffffffffffffffff;

    struct Window {
        uint256 odd;
        uint256[340] sums;
        // 256 interpolation rows of (prefix * x, norm, x).
        uint256[768] moments;
        uint256 current;
        uint256 shifted;
        uint256 hz;
        uint256 m;
        uint256 draw;
        uint256 x;
        uint256 slot;
        uint256 lane;
        uint256 depth;
        uint256 len;
        uint256[4] basis;
        uint256[4] norm;
        // 256 slots x 2 moment pairs.
        uint256[512] totals;
        // 55 current and 16 shifted slots x 5 scalars x 2 moment pairs.
        uint256[710] matrices;
        uint256 inv;
        uint256[8] omega;
        uint256 bias;
        uint256 product;
        uint256 step;
        uint256[128] betaPowers;
        uint256[112] drawPowers;
        uint256[770] samples; // 7 draws x 55 slots x 2 pairs
        uint256 index;
        uint256 shiftedSlots;
        uint256[49] points;
        uint256[196] finalRows;
        uint256[20] currentPoly;
        uint256[20] shiftedPoly;
    }

    function evaluate(bytes calldata ctx, uint256 m, uint256 z2, Fp4Derived calldata d)
        external
        pure
        returns (bytes memory)
    {
        require(ctx.length == 14296 && Merkle.canonical(ctx[:14288]) && (m == 4 || m == 16 || m == 32));
        require(
            uint64(z2) != 0 && F.isCanonical(z2) && uint64(d.z) != 0 && F.isCanonical(d.z) && F.isCanonical(d.rho)
                && F.isCanonical(d.linear) && F.isCanonical(d.eta) && d.eta != 0
        );
        for (uint256 i; i < 4; ++i) {
            require(F.isCanonical(d.beta[i]));
        }
        // Reserve fixed scratch before allocating Window. Offsets in bytes
        // 128..255 path buckets, 3072..4095 fold weights, 4096..7263
        // interpolation rows or expanded leaves, 8320..8383 first path
        // slots, 8384..8511 latest expanded head, 9216..11327 samples or
        // beta powers, 20608..22655 FRI sums, 22656..24895 DEEP scalars,
        // 24896..25407 DFT input.
        assembly ("memory-safe") {
            if gt(mload(64), 128) { revert(0, 0) }
            mstore(64, 25408)
            // Clear the accumulators even if the ABI decoder used temporary memory.
            calldatacopy(128, calldatasize(), 128)
            calldatacopy(8320, calldatasize(), 64)
            calldatacopy(20608, calldatasize(), 2048)
        }
        Window memory w;
        init(w, ctx, m, z2, d);
        uint256 step = F.fpPow(C.ROOT_14, 256);
        // Round C64's 244 rows up to a multiple of eight. The four
        // extra norms cancel before the first active row is consumed.
        uint256 count = m == 4 ? 216 : m == 16 ? 248 : 256;
        uint256 start = F.fpPow(C.ROOT_14, count - 1);
        (, w.step) = F.fpInv(C.ROOT_14);
        unchecked {
            for (uint256 i; i < 49; ++i) {
                w.index = i % 7;
                w.draw = d.draws[i];
                require(w.draw < m * 1048576);
                w.x = drawPoint(w);
                interpolate(w, start, count);
                start = mulmod(start, step, P);
                w.slot = 0;
                deep(w, d);
                w.depth = m == 4 ? 22 : m == 16 ? 24 : 25;
                for (uint256 tree; tree < (m == 4 ? 7 : 8); ++tree) {
                    if (tree >= 4) fold(w, tree);
                    opening(w, tree);
                }
                if (w.index == 6) combine(w);
                expand(w, 1);
                w.points[i] = w.x;
                saveFinal(w, i);
            }
            // PATH includes both sides, FEED excludes the first slot.
            for (uint256 i = 8; i < 12; i += 2) {
                uint256 first;
                uint256 one;
                uint256 all;
                assembly ("memory-safe") {
                    let p := add(128, shl(4, sub(i, 8)))
                    one := mload(add(p, 64))
                    all := add(one, mload(p))
                    first := mload(add(p, 8192))
                }
                w.sums[i] = uint96(all);
                w.sums[i + 1] = all >> 96;
                w.sums[i + 4] = uint96(one);
                w.sums[i + 5] = one >> 96;
                w.sums[i + 8] = uint96(all - first);
                w.sums[i + 9] = (all - first) >> 96;
            }
            mergePairs(w);
        }
        sendWindow(w, m);
    }

    function saveFinal(Window memory w, uint256 i) private pure {
        uint256[196] memory finals = w.finalRows;
        assembly ("memory-safe") {
            mcopy(add(finals, shl(7, i)), 8384, 128)
        }
    }

    function sendWindow(Window memory w, uint256 m) private pure {
        // Return ABI bytes directly. Compact only the live columns and skip
        // all path rows. The last copy can overwrite the Window descriptor,
        // so obtain all source pointers first and return immediately. The
        // buffer ends at 54336, below the basis and every later source.
        uint256[4] memory coeff = w.basis;
        uint256[512] memory totals = w.totals;
        uint256[710] memory matrices = w.matrices;
        uint256[49] memory points = w.points;
        uint256[196] memory finals = w.finalRows;
        assembly ("memory-safe") {
            let buf := 4096
            mstore(buf, 32)
            mstore(add(buf, 32), 50176)
            let p := add(buf, 64)
            mstore(p, mload(w))
            let sums := mload(add(w, 32))
            mcopy(add(p, 32), add(sums, 256), 384)
            mcopy(add(p, 416), add(sums, 2176), 128)
            mcopy(add(p, 544), add(sums, 3712), 512)
            mcopy(add(p, 1056), add(sums, 4736), 6144)
            mcopy(add(p, 7200), coeff, 128)
            let t := totals
            let q := add(p, 7328)
            let depth := add(22, add(mul(2, gt(m, 4)), eq(m, 32)))
            for { let tree := 0 } lt(tree, add(7, gt(m, 4))) { tree := add(tree, 1) } {
                let n := 7
                switch tree
                case 0 { n := 34 }
                case 1 { n := 11 }
                case 2 { n := 6 }
                case 3 { n := 8 }
                default {
                    if and(eq(m, 16), eq(tree, 7)) { n := 4 }
                    depth := sub(depth, sub(3, eq(n, 4)))
                }
                n := shl(6, n)
                mcopy(q, t, n)
                q := add(q, n)
                let skip := depth
                if eq(tree, 1) { skip := 20 }
                t := add(add(t, n), shl(6, skip))
            }
            mcopy(q, t, 64)
            // Clear unused totals in the shorter layouts.
            q := add(q, 64)
            calldatacopy(q, calldatasize(), sub(add(p, 19616), q))
            mcopy(add(p, 42336), points, 1568)
            mcopy(add(p, 43904), finals, 6272)
            mcopy(add(p, 19616), matrices, 22720)
            return(buf, 50240)
        }
    }

    // Stream the two OOD ranges in reverse while keeping the four
    // Horner accumulators unpacked.
    function prepare(Window memory w, bytes calldata ctx, uint256 rho) private pure {
        uint256 current;
        uint256 shifted;
        assembly ("memory-safe") {
            function pack(a, b, c, d) -> v {
                v := or(or(shl(192, a), shl(128, b)), or(shl(64, c), d))
            }
            function run(ptr, count, multiplier) -> result {
                let x := shr(192, multiplier)
                let y := and(shr(128, multiplier), MASK)
                let u := and(shr(64, multiplier), MASK)
                let v := and(multiplier, MASK)
                let a := 0
                let b := 0
                let c := 0
                let d := 0
                for {} count {} {
                    count := sub(count, 1)
                    let k := calldataload(add(ptr, shl(5, count)))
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
            current := run(add(ctx.offset, 336), 267, rho)
            shifted := run(add(ctx.offset, 8880), 40, rho)
        }
        w.current = current;
        w.shifted = F.mul(shifted, F.pow(rho, 267));
    }

    function init(Window memory w, bytes calldata ctx, uint256 m, uint256 z2, Fp4Derived calldata d) private pure {
        w.m = m;
        uint256 root = m == 4 ? C.ROOT_22 : m == 16 ? C.ROOT_24 : C.ROOT_25;
        uint256[112] memory table = w.drawPowers;
        assembly ("memory-safe") {
            for { let end := add(table, 3584) } lt(table, end) {} {
                let v := 1
                for { let limit := add(table, 512) } lt(table, limit) { table := add(table, 32) } {
                    mstore(table, v)
                    v := mulmod(v, root, P)
                }
                root := v
            }
        }
        w.hz = F.scale(d.z, m == 4 ? C.ROOT_16 : m == 16 ? C.ROOT_18 : C.ROOT_19);
        prepare(w, ctx, d.rho);
        prepareDeep(w, w.currentPoly, d.z, d);
        prepareDeep(w, w.shiftedPoly, w.hz, d);
        // One-based slot indices derived from C.L1_NEXT, low byte first.
        w.shiftedSlots = 0x302f2c21201f1e1d1c1b1a1918170201;
        w.omega[0] = 1;
        for (uint256 i = 1; i < 8; ++i) {
            w.omega[i] = mulmod(w.omega[i - 1], C.ROOT_3, P);
        }
        fillBetas(w, m, d);
        uint256 high = F.pow(z2, 16384);
        w.odd = F.scale(F.sub(F.ONE, high), (P + 1) / 2);
        (, uint256 shift) = F.fpInv(C.ROOT_15);
        basis(w, F.scale(z2, shift), F.scale(F.add(high, F.ONE), P - (P - 1) / 16384));
    }

    function fillBetas(Window memory w, uint256 m, Fp4Derived calldata d) private pure {
        for (uint256 i; i < (m == 4 ? 3 : 4); ++i) {
            uint256 k = i == 3 && m == 16 ? 4 : 8;
            uint256 v = F.fromBase(P - (P - 1) / k);
            for (uint256 j; j < k; ++j) {
                uint256 p = 32 * i + 4 * j;
                uint256[128] memory betas = w.betaPowers;
                assembly ("memory-safe") {
                    let ptr := add(betas, shl(5, p))
                    mstore(ptr, shr(192, v))
                    mstore(add(ptr, 32), and(shr(128, v), MASK))
                    mstore(add(ptr, 64), and(shr(64, v), MASK))
                    mstore(add(ptr, 96), and(v, MASK))
                }
                v = F.mul(v, d.beta[i]);
            }
        }
    }

    function drawPoint(Window memory w) private pure returns (uint256 x) {
        uint256 draw = w.draw;
        uint256[112] memory table = w.drawPowers;
        assembly ("memory-safe") {
            x := 7
            x := mulmod(x, mload(add(add(table, 0), shl(5, and(shr(0, draw), 15)))), P)
            x := mulmod(x, mload(add(add(table, 512), shl(5, and(shr(4, draw), 15)))), P)
            x := mulmod(x, mload(add(add(table, 1024), shl(5, and(shr(8, draw), 15)))), P)
            x := mulmod(x, mload(add(add(table, 1536), shl(5, and(shr(12, draw), 15)))), P)
            x := mulmod(x, mload(add(add(table, 2048), shl(5, and(shr(16, draw), 15)))), P)
            x := mulmod(x, mload(add(add(table, 2560), shl(5, and(shr(20, draw), 15)))), P)
            x := mulmod(x, mload(add(add(table, 3072), shl(5, and(shr(24, draw), 15)))), P)
        }
    }

    // t = z2 / root(32768). For a slot root r, L_r(t) equals
    // (1 - t^16384)/16384 * r * (N(r)/(r-t)) / N(r), where N(r)
    // is the monic quartic norm of r-t. Synthetic division gives the
    // four common Fp4 coefficients. Only scalar moments r^(1..4)/N(r)
    // vary between slots. The checked high limb of t excludes base roots.
    function basis(Window memory w, uint256 t, uint256 factor) private pure {
        (uint256 a, uint256 b, uint256 c, uint256 d) = F.unpack(t);
        unchecked {
            // N(r) = (r^2 - 2ar + u)^2 - 7(v - 2cr)^2.
            uint256 u = (a * a + 7 * c * c + 14 * P * P - 14 * b * d) % P;
            uint256 v = (2 * a * c + 8 * P * P - b * b - 7 * d * d) % P;
            w.norm[0] = (u * u + 7 * P * P - 7 * v * v) % P;
            w.norm[1] = (28 * v * c + 4 * P * P - 4 * u * a) % P;
            w.norm[2] = (2 * u + 4 * a * a + 28 * P * P - 28 * c * c) % P;
            w.norm[3] = 4 * (P - a) % P;
            w.basis[3] = factor;
            for (uint256 i = 3; i != 0; --i) {
                w.basis[i - 1] = F.add(F.mul(t, w.basis[i]), F.scale(factor, w.norm[i]));
            }
        }
    }

    // Batch the active prefix of each 256-slot window backwards. A row
    // is (prefix * x, norm, x). MULMOD takes the last Horner product,
    // leaving n < 2P. Alternate raw and reduced prefix products so
    // x * prefix stays below 2^193. The reverse sweep always consumes it
    // with a full-width MULMOD.
    // Peel eight rows when count / 8 is odd, then take sixteen at a time.
    // The prefix p is declared last: it stays right below each norm on
    // the stack, so the raw product can consume both in place, and no
    // copies are needed when the loop repeats.
    function interpolate(Window memory w, uint256 r, uint256 count) private pure {
        uint256[4] memory poly = w.norm;
        uint256[768] memory rows = w.moments;
        uint256 step = w.step;
        uint256 product;
        assembly ("memory-safe") {
            function batch(omega, base, i, coeff, x) -> acc {
                let a := mload(coeff)
                let b := mload(add(coeff, 32))
                let c := mload(add(coeff, 64))
                let d := mload(add(coeff, 96))
                let prime := P
                let p := 1
                // The span is 768 * (count / 8), whose bit 8 is the parity.
                if and(sub(i, base), 256) {
                    mstore(4768, mul(p, x))
                    mstore(4832, x)
                    let n7 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(4800, n7)
                    p := mul(p, n7)
                    x := mulmod(x, omega, prime)

                    mstore(4672, mul(p, x))
                    mstore(4736, x)
                    mstore(4704, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(4704), prime)
                    x := mulmod(x, omega, prime)

                    mstore(4576, mul(p, x))
                    mstore(4640, x)
                    let n5 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(4608, n5)
                    p := mul(p, n5)
                    x := mulmod(x, omega, prime)

                    mstore(4480, mul(p, x))
                    mstore(4544, x)
                    mstore(4512, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(4512), prime)
                    x := mulmod(x, omega, prime)

                    mstore(4384, mul(p, x))
                    mstore(4448, x)
                    let n3 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(4416, n3)
                    p := mul(p, n3)
                    x := mulmod(x, omega, prime)

                    mstore(4288, mul(p, x))
                    mstore(4352, x)
                    mstore(4320, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(4320), prime)
                    x := mulmod(x, omega, prime)

                    mstore(4192, mul(p, x))
                    mstore(4256, x)
                    let n1 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(4224, n1)
                    p := mul(p, n1)
                    x := mulmod(x, omega, prime)

                    mstore(4096, mul(p, x))
                    mstore(4160, x)
                    mstore(4128, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(4128), prime)
                    x := mulmod(x, omega, prime)

                    i := sub(i, 768)
                    mcopy(i, 4096, 768)
                }
                for {} gt(i, base) {} {
                    mstore(5536, mul(p, x))
                    mstore(5600, x)
                    let n15 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(5568, n15)
                    p := mul(p, n15)
                    x := mulmod(x, omega, prime)

                    mstore(5440, mul(p, x))
                    mstore(5504, x)
                    mstore(5472, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(5472), prime)
                    x := mulmod(x, omega, prime)

                    mstore(5344, mul(p, x))
                    mstore(5408, x)
                    let n13 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(5376, n13)
                    p := mul(p, n13)
                    x := mulmod(x, omega, prime)

                    mstore(5248, mul(p, x))
                    mstore(5312, x)
                    mstore(5280, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(5280), prime)
                    x := mulmod(x, omega, prime)

                    mstore(5152, mul(p, x))
                    mstore(5216, x)
                    let n11 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(5184, n11)
                    p := mul(p, n11)
                    x := mulmod(x, omega, prime)

                    mstore(5056, mul(p, x))
                    mstore(5120, x)
                    mstore(5088, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(5088), prime)
                    x := mulmod(x, omega, prime)

                    mstore(4960, mul(p, x))
                    mstore(5024, x)
                    let n9 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(4992, n9)
                    p := mul(p, n9)
                    x := mulmod(x, omega, prime)

                    mstore(4864, mul(p, x))
                    mstore(4928, x)
                    mstore(4896, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(4896), prime)
                    x := mulmod(x, omega, prime)

                    mstore(4768, mul(p, x))
                    mstore(4832, x)
                    let n7 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(4800, n7)
                    p := mul(p, n7)
                    x := mulmod(x, omega, prime)

                    mstore(4672, mul(p, x))
                    mstore(4736, x)
                    mstore(4704, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(4704), prime)
                    x := mulmod(x, omega, prime)

                    mstore(4576, mul(p, x))
                    mstore(4640, x)
                    let n5 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(4608, n5)
                    p := mul(p, n5)
                    x := mulmod(x, omega, prime)

                    mstore(4480, mul(p, x))
                    mstore(4544, x)
                    mstore(4512, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(4512), prime)
                    x := mulmod(x, omega, prime)

                    mstore(4384, mul(p, x))
                    mstore(4448, x)
                    let n3 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(4416, n3)
                    p := mul(p, n3)
                    x := mulmod(x, omega, prime)

                    mstore(4288, mul(p, x))
                    mstore(4352, x)
                    mstore(4320, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(4320), prime)
                    x := mulmod(x, omega, prime)

                    mstore(4192, mul(p, x))
                    mstore(4256, x)
                    let n1 := add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))
                    mstore(4224, n1)
                    p := mul(p, n1)
                    x := mulmod(x, omega, prime)

                    mstore(4096, mul(p, x))
                    mstore(4160, x)
                    mstore(4128, add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime)))
                    p := mulmod(p, mload(4128), prime)
                    x := mulmod(x, omega, prime)

                    i := sub(i, 1536)
                    mcopy(i, 4096, 1536)
                }
                acc := p
            }
            product := batch(step, rows, add(rows, mul(96, count)), poly, r)
        }
        w.product = product;
    }

    // Head, FRI payload, padding or final check. The first row goes to the
    // fixed head scratch at 8384, the FRI rows to 4096 with a stride of
    // 128. Keep these moment vectors unpacked for the subsequent scalar
    // and quartic products.
    function expand(Window memory w, uint256 count) private pure {
        uint256 product = w.product;
        uint256 slot = w.slot;
        uint256[768] memory rows = w.moments;
        uint256[512] memory totals = w.totals;
        assembly ("memory-safe") {
            let prime := P
            let i := add(rows, mul(96, slot))
            let q := add(totals, shl(6, slot))
            {
                let x := mload(add(i, 64))
                let a := mulmod(product, mload(i), prime)
                product := mulmod(product, mload(add(i, 32)), prime)
                let b := mulmod(a, x, prime)
                let c := mulmod(b, x, prime)
                let d := mulmod(c, x, prime)
                mstore(8384, a)
                mstore(8416, b)
                mstore(8448, c)
                mstore(8480, d)
                mstore(q, add(mload(q), add(a, shl(128, b))))
                let t := add(q, 32)
                mstore(t, add(mload(t), add(c, shl(128, d))))
            }
            if gt(count, 1) {
                mcopy(5120, add(i, 96), 576)
                {
                    let x := mload(5184)
                    let a := mulmod(product, mload(5120), prime)
                    product := mulmod(product, mload(5152), prime)
                    let b := mulmod(a, x, prime)
                    let c := mulmod(b, x, prime)
                    let d := mulmod(c, x, prime)
                    mstore(4096, a)
                    mstore(4128, b)
                    mstore(4160, c)
                    mstore(4192, d)
                    let t := add(q, 64)
                    mstore(t, add(mload(t), add(a, shl(128, b))))
                    mstore(add(t, 32), add(mload(add(t, 32)), add(c, shl(128, d))))
                }
                {
                    let x := mload(5280)
                    let a := mulmod(product, mload(5216), prime)
                    product := mulmod(product, mload(5248), prime)
                    let b := mulmod(a, x, prime)
                    let c := mulmod(b, x, prime)
                    let d := mulmod(c, x, prime)
                    mstore(4224, a)
                    mstore(4256, b)
                    mstore(4288, c)
                    mstore(4320, d)
                    let t := add(q, 128)
                    mstore(t, add(mload(t), add(a, shl(128, b))))
                    mstore(add(t, 32), add(mload(add(t, 32)), add(c, shl(128, d))))
                }
                {
                    let x := mload(5376)
                    let a := mulmod(product, mload(5312), prime)
                    product := mulmod(product, mload(5344), prime)
                    let b := mulmod(a, x, prime)
                    let c := mulmod(b, x, prime)
                    let d := mulmod(c, x, prime)
                    mstore(4352, a)
                    mstore(4384, b)
                    mstore(4416, c)
                    mstore(4448, d)
                    let t := add(q, 192)
                    mstore(t, add(mload(t), add(a, shl(128, b))))
                    mstore(add(t, 32), add(mload(add(t, 32)), add(c, shl(128, d))))
                }
                if gt(count, 4) {
                    {
                        let x := mload(5472)
                        let a := mulmod(product, mload(5408), prime)
                        product := mulmod(product, mload(5440), prime)
                        let b := mulmod(a, x, prime)
                        let c := mulmod(b, x, prime)
                        let d := mulmod(c, x, prime)
                        mstore(4480, a)
                        mstore(4512, b)
                        mstore(4544, c)
                        mstore(4576, d)
                        let t := add(q, 256)
                        mstore(t, add(mload(t), add(a, shl(128, b))))
                        mstore(add(t, 32), add(mload(add(t, 32)), add(c, shl(128, d))))
                    }
                    {
                        let x := mload(5568)
                        let a := mulmod(product, mload(5504), prime)
                        product := mulmod(product, mload(5536), prime)
                        let b := mulmod(a, x, prime)
                        let c := mulmod(b, x, prime)
                        let d := mulmod(c, x, prime)
                        mstore(4608, a)
                        mstore(4640, b)
                        mstore(4672, c)
                        mstore(4704, d)
                        let t := add(q, 320)
                        mstore(t, add(mload(t), add(a, shl(128, b))))
                        mstore(add(t, 32), add(mload(add(t, 32)), add(c, shl(128, d))))
                    }
                    {
                        let x := mload(5664)
                        let a := mulmod(product, mload(5600), prime)
                        product := mulmod(product, mload(5632), prime)
                        let b := mulmod(a, x, prime)
                        let c := mulmod(b, x, prime)
                        let d := mulmod(c, x, prime)
                        mstore(4736, a)
                        mstore(4768, b)
                        mstore(4800, c)
                        mstore(4832, d)
                        let t := add(q, 384)
                        mstore(t, add(mload(t), add(a, shl(128, b))))
                        mstore(add(t, 32), add(mload(add(t, 32)), add(c, shl(128, d))))
                    }
                }
            }
        }
        w.product = product;
    }

    // Add the latest expanded head, scaled, to one column.
    function put(Window memory w, uint256 col, uint256 scalar) private pure {
        uint256[340] memory sums = w.sums;
        assembly ("memory-safe") {
            let q := add(sums, shl(7, col))
            mstore(q, add(mload(q), mul(mload(8384), scalar)))
            mstore(add(q, 32), add(mload(add(q, 32)), mul(mload(8416), scalar)))
            mstore(add(q, 64), add(mload(add(q, 64)), mul(mload(8448), scalar)))
            mstore(add(q, 96), add(mload(add(q, 96)), mul(mload(8480), scalar)))
        }
    }

    // Outer product of the latest expanded head and a packed quartic.
    // Even 16384 products fit in 142 bits before reduction.
    function vector(Window memory w, uint256 col, uint256 v) private pure {
        uint256[340] memory sums = w.sums;
        assembly ("memory-safe") {
            let q := add(sums, shl(7, col))
            let a := mload(8384)
            let b := mload(8416)
            let c := mload(8448)
            let d := mload(8480)
            let k := shr(192, v)
            mstore(add(q, 0), add(mload(add(q, 0)), mul(k, a)))
            mstore(add(q, 32), add(mload(add(q, 32)), mul(k, b)))
            mstore(add(q, 64), add(mload(add(q, 64)), mul(k, c)))
            mstore(add(q, 96), add(mload(add(q, 96)), mul(k, d)))
            k := and(shr(128, v), MASK)
            mstore(add(q, 128), add(mload(add(q, 128)), mul(k, a)))
            mstore(add(q, 160), add(mload(add(q, 160)), mul(k, b)))
            mstore(add(q, 192), add(mload(add(q, 192)), mul(k, c)))
            mstore(add(q, 224), add(mload(add(q, 224)), mul(k, d)))
            k := and(shr(64, v), MASK)
            mstore(add(q, 256), add(mload(add(q, 256)), mul(k, a)))
            mstore(add(q, 288), add(mload(add(q, 288)), mul(k, b)))
            mstore(add(q, 320), add(mload(add(q, 320)), mul(k, c)))
            mstore(add(q, 352), add(mload(add(q, 352)), mul(k, d)))
            k := and(v, MASK)
            mstore(add(q, 384), add(mload(add(q, 384)), mul(k, a)))
            mstore(add(q, 416), add(mload(add(q, 416)), mul(k, b)))
            mstore(add(q, 448), add(mload(add(q, 448)), mul(k, c)))
            mstore(add(q, 480), add(mload(add(q, 480)), mul(k, d)))
        }
    }

    // eta * (x + linear) / (x - z)
    // = eta + eta * (z + linear) * adj(x-z) / N(x-z).
    // Both monic quartics and their four cubic numerators are fixed
    // across the 49 draws. Reuse the basis scratch before setting z2.
    function prepareDeep(Window memory w, uint256[20] memory dst, uint256 z, Fp4Derived calldata d) private pure {
        basis(w, z, F.mul(d.eta, F.add(z, d.linear)));
        for (uint256 i; i < 4; ++i) {
            dst[i] = w.norm[i];
            uint256 v = w.basis[i];
            dst[4 + i] = v >> 192;
            dst[8 + i] = uint64(v >> 128);
            dst[12 + i] = uint64(v >> 64);
            dst[16 + i] = uint64(v);
        }
    }

    function deep(Window memory w, Fp4Derived calldata d) private pure {
        uint256[20] memory f = w.currentPoly;
        uint256[20] memory g = w.shiftedPoly;
        uint256 x = w.x;
        uint256 prefix = w.product;
        uint256 a;
        uint256 b;
        uint256 inv;
        assembly ("memory-safe") {
            function norm(p, t) -> v {
                v := add(
                    mload(p),
                    mulmod(
                        t,
                        add(mload(add(p, 32)), mul(t, add(mload(add(p, 64)), mul(t, add(mload(add(p, 96)), t))))),
                        P
                    )
                )
            }
            a := norm(f, x)
            b := norm(g, x)
            inv := mulmod(mul(a, b), mul(prefix, x), P)
        }
        (, inv) = F.fpInv(inv);
        uint256 r = mulmod(mulmod(inv, a, P), b, P);
        w.inv = mulmod(r, prefix, P);
        w.product = mulmod(r, x, P);
        uint256 eta = d.eta;
        assembly ("memory-safe") {
            function lane(p, t, k, e) -> v {
                let y :=
                    add(
                        mload(p),
                        mul(t, add(mload(add(p, 32)), mul(t, add(mload(add(p, 64)), mul(t, mload(add(p, 96)))))))
                    )
                v := addmod(e, mulmod(y, k, P), P)
            }
            function eval(p, t, k, e) -> v {
                v := shl(192, lane(add(p, 128), t, k, shr(192, e)))
                v := or(v, shl(128, lane(add(p, 256), t, k, and(shr(128, e), MASK))))
                v := or(v, shl(64, lane(add(p, 384), t, k, and(shr(64, e), MASK))))
                v := or(v, lane(add(p, 512), t, k, and(e, MASK)))
            }
            let scale := mulmod(inv, mul(prefix, x), P)
            let ia := mulmod(scale, b, P)
            b := eval(g, x, mulmod(scale, a, P), eta)
            a := eval(f, x, ia, eta)
        }
        record(w, a, b);
        w.bias = F.neg(F.add(F.mul(w.current, a), F.mul(w.shifted, b)));
    }

    function nextPoint(uint256 x, uint256 k) private pure returns (uint256 next) {
        assembly ("memory-safe") {
            let square := mul(x, x)
            next := mulmod(square, square, P)
            if eq(k, 8) { next := mulmod(next, next, P) }
        }
    }

    // Each fold is the inverse DFT of beta^j / (k * base^j). The
    // beta factors are shared by all draws. Evaluate two transforms
    // together in 128-bit lanes. The largest bias is 2^52 P per lane,
    // leaving room for every shifted sum (< 2^51 P) without carries.
    // Each unreduced weight is below 2^117. Products with 64-bit moments
    // summed across at most 196 rounds, three rows and a rotation by
    // seven stay below 2^195. mergePairs reduces before applying the basis.
    // MULMOD ends every compiler CSE block, so address the copied betas
    // with literals rather than offsets from a stack variable.
    function fold(Window memory w, uint256 tree) private pure {
        unchecked {
            uint256 k = tree == 7 && w.m == 16 ? 4 : 8;
            w.depth -= k == 4 ? 2 : 3;
            w.len = k * 4;
            w.lane = (w.draw >> w.depth) & (k - 1);
            uint256 ratio = mulmod(w.inv, w.omega[w.lane * (8 / k)], P);
            w.x = nextPoint(w.x, k);
            w.inv = nextPoint(w.inv, k);
            uint256[128] memory powers = w.betaPowers;
            assembly ("memory-safe") {
                function save(dst, v) {
                    mstore(dst, shr(128, v))
                    mstore(add(dst, 32), and(v, 0xffffffffffffffffffffffffffffffff))
                }
                mcopy(9216, add(powers, shl(10, sub(tree, 4))), 1024)
                mstore(24896, shl(128, mload(9216)))
                mstore(25152, 0)
                let scale := ratio
                mstore(24928, or(shl(128, mulmod(mload(9344), scale, P)), mulmod(mload(9376), scale, P)))
                mstore(25184, or(shl(128, mulmod(mload(9408), scale, P)), mulmod(mload(9440), scale, P)))
                scale := mulmod(scale, ratio, P)
                mstore(24960, or(shl(128, mulmod(mload(9472), scale, P)), mulmod(mload(9504), scale, P)))
                mstore(25216, or(shl(128, mulmod(mload(9536), scale, P)), mulmod(mload(9568), scale, P)))
                scale := mulmod(scale, ratio, P)
                mstore(24992, or(shl(128, mulmod(mload(9600), scale, P)), mulmod(mload(9632), scale, P)))
                mstore(25248, or(shl(128, mulmod(mload(9664), scale, P)), mulmod(mload(9696), scale, P)))
                scale := mulmod(scale, ratio, P)
                mstore(25024, or(shl(128, mulmod(mload(9728), scale, P)), mulmod(mload(9760), scale, P)))
                mstore(25280, or(shl(128, mulmod(mload(9792), scale, P)), mulmod(mload(9824), scale, P)))
                scale := mulmod(scale, ratio, P)
                mstore(25056, or(shl(128, mulmod(mload(9856), scale, P)), mulmod(mload(9888), scale, P)))
                mstore(25312, or(shl(128, mulmod(mload(9920), scale, P)), mulmod(mload(9952), scale, P)))
                scale := mulmod(scale, ratio, P)
                mstore(25088, or(shl(128, mulmod(mload(9984), scale, P)), mulmod(mload(10016), scale, P)))
                mstore(25344, or(shl(128, mulmod(mload(10048), scale, P)), mulmod(mload(10080), scale, P)))
                scale := mulmod(scale, ratio, P)
                mstore(25120, or(shl(128, mulmod(mload(10112), scale, P)), mulmod(mload(10144), scale, P)))
                mstore(25376, or(shl(128, mulmod(mload(10176), scale, P)), mulmod(mload(10208), scale, P)))
                {
                    let a := mload(24896)
                    let b := mload(24928)
                    let c := mload(24960)
                    let d := mload(24992)
                    let e := mload(25024)
                    let f := mload(25056)
                    let g := mload(25088)
                    let h := mload(25120)
                    {
                        let ac := add(add(a, e), add(c, g))
                        let bd := add(add(b, f), add(d, h))
                        save(3072, add(ac, bd))
                        save(3584, sub(add(shl(3, PP), ac), bd))
                    }
                    {
                        let t := sub(add(shl(52, PP), add(a, e)), add(c, g))
                        let l := shl(48, add(b, f))
                        let r := shl(48, add(d, h))
                        save(3328, sub(add(t, r), l))
                        save(3840, sub(add(t, l), r))
                    }
                    if eq(k, 8) {
                        let u := sub(add(shl(52, PP), a), e)
                        let v := shl(48, sub(add(PP, c), g))
                        let y := sub(add(PP, b), f)
                        let z := sub(add(PP, d), h)
                        let x := add(mul(0xffffffff00, y), shl(24, z))
                        let t := add(shl(24, y), mul(0xffffffff00, z))
                        save(3200, add(sub(u, v), x))
                        save(3712, sub(sub(u, v), x))
                        save(3456, add(add(u, v), t))
                        save(3968, sub(add(u, v), t))
                    }
                }
                {
                    let a := mload(25152)
                    let b := mload(25184)
                    let c := mload(25216)
                    let d := mload(25248)
                    let e := mload(25280)
                    let f := mload(25312)
                    let g := mload(25344)
                    let h := mload(25376)
                    {
                        let ac := add(add(a, e), add(c, g))
                        let bd := add(add(b, f), add(d, h))
                        save(3136, add(ac, bd))
                        save(3648, sub(add(shl(3, PP), ac), bd))
                    }
                    {
                        let t := sub(add(shl(52, PP), add(a, e)), add(c, g))
                        let l := shl(48, add(b, f))
                        let r := shl(48, add(d, h))
                        save(3392, sub(add(t, r), l))
                        save(3904, sub(add(t, l), r))
                    }
                    if eq(k, 8) {
                        let u := sub(add(shl(52, PP), a), e)
                        let v := shl(48, sub(add(PP, c), g))
                        let y := sub(add(PP, b), f)
                        let z := sub(add(PP, d), h)
                        let x := add(mul(0xffffffff00, y), shl(24, z))
                        let t := add(shl(24, y), mul(0xffffffff00, z))
                        save(3264, add(sub(u, v), x))
                        save(3776, sub(sub(u, v), x))
                        save(3520, add(add(u, v), t))
                        save(4032, sub(add(u, v), t))
                    }
                }
                if eq(k, 4) {
                    mcopy(3200, 3328, 128)
                    mcopy(3328, 3584, 128)
                    mcopy(3456, 3840, 128)
                }
            }
        }
    }

    function opening(Window memory w, uint256 tree) private pure {
        unchecked {
            uint256 depth = tree == 1 ? 20 : w.depth;
            uint256 mask = (uint256(1) << depth) - 1;
            uint256 id = w.draw & mask;
            if (tree < 4) {
                id = ((id >> 6) | (id << (depth - 6))) & mask;
                w.len = tree == 0 ? 193 : tree == 1 ? 59 : tree == 2 ? 28 : 36;
            }
            expand(w, tree < 4 ? 1 : 2 + w.len / 6);
            if (tree == 0) vector(w, 29, w.bias);
            if (tree != 1) put(w, 17, id);
            ++w.slot;
            if (tree < 4) collect(w, tree);
            else fri(w);
            path(w, depth, id);
            w.slot += depth;
        }
    }

    // PATH includes every slot, FEED excludes the first, and SIDE
    // selects a subset by the bits of the (possibly rotated) index.
    // Spread index bits into bytes 0x80/0xc0, selecting the path
    // bucket with BYTE. Multiplication by 1 + x*2^96 yields (v, vx)
    // and (z, zx) for z = vx^2 mod P with the upper product unreduced.
    // Fewer than 2^14 terms fit in 78 low bits and 142 high bits.
    // The reverse product starts reduced and consumes at most two
    // raw norms (<2P) between MULMODs, hence remains below 2^194.
    // Depth thresholds increase, so nest them: a short path takes one
    // failed branch rather than testing every remaining threshold.
    function path(Window memory w, uint256 depth, uint256 id) private pure {
        uint256 product = w.product;
        uint256 slot = w.slot;
        uint256[768] memory rows = w.moments;
        assembly ("memory-safe") {
            function run(n, bits, inv) -> acc {
                acc := inv
                let prime := P
                {
                    let p := byte(31, bits)
                    let v := mulmod(acc, mload(4096), prime)
                    acc := mul(acc, mload(4128))
                    let x := mload(4160)
                    let pair := add(1, shl(96, x))
                    let lo := mul(v, pair)
                    let hi := mul(mulmod(v, mul(x, x), prime), pair)
                    mstore(8320, add(mload(8320), lo))
                    mstore(8352, add(mload(8352), hi))

                    mstore(p, add(mload(p), lo))
                    mstore(add(p, 32), add(mload(add(p, 32)), hi))
                }
                {
                    let p := byte(30, bits)
                    let v := mulmod(acc, mload(4192), prime)
                    acc := mul(acc, mload(4224))
                    let x := mload(4256)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(29, bits)
                    let v := mulmod(acc, mload(4288), prime)
                    acc := mulmod(acc, mload(4320), prime)
                    let x := mload(4352)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(28, bits)
                    let v := mulmod(acc, mload(4384), prime)
                    acc := mul(acc, mload(4416))
                    let x := mload(4448)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(27, bits)
                    let v := mulmod(acc, mload(4480), prime)
                    acc := mul(acc, mload(4512))
                    let x := mload(4544)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(26, bits)
                    let v := mulmod(acc, mload(4576), prime)
                    acc := mulmod(acc, mload(4608), prime)
                    let x := mload(4640)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(25, bits)
                    let v := mulmod(acc, mload(4672), prime)
                    acc := mul(acc, mload(4704))
                    let x := mload(4736)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(24, bits)
                    let v := mulmod(acc, mload(4768), prime)
                    acc := mul(acc, mload(4800))
                    let x := mload(4832)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(23, bits)
                    let v := mulmod(acc, mload(4864), prime)
                    acc := mulmod(acc, mload(4896), prime)
                    let x := mload(4928)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(22, bits)
                    let v := mulmod(acc, mload(4960), prime)
                    acc := mul(acc, mload(4992))
                    let x := mload(5024)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(21, bits)
                    let v := mulmod(acc, mload(5056), prime)
                    acc := mul(acc, mload(5088))
                    let x := mload(5120)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(20, bits)
                    let v := mulmod(acc, mload(5152), prime)
                    acc := mulmod(acc, mload(5184), prime)
                    let x := mload(5216)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                {
                    let p := byte(19, bits)
                    let v := mulmod(acc, mload(5248), prime)
                    acc := mul(acc, mload(5280))
                    let x := mload(5312)
                    let pair := add(1, shl(96, x))
                    mstore(p, add(mload(p), mul(v, pair)))
                    let q := add(p, 32)
                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                }
                if gt(n, 13) {
                    {
                        let p := byte(18, bits)
                        let v := mulmod(acc, mload(5344), prime)
                        acc := mul(acc, mload(5376))
                        let x := mload(5408)
                        let pair := add(1, shl(96, x))
                        mstore(p, add(mload(p), mul(v, pair)))
                        let q := add(p, 32)
                        mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                    }
                    {
                        let p := byte(17, bits)
                        let v := mulmod(acc, mload(5440), prime)
                        acc := mulmod(acc, mload(5472), prime)
                        let x := mload(5504)
                        let pair := add(1, shl(96, x))
                        mstore(p, add(mload(p), mul(v, pair)))
                        let q := add(p, 32)
                        mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                    }
                    if gt(n, 15) {
                        {
                            let p := byte(16, bits)
                            let v := mulmod(acc, mload(5536), prime)
                            acc := mul(acc, mload(5568))
                            let x := mload(5600)
                            let pair := add(1, shl(96, x))
                            mstore(p, add(mload(p), mul(v, pair)))
                            let q := add(p, 32)
                            mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                        }
                        if gt(n, 16) {
                            {
                                let p := byte(15, bits)
                                let v := mulmod(acc, mload(5632), prime)
                                acc := mul(acc, mload(5664))
                                let x := mload(5696)
                                let pair := add(1, shl(96, x))
                                mstore(p, add(mload(p), mul(v, pair)))
                                let q := add(p, 32)
                                mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                            }
                            {
                                let p := byte(14, bits)
                                let v := mulmod(acc, mload(5728), prime)
                                acc := mulmod(acc, mload(5760), prime)
                                let x := mload(5792)
                                let pair := add(1, shl(96, x))
                                mstore(p, add(mload(p), mul(v, pair)))
                                let q := add(p, 32)
                                mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                            }
                            if gt(n, 18) {
                                {
                                    let p := byte(13, bits)
                                    let v := mulmod(acc, mload(5824), prime)
                                    acc := mul(acc, mload(5856))
                                    let x := mload(5888)
                                    let pair := add(1, shl(96, x))
                                    mstore(p, add(mload(p), mul(v, pair)))
                                    let q := add(p, 32)
                                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                                }
                                if gt(n, 19) {
                                    {
                                        let p := byte(12, bits)
                                        let v := mulmod(acc, mload(5920), prime)
                                        acc := mul(acc, mload(5952))
                                        let x := mload(5984)
                                        let pair := add(1, shl(96, x))
                                        mstore(p, add(mload(p), mul(v, pair)))
                                        let q := add(p, 32)
                                        mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                                    }
                                    if gt(n, 20) {
                                        {
                                            let p := byte(11, bits)
                                            let v := mulmod(acc, mload(6016), prime)
                                            acc := mulmod(acc, mload(6048), prime)
                                            let x := mload(6080)
                                            let pair := add(1, shl(96, x))
                                            mstore(p, add(mload(p), mul(v, pair)))
                                            let q := add(p, 32)
                                            mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                                        }
                                        if gt(n, 21) {
                                            {
                                                let p := byte(10, bits)
                                                let v := mulmod(acc, mload(6112), prime)
                                                acc := mul(acc, mload(6144))
                                                let x := mload(6176)
                                                let pair := add(1, shl(96, x))
                                                mstore(p, add(mload(p), mul(v, pair)))
                                                let q := add(p, 32)
                                                mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                                            }
                                            if gt(n, 22) {
                                                {
                                                    let p := byte(9, bits)
                                                    let v := mulmod(acc, mload(6208), prime)
                                                    acc := mul(acc, mload(6240))
                                                    let x := mload(6272)
                                                    let pair := add(1, shl(96, x))
                                                    mstore(p, add(mload(p), mul(v, pair)))
                                                    let q := add(p, 32)
                                                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                                                }
                                                {
                                                    let p := byte(8, bits)
                                                    let v := mulmod(acc, mload(6304), prime)
                                                    acc := mulmod(acc, mload(6336), prime)
                                                    let x := mload(6368)
                                                    let pair := add(1, shl(96, x))
                                                    mstore(p, add(mload(p), mul(v, pair)))
                                                    let q := add(p, 32)
                                                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                                                }
                                                if gt(n, 24) {
                                                    let p := byte(7, bits)
                                                    let v := mulmod(acc, mload(6400), prime)
                                                    acc := mul(acc, mload(6432))
                                                    let x := mload(6464)
                                                    let pair := add(1, shl(96, x))
                                                    mstore(p, add(mload(p), mul(v, pair)))
                                                    let q := add(p, 32)
                                                    mstore(q, add(mload(q), mul(mulmod(v, mul(x, x), prime), pair)))
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            mcopy(4096, add(rows, mul(96, slot)), mul(96, depth))
            id := and(or(id, shl(112, id)), 0x1ff0000000000000000000000000000ffff)
            id := and(or(id, shl(56, id)), 0x100000000000000ff00000000000000ff00000000000000ff)
            id := and(or(id, shl(28, id)), 0x10000000f0000000f0000000f0000000f0000000f0000000f)
            id := and(or(id, shl(14, id)), 0x1000300030003000300030003000300030003000300030003)
            id := and(or(id, shl(7, id)), 0x1010101010101010101010101010101010101010101010101)
            product := run(depth, or(shl(6, id), 0x80808080808080808080808080808080808080808080808080), product)
        }
        w.product = product;
    }

    // Split four limbs into five scalars below 2^58. k concatenates
    // the high seven bits of each limb. Its four shifts recover those
    // bits in place. Bits above 64 fold back via 2^64 = 2^32 - 1.
    // For shift s the trailing bits are at most 2^57 - 2^s.
    // The folded part is below 2^(s-4), so a 2^57 bias suffices.
    function record(Window memory w, uint256 current, uint256 shifted) private pure {
        uint256 index = w.index;
        assembly ("memory-safe") {
            function low(limb, t) -> u {
                u := sub(add(limb, shl(57, 1)), add(and(t, MASK), mul(shr(64, t), 0xffffffff)))
            }
            function split(dest, v) {
                let a := shr(192, v)
                let b := and(shr(128, v), MASK)
                let c := and(shr(64, v), MASK)
                let d := and(v, MASK)
                let k := or(or(shl(21, shr(57, a)), shl(14, shr(57, b))), or(shl(7, shr(57, c)), shr(57, d)))
                mstore(dest, low(a, shl(36, k)))
                mstore(add(dest, 32), low(b, shl(43, k)))
                mstore(add(dest, 64), low(c, shl(50, k)))
                mstore(add(dest, 96), low(d, shl(57, k)))
                mstore(add(dest, 128), k)
            }
            let p := add(22656, mul(index, 320))
            split(p, current)
            split(add(p, 160), shifted)
        }
    }

    // Seven draws per block, 55 payload slots per draw and two pairs
    // of moments per slot (3520 bytes). Reuse seven sample words
    // across all five scalar products. The shifted block visits only
    // NEXT slots, in the same increasing order used by decodeMatrices.
    // 49 * 2^64 * 2^58 < 2^128, so neither lane can overflow.
    // Both moment pairs are inlined. The payload runs of trees 0..3 have
    // 33, 10, 5 and 6 slots, separated by the skipped path rows, so the
    // totals pointer needs adjusting only between runs.
    // forgefmt: disable-start
    function combine(Window memory w) private pure {
        // 64 * (depth + 1): the path and the next tree's head.
        uint256 gap = w.m == 4 ? 1472 : w.m == 16 ? 1600 : 1664;
        uint256[770] memory rows = w.samples;
        uint256[710] memory matrices = w.matrices;
        uint256[512] memory t = w.totals;
        assembly ("memory-safe") {
            t := add(t, 64)
            for { let k := 0 } lt(k, 64) { k := add(k, 16) } {
                let end := add(rows, and(shr(k, 0x0180014002800840), 0xffff))
                for {} lt(rows, end) { rows := add(rows, 64) } {
                    {
                        let a0 := mload(rows)
                        let a1 := mload(add(rows, 3520))
                        let a2 := mload(add(rows, 7040))
                        let a3 := mload(add(rows, 10560))
                        let a4 := mload(add(rows, 14080))
                        let a5 := mload(add(rows, 17600))
                        let a6 := mload(add(rows, 21120))
                        mstore(t, add(mload(t), add(a0, add(a1, add(a2, add(a3, add(a4, add(a5, a6))))))))
                        mstore(matrices, add(mload(matrices),
                            add(mul(a0, mload(22656)), add(mul(a1, mload(22976)), add(mul(a2, mload(23296)), add(mul(a3, mload(23616)),
                            add(mul(a4, mload(23936)), add(mul(a5, mload(24256)), mul(a6, mload(24576))))))))))
                        mstore(add(matrices, 64), add(mload(add(matrices, 64)),
                            add(mul(a0, mload(22688)), add(mul(a1, mload(23008)), add(mul(a2, mload(23328)), add(mul(a3, mload(23648)),
                            add(mul(a4, mload(23968)), add(mul(a5, mload(24288)), mul(a6, mload(24608))))))))))
                        mstore(add(matrices, 128), add(mload(add(matrices, 128)),
                            add(mul(a0, mload(22720)), add(mul(a1, mload(23040)), add(mul(a2, mload(23360)), add(mul(a3, mload(23680)),
                            add(mul(a4, mload(24000)), add(mul(a5, mload(24320)), mul(a6, mload(24640))))))))))
                        mstore(add(matrices, 192), add(mload(add(matrices, 192)),
                            add(mul(a0, mload(22752)), add(mul(a1, mload(23072)), add(mul(a2, mload(23392)), add(mul(a3, mload(23712)),
                            add(mul(a4, mload(24032)), add(mul(a5, mload(24352)), mul(a6, mload(24672))))))))))
                        mstore(add(matrices, 256), add(mload(add(matrices, 256)),
                            add(mul(a0, mload(22784)), add(mul(a1, mload(23104)), add(mul(a2, mload(23424)), add(mul(a3, mload(23744)),
                            add(mul(a4, mload(24064)), add(mul(a5, mload(24384)), mul(a6, mload(24704))))))))))
                    }
                    {
                        let a0 := mload(add(rows, 32))
                        let a1 := mload(add(rows, 3552))
                        let a2 := mload(add(rows, 7072))
                        let a3 := mload(add(rows, 10592))
                        let a4 := mload(add(rows, 14112))
                        let a5 := mload(add(rows, 17632))
                        let a6 := mload(add(rows, 21152))
                        mstore(add(t, 32), add(mload(add(t, 32)),
                            add(a0, add(a1, add(a2, add(a3, add(a4, add(a5, a6))))))))
                        mstore(add(matrices, 32), add(mload(add(matrices, 32)),
                            add(mul(a0, mload(22656)), add(mul(a1, mload(22976)), add(mul(a2, mload(23296)), add(mul(a3, mload(23616)),
                            add(mul(a4, mload(23936)), add(mul(a5, mload(24256)), mul(a6, mload(24576))))))))))
                        mstore(add(matrices, 96), add(mload(add(matrices, 96)),
                            add(mul(a0, mload(22688)), add(mul(a1, mload(23008)), add(mul(a2, mload(23328)), add(mul(a3, mload(23648)),
                            add(mul(a4, mload(23968)), add(mul(a5, mload(24288)), mul(a6, mload(24608))))))))))
                        mstore(add(matrices, 160), add(mload(add(matrices, 160)),
                            add(mul(a0, mload(22720)), add(mul(a1, mload(23040)), add(mul(a2, mload(23360)), add(mul(a3, mload(23680)),
                            add(mul(a4, mload(24000)), add(mul(a5, mload(24320)), mul(a6, mload(24640))))))))))
                        mstore(add(matrices, 224), add(mload(add(matrices, 224)),
                            add(mul(a0, mload(22752)), add(mul(a1, mload(23072)), add(mul(a2, mload(23392)), add(mul(a3, mload(23712)),
                            add(mul(a4, mload(24032)), add(mul(a5, mload(24352)), mul(a6, mload(24672))))))))))
                        mstore(add(matrices, 288), add(mload(add(matrices, 288)),
                            add(mul(a0, mload(22784)), add(mul(a1, mload(23104)), add(mul(a2, mload(23424)), add(mul(a3, mload(23744)),
                            add(mul(a4, mload(24064)), add(mul(a5, mload(24384)), mul(a6, mload(24704))))))))))
                    }
                    t := add(t, 64)
                    matrices := add(matrices, 320)
                }
                t := add(t, gap)
                // Tree 1 always has 20 path rows.
                if eq(k, 16) { t := add(t, sub(1344, gap)) }
            }
            // Slot 54 has no sample products. Keep its matrix position and
            // the live total already accumulated by expand.
            rows := sub(rows, 3456)
            matrices := add(matrices, 320)
        }
        uint256 mask = w.shiftedSlots;
        assembly ("memory-safe") {
            for {} mask { mask := shr(8, mask) } {
                let p := add(rows, shl(6, sub(and(mask, 255), 1)))
                {
                    let a0 := mload(p)
                    let a1 := mload(add(p, 3520))
                    let a2 := mload(add(p, 7040))
                    let a3 := mload(add(p, 10560))
                    let a4 := mload(add(p, 14080))
                    let a5 := mload(add(p, 17600))
                    let a6 := mload(add(p, 21120))
                    mstore(matrices, add(mload(matrices),
                        add(mul(a0, mload(22816)), add(mul(a1, mload(23136)), add(mul(a2, mload(23456)), add(mul(a3, mload(23776)),
                        add(mul(a4, mload(24096)), add(mul(a5, mload(24416)), mul(a6, mload(24736))))))))))
                    mstore(add(matrices, 64), add(mload(add(matrices, 64)),
                        add(mul(a0, mload(22848)), add(mul(a1, mload(23168)), add(mul(a2, mload(23488)), add(mul(a3, mload(23808)),
                        add(mul(a4, mload(24128)), add(mul(a5, mload(24448)), mul(a6, mload(24768))))))))))
                    mstore(add(matrices, 128), add(mload(add(matrices, 128)),
                        add(mul(a0, mload(22880)), add(mul(a1, mload(23200)), add(mul(a2, mload(23520)), add(mul(a3, mload(23840)),
                        add(mul(a4, mload(24160)), add(mul(a5, mload(24480)), mul(a6, mload(24800))))))))))
                    mstore(add(matrices, 192), add(mload(add(matrices, 192)),
                        add(mul(a0, mload(22912)), add(mul(a1, mload(23232)), add(mul(a2, mload(23552)), add(mul(a3, mload(23872)),
                        add(mul(a4, mload(24192)), add(mul(a5, mload(24512)), mul(a6, mload(24832))))))))))
                    mstore(add(matrices, 256), add(mload(add(matrices, 256)),
                        add(mul(a0, mload(22944)), add(mul(a1, mload(23264)), add(mul(a2, mload(23584)), add(mul(a3, mload(23904)),
                        add(mul(a4, mload(24224)), add(mul(a5, mload(24544)), mul(a6, mload(24864))))))))))
                }
                {
                    let a0 := mload(add(p, 32))
                    let a1 := mload(add(p, 3552))
                    let a2 := mload(add(p, 7072))
                    let a3 := mload(add(p, 10592))
                    let a4 := mload(add(p, 14112))
                    let a5 := mload(add(p, 17632))
                    let a6 := mload(add(p, 21152))
                    mstore(add(matrices, 32), add(mload(add(matrices, 32)),
                        add(mul(a0, mload(22816)), add(mul(a1, mload(23136)), add(mul(a2, mload(23456)), add(mul(a3, mload(23776)),
                        add(mul(a4, mload(24096)), add(mul(a5, mload(24416)), mul(a6, mload(24736))))))))))
                    mstore(add(matrices, 96), add(mload(add(matrices, 96)),
                        add(mul(a0, mload(22848)), add(mul(a1, mload(23168)), add(mul(a2, mload(23488)), add(mul(a3, mload(23808)),
                        add(mul(a4, mload(24128)), add(mul(a5, mload(24448)), mul(a6, mload(24768))))))))))
                    mstore(add(matrices, 160), add(mload(add(matrices, 160)),
                        add(mul(a0, mload(22880)), add(mul(a1, mload(23200)), add(mul(a2, mload(23520)), add(mul(a3, mload(23840)),
                        add(mul(a4, mload(24160)), add(mul(a5, mload(24480)), mul(a6, mload(24800))))))))))
                    mstore(add(matrices, 224), add(mload(add(matrices, 224)),
                        add(mul(a0, mload(22912)), add(mul(a1, mload(23232)), add(mul(a2, mload(23552)), add(mul(a3, mload(23872)),
                        add(mul(a4, mload(24192)), add(mul(a5, mload(24512)), mul(a6, mload(24832))))))))))
                    mstore(add(matrices, 288), add(mload(add(matrices, 288)),
                        add(mul(a0, mload(22944)), add(mul(a1, mload(23264)), add(mul(a2, mload(23584)), add(mul(a3, mload(23904)),
                        add(mul(a4, mload(24224)), add(mul(a5, mload(24544)), mul(a6, mload(24864))))))))))
                }
                matrices := add(matrices, 320)
            }
        }
    }

    // forgefmt: disable-end

    // Trees 0..3 have exactly 33, 10, 5 and 6 payload rows. Copy the
    // interpolation rows to fixed scratch, write both moment pairs there
    // and move them to samples in one copy.
    // Reduce every third reverse product and at each possible endpoint.
    function collect(Window memory w, uint256 tree) private pure {
        uint256 q = tree == 0 ? 0 : tree == 1 ? 33 : tree == 2 ? 43 : 48;
        uint256 len = w.len;
        uint256 product = w.product;
        uint256[770] memory samples = w.samples;
        uint256[768] memory rows = w.moments;
        uint256 index = w.index;
        uint256 slot = w.slot;
        assembly ("memory-safe") {
            let prime := P
            let n := div(add(len, 5), 6)
            mcopy(4096, add(rows, mul(96, slot)), mul(96, n))
            {
                let v := mulmod(product, mload(4096), prime)
                product := mul(product, mload(4128))
                let x := mload(4160)
                let u := mulmod(v, x, prime)
                mstore(9216, add(v, shl(128, u)))
                let z := mulmod(u, x, prime)
                mstore(9248, add(z, shl(128, mulmod(z, x, prime))))
            }
            {
                let v := mulmod(product, mload(4192), prime)
                product := mul(product, mload(4224))
                let x := mload(4256)
                let u := mulmod(v, x, prime)
                mstore(9280, add(v, shl(128, u)))
                let z := mulmod(u, x, prime)
                mstore(9312, add(z, shl(128, mulmod(z, x, prime))))
            }
            {
                let v := mulmod(product, mload(4288), prime)
                product := mulmod(product, mload(4320), prime)
                let x := mload(4352)
                let u := mulmod(v, x, prime)
                mstore(9344, add(v, shl(128, u)))
                let z := mulmod(u, x, prime)
                mstore(9376, add(z, shl(128, mulmod(z, x, prime))))
            }
            {
                let v := mulmod(product, mload(4384), prime)
                product := mul(product, mload(4416))
                let x := mload(4448)
                let u := mulmod(v, x, prime)
                mstore(9408, add(v, shl(128, u)))
                let z := mulmod(u, x, prime)
                mstore(9440, add(z, shl(128, mulmod(z, x, prime))))
            }
            {
                let v := mulmod(product, mload(4480), prime)
                product := mulmod(product, mload(4512), prime)
                let x := mload(4544)
                let u := mulmod(v, x, prime)
                mstore(9472, add(v, shl(128, u)))
                let z := mulmod(u, x, prime)
                mstore(9504, add(z, shl(128, mulmod(z, x, prime))))
            }
            if gt(n, 5) {
                {
                    let v := mulmod(product, mload(4576), prime)
                    product := mulmod(product, mload(4608), prime)
                    let x := mload(4640)
                    let u := mulmod(v, x, prime)
                    mstore(9536, add(v, shl(128, u)))
                    let z := mulmod(u, x, prime)
                    mstore(9568, add(z, shl(128, mulmod(z, x, prime))))
                }
                if gt(n, 6) {
                    {
                        let v := mulmod(product, mload(4672), prime)
                        product := mul(product, mload(4704))
                        let x := mload(4736)
                        let u := mulmod(v, x, prime)
                        mstore(9600, add(v, shl(128, u)))
                        let z := mulmod(u, x, prime)
                        mstore(9632, add(z, shl(128, mulmod(z, x, prime))))
                    }
                    {
                        let v := mulmod(product, mload(4768), prime)
                        product := mul(product, mload(4800))
                        let x := mload(4832)
                        let u := mulmod(v, x, prime)
                        mstore(9664, add(v, shl(128, u)))
                        let z := mulmod(u, x, prime)
                        mstore(9696, add(z, shl(128, mulmod(z, x, prime))))
                    }
                    {
                        let v := mulmod(product, mload(4864), prime)
                        product := mulmod(product, mload(4896), prime)
                        let x := mload(4928)
                        let u := mulmod(v, x, prime)
                        mstore(9728, add(v, shl(128, u)))
                        let z := mulmod(u, x, prime)
                        mstore(9760, add(z, shl(128, mulmod(z, x, prime))))
                    }
                    {
                        let v := mulmod(product, mload(4960), prime)
                        product := mulmod(product, mload(4992), prime)
                        let x := mload(5024)
                        let u := mulmod(v, x, prime)
                        mstore(9792, add(v, shl(128, u)))
                        let z := mulmod(u, x, prime)
                        mstore(9824, add(z, shl(128, mulmod(z, x, prime))))
                    }
                    if gt(n, 10) {
                        {
                            let v := mulmod(product, mload(5056), prime)
                            product := mul(product, mload(5088))
                            let x := mload(5120)
                            let u := mulmod(v, x, prime)
                            mstore(9856, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(9888, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(5152), prime)
                            product := mulmod(product, mload(5184), prime)
                            let x := mload(5216)
                            let u := mulmod(v, x, prime)
                            mstore(9920, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(9952, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(5248), prime)
                            product := mul(product, mload(5280))
                            let x := mload(5312)
                            let u := mulmod(v, x, prime)
                            mstore(9984, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10016, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(5344), prime)
                            product := mul(product, mload(5376))
                            let x := mload(5408)
                            let u := mulmod(v, x, prime)
                            mstore(10048, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10080, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(5440), prime)
                            product := mulmod(product, mload(5472), prime)
                            let x := mload(5504)
                            let u := mulmod(v, x, prime)
                            mstore(10112, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10144, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(5536), prime)
                            product := mul(product, mload(5568))
                            let x := mload(5600)
                            let u := mulmod(v, x, prime)
                            mstore(10176, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10208, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(5632), prime)
                            product := mul(product, mload(5664))
                            let x := mload(5696)
                            let u := mulmod(v, x, prime)
                            mstore(10240, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10272, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(5728), prime)
                            product := mulmod(product, mload(5760), prime)
                            let x := mload(5792)
                            let u := mulmod(v, x, prime)
                            mstore(10304, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10336, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(5824), prime)
                            product := mul(product, mload(5856))
                            let x := mload(5888)
                            let u := mulmod(v, x, prime)
                            mstore(10368, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10400, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(5920), prime)
                            product := mul(product, mload(5952))
                            let x := mload(5984)
                            let u := mulmod(v, x, prime)
                            mstore(10432, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10464, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6016), prime)
                            product := mulmod(product, mload(6048), prime)
                            let x := mload(6080)
                            let u := mulmod(v, x, prime)
                            mstore(10496, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10528, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6112), prime)
                            product := mul(product, mload(6144))
                            let x := mload(6176)
                            let u := mulmod(v, x, prime)
                            mstore(10560, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10592, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6208), prime)
                            product := mul(product, mload(6240))
                            let x := mload(6272)
                            let u := mulmod(v, x, prime)
                            mstore(10624, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10656, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6304), prime)
                            product := mulmod(product, mload(6336), prime)
                            let x := mload(6368)
                            let u := mulmod(v, x, prime)
                            mstore(10688, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10720, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6400), prime)
                            product := mul(product, mload(6432))
                            let x := mload(6464)
                            let u := mulmod(v, x, prime)
                            mstore(10752, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10784, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6496), prime)
                            product := mul(product, mload(6528))
                            let x := mload(6560)
                            let u := mulmod(v, x, prime)
                            mstore(10816, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10848, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6592), prime)
                            product := mulmod(product, mload(6624), prime)
                            let x := mload(6656)
                            let u := mulmod(v, x, prime)
                            mstore(10880, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10912, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6688), prime)
                            product := mul(product, mload(6720))
                            let x := mload(6752)
                            let u := mulmod(v, x, prime)
                            mstore(10944, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(10976, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6784), prime)
                            product := mul(product, mload(6816))
                            let x := mload(6848)
                            let u := mulmod(v, x, prime)
                            mstore(11008, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(11040, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6880), prime)
                            product := mulmod(product, mload(6912), prime)
                            let x := mload(6944)
                            let u := mulmod(v, x, prime)
                            mstore(11072, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(11104, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(6976), prime)
                            product := mul(product, mload(7008))
                            let x := mload(7040)
                            let u := mulmod(v, x, prime)
                            mstore(11136, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(11168, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(7072), prime)
                            product := mul(product, mload(7104))
                            let x := mload(7136)
                            let u := mulmod(v, x, prime)
                            mstore(11200, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(11232, add(z, shl(128, mulmod(z, x, prime))))
                        }
                        {
                            let v := mulmod(product, mload(7168), prime)
                            product := mulmod(product, mload(7200), prime)
                            let x := mload(7232)
                            let u := mulmod(v, x, prime)
                            mstore(11264, add(v, shl(128, u)))
                            let z := mulmod(u, x, prime)
                            mstore(11296, add(z, shl(128, mulmod(z, x, prime))))
                        }
                    }
                }
            }
            mcopy(add(samples, add(mul(index, 3520), shl(6, q))), 9216, shl(6, n))
        }
        w.product = product;
        unchecked {
            w.slot += (len + 5) / 6;
            if (tree == 3) {
                expand(w, 1);
                ++w.slot;
            }
        }
    }

    function fri(Window memory w) private pure {
        unchecked {
            uint256 slot = w.slot;
            uint256 start = 4 * w.lane;
            uint256 len = w.len;
            assembly ("memory-safe") {
                let p := 4096
                let dst := add(mload(add(w, 32)), 4736)
                // A selected pair fits in one row. The second pair
                // starts in the following row for lanes 1, 4 and 7.
                function select(row, col) {
                    mstore(add(col, 0), add(mload(add(col, 0)), mload(add(row, 0))))
                    mstore(add(col, 32), add(mload(add(col, 32)), mload(add(row, 32))))
                    mstore(add(col, 64), add(mload(add(col, 64)), mload(add(row, 64))))
                    mstore(add(col, 96), add(mload(add(col, 96)), mload(add(row, 96))))
                }
                let base := add(dst, 3072)
                select(add(p, shl(7, div(start, 6))), add(base, shl(9, mod(start, 6))))
                start := add(start, 2)
                select(add(p, shl(7, div(start, 6))), add(add(base, 256), shl(9, mod(start, 6))))

                // Each residue class of quartics touches alternating rows.
                // Keep one moment from each row on the stack, reuse it
                // for all four limbs and defer the rotation until merge.
                if eq(len, 16) { calldatacopy(3584, calldatasize(), 512) }
                {
                    let a := mload(4096)
                    let b := mload(4352)
                    let c := mload(4608)
                    mstore(
                        20608,
                        add(add(add(mload(20608), mul(a, mload(3072))), mul(b, mload(3456))), mul(c, mload(3840)))
                    )
                    mstore(
                        20736,
                        add(add(add(mload(20736), mul(a, mload(3104))), mul(b, mload(3488))), mul(c, mload(3872)))
                    )
                    mstore(
                        20864,
                        add(add(add(mload(20864), mul(a, mload(3136))), mul(b, mload(3520))), mul(c, mload(3904)))
                    )
                    mstore(
                        20992,
                        add(add(add(mload(20992), mul(a, mload(3168))), mul(b, mload(3552))), mul(c, mload(3936)))
                    )
                    mstore(
                        22144,
                        add(add(add(mload(22144), mul(a, mload(3200))), mul(b, mload(3584))), mul(c, mload(3968)))
                    )
                    mstore(
                        22272,
                        add(add(add(mload(22272), mul(a, mload(3232))), mul(b, mload(3616))), mul(c, mload(4000)))
                    )
                    mstore(
                        22400,
                        add(add(add(mload(22400), mul(a, mload(3264))), mul(b, mload(3648))), mul(c, mload(4032)))
                    )
                    mstore(
                        22528,
                        add(add(add(mload(22528), mul(a, mload(3296))), mul(b, mload(3680))), mul(c, mload(4064)))
                    )
                }
                {
                    let a := mload(4224)
                    let b := mload(4480)
                    let c := mload(4736)
                    mstore(21120, add(add(mload(21120), mul(a, mload(3328))), mul(b, mload(3712))))
                    mstore(21248, add(add(mload(21248), mul(a, mload(3360))), mul(b, mload(3744))))
                    mstore(21376, add(add(mload(21376), mul(a, mload(3392))), mul(b, mload(3776))))
                    mstore(21504, add(add(mload(21504), mul(a, mload(3424))), mul(b, mload(3808))))
                    mstore(
                        21632,
                        add(add(add(mload(21632), mul(a, mload(3200))), mul(b, mload(3584))), mul(c, mload(3968)))
                    )
                    mstore(
                        21760,
                        add(add(add(mload(21760), mul(a, mload(3232))), mul(b, mload(3616))), mul(c, mload(4000)))
                    )
                    mstore(
                        21888,
                        add(add(add(mload(21888), mul(a, mload(3264))), mul(b, mload(3648))), mul(c, mload(4032)))
                    )
                    mstore(
                        22016,
                        add(add(add(mload(22016), mul(a, mload(3296))), mul(b, mload(3680))), mul(c, mload(4064)))
                    )
                }
                {
                    let a := mload(4128)
                    let b := mload(4384)
                    let c := mload(4640)
                    mstore(
                        20640,
                        add(add(add(mload(20640), mul(a, mload(3072))), mul(b, mload(3456))), mul(c, mload(3840)))
                    )
                    mstore(
                        20768,
                        add(add(add(mload(20768), mul(a, mload(3104))), mul(b, mload(3488))), mul(c, mload(3872)))
                    )
                    mstore(
                        20896,
                        add(add(add(mload(20896), mul(a, mload(3136))), mul(b, mload(3520))), mul(c, mload(3904)))
                    )
                    mstore(
                        21024,
                        add(add(add(mload(21024), mul(a, mload(3168))), mul(b, mload(3552))), mul(c, mload(3936)))
                    )
                    mstore(
                        22176,
                        add(add(add(mload(22176), mul(a, mload(3200))), mul(b, mload(3584))), mul(c, mload(3968)))
                    )
                    mstore(
                        22304,
                        add(add(add(mload(22304), mul(a, mload(3232))), mul(b, mload(3616))), mul(c, mload(4000)))
                    )
                    mstore(
                        22432,
                        add(add(add(mload(22432), mul(a, mload(3264))), mul(b, mload(3648))), mul(c, mload(4032)))
                    )
                    mstore(
                        22560,
                        add(add(add(mload(22560), mul(a, mload(3296))), mul(b, mload(3680))), mul(c, mload(4064)))
                    )
                }
                {
                    let a := mload(4256)
                    let b := mload(4512)
                    let c := mload(4768)
                    mstore(21152, add(add(mload(21152), mul(a, mload(3328))), mul(b, mload(3712))))
                    mstore(21280, add(add(mload(21280), mul(a, mload(3360))), mul(b, mload(3744))))
                    mstore(21408, add(add(mload(21408), mul(a, mload(3392))), mul(b, mload(3776))))
                    mstore(21536, add(add(mload(21536), mul(a, mload(3424))), mul(b, mload(3808))))
                    mstore(
                        21664,
                        add(add(add(mload(21664), mul(a, mload(3200))), mul(b, mload(3584))), mul(c, mload(3968)))
                    )
                    mstore(
                        21792,
                        add(add(add(mload(21792), mul(a, mload(3232))), mul(b, mload(3616))), mul(c, mload(4000)))
                    )
                    mstore(
                        21920,
                        add(add(add(mload(21920), mul(a, mload(3264))), mul(b, mload(3648))), mul(c, mload(4032)))
                    )
                    mstore(
                        22048,
                        add(add(add(mload(22048), mul(a, mload(3296))), mul(b, mload(3680))), mul(c, mload(4064)))
                    )
                }
                {
                    let a := mload(4160)
                    let b := mload(4416)
                    let c := mload(4672)
                    mstore(
                        20672,
                        add(add(add(mload(20672), mul(a, mload(3072))), mul(b, mload(3456))), mul(c, mload(3840)))
                    )
                    mstore(
                        20800,
                        add(add(add(mload(20800), mul(a, mload(3104))), mul(b, mload(3488))), mul(c, mload(3872)))
                    )
                    mstore(
                        20928,
                        add(add(add(mload(20928), mul(a, mload(3136))), mul(b, mload(3520))), mul(c, mload(3904)))
                    )
                    mstore(
                        21056,
                        add(add(add(mload(21056), mul(a, mload(3168))), mul(b, mload(3552))), mul(c, mload(3936)))
                    )
                    mstore(
                        22208,
                        add(add(add(mload(22208), mul(a, mload(3200))), mul(b, mload(3584))), mul(c, mload(3968)))
                    )
                    mstore(
                        22336,
                        add(add(add(mload(22336), mul(a, mload(3232))), mul(b, mload(3616))), mul(c, mload(4000)))
                    )
                    mstore(
                        22464,
                        add(add(add(mload(22464), mul(a, mload(3264))), mul(b, mload(3648))), mul(c, mload(4032)))
                    )
                    mstore(
                        22592,
                        add(add(add(mload(22592), mul(a, mload(3296))), mul(b, mload(3680))), mul(c, mload(4064)))
                    )
                }
                {
                    let a := mload(4288)
                    let b := mload(4544)
                    let c := mload(4800)
                    mstore(21184, add(add(mload(21184), mul(a, mload(3328))), mul(b, mload(3712))))
                    mstore(21312, add(add(mload(21312), mul(a, mload(3360))), mul(b, mload(3744))))
                    mstore(21440, add(add(mload(21440), mul(a, mload(3392))), mul(b, mload(3776))))
                    mstore(21568, add(add(mload(21568), mul(a, mload(3424))), mul(b, mload(3808))))
                    mstore(
                        21696,
                        add(add(add(mload(21696), mul(a, mload(3200))), mul(b, mload(3584))), mul(c, mload(3968)))
                    )
                    mstore(
                        21824,
                        add(add(add(mload(21824), mul(a, mload(3232))), mul(b, mload(3616))), mul(c, mload(4000)))
                    )
                    mstore(
                        21952,
                        add(add(add(mload(21952), mul(a, mload(3264))), mul(b, mload(3648))), mul(c, mload(4032)))
                    )
                    mstore(
                        22080,
                        add(add(add(mload(22080), mul(a, mload(3296))), mul(b, mload(3680))), mul(c, mload(4064)))
                    )
                }
                {
                    let a := mload(4192)
                    let b := mload(4448)
                    let c := mload(4704)
                    mstore(
                        20704,
                        add(add(add(mload(20704), mul(a, mload(3072))), mul(b, mload(3456))), mul(c, mload(3840)))
                    )
                    mstore(
                        20832,
                        add(add(add(mload(20832), mul(a, mload(3104))), mul(b, mload(3488))), mul(c, mload(3872)))
                    )
                    mstore(
                        20960,
                        add(add(add(mload(20960), mul(a, mload(3136))), mul(b, mload(3520))), mul(c, mload(3904)))
                    )
                    mstore(
                        21088,
                        add(add(add(mload(21088), mul(a, mload(3168))), mul(b, mload(3552))), mul(c, mload(3936)))
                    )
                    mstore(
                        22240,
                        add(add(add(mload(22240), mul(a, mload(3200))), mul(b, mload(3584))), mul(c, mload(3968)))
                    )
                    mstore(
                        22368,
                        add(add(add(mload(22368), mul(a, mload(3232))), mul(b, mload(3616))), mul(c, mload(4000)))
                    )
                    mstore(
                        22496,
                        add(add(add(mload(22496), mul(a, mload(3264))), mul(b, mload(3648))), mul(c, mload(4032)))
                    )
                    mstore(
                        22624,
                        add(add(add(mload(22624), mul(a, mload(3296))), mul(b, mload(3680))), mul(c, mload(4064)))
                    )
                }
                {
                    let a := mload(4320)
                    let b := mload(4576)
                    let c := mload(4832)
                    mstore(21216, add(add(mload(21216), mul(a, mload(3328))), mul(b, mload(3712))))
                    mstore(21344, add(add(mload(21344), mul(a, mload(3360))), mul(b, mload(3744))))
                    mstore(21472, add(add(mload(21472), mul(a, mload(3392))), mul(b, mload(3776))))
                    mstore(21600, add(add(mload(21600), mul(a, mload(3424))), mul(b, mload(3808))))
                    mstore(
                        21728,
                        add(add(add(mload(21728), mul(a, mload(3200))), mul(b, mload(3584))), mul(c, mload(3968)))
                    )
                    mstore(
                        21856,
                        add(add(add(mload(21856), mul(a, mload(3232))), mul(b, mload(3616))), mul(c, mload(4000)))
                    )
                    mstore(
                        21984,
                        add(add(add(mload(21984), mul(a, mload(3264))), mul(b, mload(3648))), mul(c, mload(4032)))
                    )
                    mstore(
                        22112,
                        add(add(add(mload(22112), mul(a, mload(3296))), mul(b, mload(3680))), mul(c, mload(4064)))
                    )
                }
            }
            w.slot = slot + w.len / 6 + 1;
        }
    }

    function mergePairs(Window memory w) private pure {
        unchecked {
            uint256[340] memory sums = w.sums;
            assembly ("memory-safe") {
                let t := add(sums, 7808)
                for { let end := add(t, 3072) } lt(t, end) { t := add(t, 1024) } {
                    mcopy(add(t, 640), t, 128)
                    mcopy(add(t, 896), add(t, 256), 128)
                }
            }
            assembly ("memory-safe") {
                let base := add(sums, 4736)
                for { let j := 0 } lt(j, 512) { j := add(j, 32) } {
                    let p := add(20608, j)
                    let r := add(20608, xor(j, 256))
                    let scale := add(1, mul(6, lt(j, 256)))
                    let dst := add(base, j)
                    mstore(dst, mod(add(mload(p), mul(scale, mload(add(r, 1024)))), P))
                    mstore(add(dst, 1024), mod(add(mload(add(p, 512)), mul(scale, mload(r))), P))
                    mstore(add(dst, 2048), mod(add(mload(add(p, 1536)), mul(scale, mload(add(r, 512)))), P))
                }
            }
        }
    }
}
