// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumFp4Field as F} from "./QuorumFp4Field.sol";
import {QuorumFp4Precomputed as C} from "./generated/QuorumFp4Precomputed.sol";
import {IQuorumFp4WrapBinding} from "./IQuorumFp4Evaluator.sol";

/// Rebuild the public polynomials of fp4::wrap::QuorumWrapAir.
/// Entry 0 is the odd-row selector. The next 85 entries follow the Rust
/// table offsets, accumulated directly at z2 rather than materializing an FFT.
contract QuorumFp4WrapBinding is IQuorumFp4WrapBinding {
    uint256 constant P = 0xffffffff00000001;
    uint256 constant MASK = 0xffffffffffffffff;

    struct Window {
        uint256[86] out;
        uint256[340] sums;
        uint256[412] moments;
        uint256[307] powers;
        uint256[48] roots;
        uint256 m;
        uint256[4] basis;
        uint256[1024] totals;
        uint256[710] matrices;
        uint256[49] points;
        uint256[196] finalRows;
        uint256 shiftMask;
    }

    function evaluate(bytes calldata ctx, uint256 m, uint256 rho, bytes calldata data)
        external
        pure
        returns (uint256[86] memory)
    {
        require(data.length == 50176 && ctx.length == 14296 && (m == 4 || m == 16 || m == 32));
        assembly ("memory-safe") {
            if gt(mload(64), 4096) { revert(0, 0) }
            mstore(64, 20608)
        }
        Window memory w;
        readWindow(w, data, m);
        init(w, ctx, m, rho);
        finalSum(w);
        decodeMatrices(w);
        weights(w);
        controls(w);
        finish(w);
        return w.out;
    }

    // Mirror WindowEval.sendWindow. The first 7,328 bytes hold the selector,
    // live column sums and basis. Follow with 96 slots of paired
    // totals, 71 DEEP matrices, 49 final points and 49 final moment rows.
    function readWindow(Window memory w, bytes calldata data, uint256 m) private pure {
        uint256[4] memory coeff = w.basis;
        uint256[1024] memory totals = w.totals;
        uint256[710] memory matrices = w.matrices;
        uint256[49] memory points = w.points;
        uint256[196] memory finals = w.finalRows;
        assembly ("memory-safe") {
            mstore(mload(w), calldataload(data.offset))
            let sums := mload(add(w, 32))
            calldatacopy(add(sums, 256), add(data.offset, 32), 384)
            calldatacopy(add(sums, 2176), add(data.offset, 416), 128)
            calldatacopy(add(sums, 3712), add(data.offset, 544), 512)
            calldatacopy(add(sums, 4736), add(data.offset, 1056), 6144)
            calldatacopy(coeff, add(data.offset, 7200), 128)
            calldatacopy(matrices, add(data.offset, 19616), 22720)
            calldatacopy(points, add(data.offset, 42336), 1568)
            calldatacopy(finals, add(data.offset, 43904), 6272)
            let t := totals
            let q := add(data.offset, 7328)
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
                for { let end := add(t, shl(7, n)) } lt(t, end) { t := add(t, 128) } {
                    let lo := calldataload(q)
                    let hi := calldataload(add(q, 32))
                    mstore(t, and(lo, 0xffffffffffffffffffffffffffffffff))
                    mstore(add(t, 32), shr(128, lo))
                    mstore(add(t, 64), and(hi, 0xffffffffffffffffffffffffffffffff))
                    mstore(add(t, 96), shr(128, hi))
                    q := add(q, 64)
                }
                let skip := depth
                if eq(tree, 1) { skip := 20 }
                t := add(t, shl(7, skip))
            }
            let lo := calldataload(q)
            let hi := calldataload(add(q, 32))
            mstore(t, and(lo, 0xffffffffffffffffffffffffffffffff))
            mstore(add(t, 32), shr(128, lo))
            mstore(add(t, 64), and(hi, 0xffffffffffffffffffffffffffffffff))
            mstore(add(t, 96), shr(128, hi))
        }
    }

    function init(Window memory w, bytes calldata ctx, uint256 m, uint256 rho) private pure {
        w.m = m;
        bytes memory fixedRoot = m == 4 ? C.QUORUM_VK_4 : m == 16 ? C.QUORUM_VK_16 : C.QUORUM_VK_32;
        for (uint256 i; i < 48; ++i) {
            if (i >= 6 && i < 12) w.roots[i] = uint64(bytes8At(fixedRoot, (i - 6) * 8));
            else w.roots[i] = F.load(ctx, 8 * (i < 6 ? i : i - 6)) >> 192;
        }
        // Stream each coefficient once. The same 129 coefficients are
        // evaluated at 49 final points, independently in each lane.
        uint256 coefficients = 4096;
        assembly ("memory-safe") {
            let p := add(ctx.offset, 10160)
            for { let end := add(coefficients, 4128) } lt(coefficients, end) { coefficients := add(coefficients, 32) } {
                mstore(coefficients, shr(192, calldataload(p)))
                mstore(add(coefficients, 4128), shr(192, calldataload(add(p, 8))))
                mstore(add(coefficients, 8256), shr(192, calldataload(add(p, 16))))
                mstore(add(coefficients, 12384), shr(192, calldataload(add(p, 24))))
                p := add(p, 32)
            }
        }
        w.shiftMask = 0xc801ffc00003;
        uint256[307] memory powers = w.powers;
        unchecked {
            powers[0] = F.ONE;
            for (uint256 i = 1; i <= 6; ++i) {
                powers[i] = F.mul(powers[i - 1], rho);
            }
            for (uint256 i = 12; i <= 192; i += 6) {
                powers[i] = F.mul(powers[i - 6], powers[6]);
            }
            powers[193] = F.mul(powers[192], rho);
            for (uint256 i = 199; i <= 247; i += 6) {
                powers[i] = F.mul(powers[i - 6], powers[6]);
            }
            powers[252] = F.mul(powers[247], powers[5]);
            for (uint256 i = 253; i < 307; ++i) {
                powers[i] = F.mul(powers[i - 1], rho);
            }
        }
    }

    // FRI sums are reduced before the handoff. PATH and final rows
    // have fewer than 2^14 terms below 2P^2. The DEEP dot products
    // have at most 41 rows with coefficient weight 22. All four terms
    // of a basis projection therefore fit well inside 256 bits.
    function finish(Window memory w) private pure {
        uint256[4] memory coeff = w.basis;
        uint256[86] memory out = w.out;
        uint256[340] memory sums = w.sums;
        assembly ("memory-safe") {
            function lane(p, a, b, c, d) -> v {
                v := mod(
                    add(
                        add(mul(a, mload(p)), mul(b, mload(add(p, 32)))),
                        add(mul(c, mload(add(p, 64))), mul(d, mload(add(p, 96))))
                    ),
                    P
                )
            }
            for { let shift := 256 } shift {} {
                shift := sub(shift, 64)
                let a := and(shr(shift, mload(coeff)), MASK)
                let b := and(shr(shift, mload(add(coeff, 32))), MASK)
                let c := and(shr(shift, mload(add(coeff, 64))), MASK)
                let d := and(shr(shift, mload(add(coeff, 96))), MASK)
                let p := sums
                for { let dst := add(out, 32) } lt(dst, add(out, 2752)) { dst := add(dst, 160) } {
                    mstore(add(dst, 0), or(shl(64, mload(add(dst, 0))), lane(add(p, 0), a, b, c, d)))
                    mstore(add(dst, 32), or(shl(64, mload(add(dst, 32))), lane(add(p, 128), a, b, c, d)))
                    mstore(add(dst, 64), or(shl(64, mload(add(dst, 64))), lane(add(p, 256), a, b, c, d)))
                    mstore(add(dst, 96), or(shl(64, mload(add(dst, 96))), lane(add(p, 384), a, b, c, d)))
                    mstore(add(dst, 128), or(shl(64, mload(add(dst, 128))), lane(add(p, 512), a, b, c, d)))
                    p := add(p, 640)
                }
            }
        }
    }

    function bytes8At(bytes memory data, uint256 at) private pure returns (uint256 value) {
        assembly ("memory-safe") { value := and(mload(add(add(data, 8), at)), 0xffffffffffffffff) }
    }

    // Every third product uses MULMOD. After adding the next coefficient,
    // v < 2P and two raw steps stay below 2^194. Each lane is copied once
    // to the same fixed offsets for all 49 points. A final lane can remain
    // unreduced until finish.
    // Keep each three-step Horner group together.
    // forgefmt: disable-start
    function finalSum(Window memory w) private pure {
        uint256[49] memory points = w.points;
        uint256[196] memory rows = w.finalRows;
        uint256[340] memory sums = w.sums;
        assembly ("memory-safe") {
            function eval(x) -> v {
                v := mload(8192)
                v := add(mload(7808), mulmod(x,
                    add(mload(7840), mul(x, add(mload(7872), mul(x, add(mload(7904), mulmod(x,
                        add(mload(7936), mul(x, add(mload(7968), mul(x, add(mload(8000), mulmod(x,
                            add(mload(8032), mul(x, add(mload(8064), mul(x, add(mload(8096), mulmod(x,
                                add(mload(8128), mul(x, add(mload(8160), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(7424), mulmod(x,
                    add(mload(7456), mul(x, add(mload(7488), mul(x, add(mload(7520), mulmod(x,
                        add(mload(7552), mul(x, add(mload(7584), mul(x, add(mload(7616), mulmod(x,
                            add(mload(7648), mul(x, add(mload(7680), mul(x, add(mload(7712), mulmod(x,
                                add(mload(7744), mul(x, add(mload(7776), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(7040), mulmod(x,
                    add(mload(7072), mul(x, add(mload(7104), mul(x, add(mload(7136), mulmod(x,
                        add(mload(7168), mul(x, add(mload(7200), mul(x, add(mload(7232), mulmod(x,
                            add(mload(7264), mul(x, add(mload(7296), mul(x, add(mload(7328), mulmod(x,
                                add(mload(7360), mul(x, add(mload(7392), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(6656), mulmod(x,
                    add(mload(6688), mul(x, add(mload(6720), mul(x, add(mload(6752), mulmod(x,
                        add(mload(6784), mul(x, add(mload(6816), mul(x, add(mload(6848), mulmod(x,
                            add(mload(6880), mul(x, add(mload(6912), mul(x, add(mload(6944), mulmod(x,
                                add(mload(6976), mul(x, add(mload(7008), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(6272), mulmod(x,
                    add(mload(6304), mul(x, add(mload(6336), mul(x, add(mload(6368), mulmod(x,
                        add(mload(6400), mul(x, add(mload(6432), mul(x, add(mload(6464), mulmod(x,
                            add(mload(6496), mul(x, add(mload(6528), mul(x, add(mload(6560), mulmod(x,
                                add(mload(6592), mul(x, add(mload(6624), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(5888), mulmod(x,
                    add(mload(5920), mul(x, add(mload(5952), mul(x, add(mload(5984), mulmod(x,
                        add(mload(6016), mul(x, add(mload(6048), mul(x, add(mload(6080), mulmod(x,
                            add(mload(6112), mul(x, add(mload(6144), mul(x, add(mload(6176), mulmod(x,
                                add(mload(6208), mul(x, add(mload(6240), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(5504), mulmod(x,
                    add(mload(5536), mul(x, add(mload(5568), mul(x, add(mload(5600), mulmod(x,
                        add(mload(5632), mul(x, add(mload(5664), mul(x, add(mload(5696), mulmod(x,
                            add(mload(5728), mul(x, add(mload(5760), mul(x, add(mload(5792), mulmod(x,
                                add(mload(5824), mul(x, add(mload(5856), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(5120), mulmod(x,
                    add(mload(5152), mul(x, add(mload(5184), mul(x, add(mload(5216), mulmod(x,
                        add(mload(5248), mul(x, add(mload(5280), mul(x, add(mload(5312), mulmod(x,
                            add(mload(5344), mul(x, add(mload(5376), mul(x, add(mload(5408), mulmod(x,
                                add(mload(5440), mul(x, add(mload(5472), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(4736), mulmod(x,
                    add(mload(4768), mul(x, add(mload(4800), mul(x, add(mload(4832), mulmod(x,
                        add(mload(4864), mul(x, add(mload(4896), mul(x, add(mload(4928), mulmod(x,
                            add(mload(4960), mul(x, add(mload(4992), mul(x, add(mload(5024), mulmod(x,
                                add(mload(5056), mul(x, add(mload(5088), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(4352), mulmod(x,
                    add(mload(4384), mul(x, add(mload(4416), mul(x, add(mload(4448), mulmod(x,
                        add(mload(4480), mul(x, add(mload(4512), mul(x, add(mload(4544), mulmod(x,
                            add(mload(4576), mul(x, add(mload(4608), mul(x, add(mload(4640), mulmod(x,
                                add(mload(4672), mul(x, add(mload(4704), mul(x, v)))), P)))))), P)))))), P)))))), P))
                v := add(mload(4096), mulmod(x,
                    add(mload(4128), mul(x, add(mload(4160), mulmod(x,
                        add(mload(4192), mul(x, add(mload(4224), mul(x, add(mload(4256), mulmod(x,
                            add(mload(4288), mul(x, add(mload(4320), mul(x, v)))), P)))))), P)))), P))
            }
            let dst := add(sums, 4224)
            for { let start := 4096 } lt(start, 20608) { start := add(start, 4128) } {
                mcopy(4096, start, 4128)
                let a := 0
                let b := 0
                let c := 0
                let d := 0
                let p := rows
                for { let t := points } lt(t, add(points, 1568)) { t := add(t, 32) } {
                    let v := eval(mload(t))
                    a := add(a, mul(v, mload(p)))
                    b := add(b, mul(v, mload(add(p, 32))))
                    c := add(c, mul(v, mload(add(p, 64))))
                    d := add(d, mul(v, mload(add(p, 96))))
                    p := add(p, 128)
                }
                mstore(dst, a)
                mstore(add(dst, 32), b)
                mstore(add(dst, 64), c)
                mstore(add(dst, 96), d)
                dst := add(dst, 128)
            }
        }
    }

    // forgefmt: disable-end

    // Undo the five-scalar decomposition once per active matrix,
    // reusing the window scratch for its four packed quartics.
    function decodeMatrices(Window memory w) private pure {
        uint256[710] memory matrices = w.matrices;
        uint256[1024] memory totals = w.totals;
        uint256[412] memory rows = w.moments;
        uint256 flags = w.shiftMask;
        uint256 depth = w.m == 4 ? 22 : w.m == 16 ? 24 : 25;
        assembly ("memory-safe") {
            function extract(p, bits) -> r {
                r := and(shr(bits, mload(p)), 0xffffffffffffffffffffffffffffffff)
            }
            function decode(p, total, bits) -> v {
                let k := extract(add(p, 256), bits)
                // 49 * 2^57 * P < P * 2^64, so subtraction never borrows.
                let bias := sub(shl(64, P), shl(57, total))
                v := shl(192, mod(add(add(bias, extract(p, bits)), shl(36, k)), P))
                v := or(v, shl(128, mod(add(add(bias, extract(add(p, 64), bits)), shl(43, k)), P)))
                v := or(v, shl(64, mod(add(add(bias, extract(add(p, 128), bits)), shl(50, k)), P)))
                v := or(v, mod(add(add(bias, extract(add(p, 192), bits)), shl(57, k)), P))
            }
            function unpack(p, dst, t) {
                mstore(dst, decode(p, mload(t), 0))
                mstore(add(dst, 32), decode(p, mload(add(t, 32)), 128))
                mstore(add(dst, 64), decode(add(p, 32), mload(add(t, 64)), 0))
                mstore(add(dst, 96), decode(add(p, 32), mload(add(t, 96)), 128))
            }
            // Skip the intervening headers and paths.
            let shifted := add(matrices, 17600)
            let t := add(totals, 128)
            for { let i := 0 } lt(i, 55) { i := add(i, 1) } {
                if or(eq(i, 33), eq(i, 48)) { t := add(t, shl(7, add(depth, 1))) }
                if eq(i, 43) { t := add(t, 2688) }
                unpack(matrices, rows, t)
                if and(flags, 1) {
                    unpack(shifted, add(rows, 7040), t)
                    shifted := add(shifted, 320)
                }
                flags := shr(1, flags)
                rows := add(rows, 128)
                matrices := add(matrices, 320)
                t := add(t, 128)
            }
        }
    }

    // A row carries four packed moments. Apply the same rho power to
    // all four, adding the four raw product limbs into independent sums.
    function weights(Window memory w) private pure {
        uint256[412] memory rows = w.moments;
        uint256[307] memory powers = w.powers;
        uint256[340] memory sums = w.sums;
        uint256[1024] memory totals = w.totals;
        uint256 depth = w.m == 4 ? 22 : w.m == 16 ? 24 : 25;
        assembly ("memory-safe") {
            function mac(dst, f, a, b, c, d) {
                let x := shr(192, f)
                let y := and(shr(128, f), MASK)
                let z := and(shr(64, f), MASK)
                let t := and(f, MASK)
                mstore(dst, add(mload(dst), add(mul(a, x), mul(7, add(mul(b, t), add(mul(c, z), mul(d, y)))))))
                mstore(
                    add(dst, 128),
                    add(mload(add(dst, 128)), add(add(mul(a, y), mul(b, x)), mul(7, add(mul(c, t), mul(d, z)))))
                )
                mstore(
                    add(dst, 256),
                    add(mload(add(dst, 256)), add(add(mul(a, z), mul(b, y)), add(mul(c, x), mul(7, mul(d, t)))))
                )
                mstore(
                    add(dst, 384),
                    add(mload(add(dst, 384)), add(add(mul(a, t), mul(b, z)), add(mul(c, y), mul(d, x))))
                )
            }
            function row(dst, p, k) {
                let a := shr(192, k)
                let b := and(shr(128, k), MASK)
                let c := and(shr(64, k), MASK)
                let d := and(k, MASK)
                mac(dst, mload(p), a, b, c, d)
                mac(add(dst, 32), mload(add(p, 32)), a, b, c, d)
                mac(add(dst, 64), mload(add(p, 64)), a, b, c, d)
                mac(add(dst, 96), mload(add(p, 96)), a, b, c, d)
            }
            function rotate(k) -> v {
                v := or(
                    shr(128, k),
                    or(shl(128, mulmod(and(k, MASK), 7, P)), shl(192, mulmod(and(shr(64, k), MASK), 7, P)))
                )
            }
            function pair(dst, p, k) {
                row(dst, p, k)
                row(add(dst, 1024), p, rotate(k))
            }
            function cross(dst, p, k) {
                row(add(dst, 2048), p, k)
                row(dst, add(p, 128), rotate(k))
            }
            function shift(dst) {
                for { let end := add(dst, 128) } lt(dst, end) { dst := add(dst, 32) } {
                    mstore(add(dst, 512), mul(7, mload(add(dst, 384))))
                    mstore(add(dst, 640), mload(dst))
                    mstore(add(dst, 768), mload(add(dst, 128)))
                    mstore(add(dst, 896), mload(add(dst, 256)))
                }
            }
            // Each quartic fills two limb pairs, crossing a row at
            // lane four. Current powers are 252..266, shifted quartics
            // are 304..306 in C.L1_NEXT order. Row stride is 128 bytes.
            let dst := add(sums, 4736)
            pair(add(dst, 0), add(rows, 5504), mload(add(powers, 8064)))
            cross(add(dst, 0), add(rows, 5504), mload(add(powers, 8096)))
            pair(add(dst, 1024), add(rows, 5632), mload(add(powers, 8128)))
            pair(add(dst, 0), add(rows, 5760), mload(add(powers, 8160)))
            cross(add(dst, 0), add(rows, 5760), mload(add(powers, 8192)))
            pair(add(dst, 1024), add(rows, 5888), mload(add(powers, 8224)))
            pair(add(dst, 0), add(rows, 6016), mload(add(powers, 8256)))
            pair(add(dst, 0), add(rows, 6144), mload(add(powers, 8288)))
            cross(add(dst, 0), add(rows, 6144), mload(add(powers, 8320)))
            pair(add(dst, 1024), add(rows, 6272), mload(add(powers, 8352)))
            pair(add(dst, 0), add(rows, 6400), mload(add(powers, 8384)))
            cross(add(dst, 0), add(rows, 6400), mload(add(powers, 8416)))
            pair(add(dst, 1024), add(rows, 6528), mload(add(powers, 8448)))
            pair(add(dst, 0), add(rows, 6656), mload(add(powers, 8480)))
            cross(add(dst, 0), add(rows, 6656), mload(add(powers, 8512)))
            pair(add(dst, 0), add(rows, 12544), mload(add(powers, 9728)))
            pair(add(dst, 1024), add(rows, 12928), mload(add(powers, 9760)))
            pair(add(dst, 0), add(rows, 13056), mload(add(powers, 9792)))
            let last := add(totals, shl(7, add(77, mul(2, depth))))
            for { let i := 0 } lt(i, 128) { i := add(i, 32) } {
                let p := add(dst, i)
                let v := mod(mload(add(last, i)), P)
                mstore(add(p, 1024), add(mload(add(p, 1024)), v))
                mstore(add(p, 2304), add(mload(add(p, 2304)), v))
            }
            shift(dst)
            shift(add(dst, 1024))
            shift(add(dst, 2048))

            // All 41 full base-field rows have six consecutive powers.
            // Reuse the now-dead polynomial buffers for their sum.
            calldatacopy(4096, calldatasize(), 512)
            let r := powers
            for { let p := rows } lt(p, add(rows, 5376)) { p := add(p, 128) } {
                if eq(p, add(rows, 4096)) {
                    p := add(p, 128)
                    r := add(r, 32)
                }
                row(4096, p, mload(r))
                r := add(r, 192)
            }
            function pack(p) -> v {
                v := shl(192, mod(mload(p), P))
                v := or(v, shl(128, mod(mload(add(p, 128)), P)))
                v := or(v, shl(64, mod(mload(add(p, 256)), P)))
                v := or(v, mod(mload(add(p, 384)), P))
            }
            function save() {
                mstore(4608, pack(4096))
                mstore(4640, pack(4128))
                mstore(4672, pack(4160))
                mstore(4704, pack(4192))
            }
            save()
            row(add(dst, 2560), 4608, mload(add(powers, 160)))
            row(4096, add(rows, 5376), mload(add(powers, 7904)))
            save()
            for { let i := 0 } lt(i, 160) { i := add(i, 32) } {
                row(add(dst, shl(4, i)), 4608, mload(add(powers, i)))
            }
            row(dst, add(rows, 4096), mload(add(powers, 6144)))
            // Shifted base columns, powers 267..303 in C.L1_NEXT order.
            row(add(dst, 0), add(rows, 7040), mload(add(powers, 8544)))
            row(add(dst, 512), add(rows, 7040), mload(add(powers, 8576)))
            row(add(dst, 1024), add(rows, 7040), mload(add(powers, 8608)))
            row(add(dst, 1536), add(rows, 7040), mload(add(powers, 8640)))
            row(add(dst, 2048), add(rows, 7040), mload(add(powers, 8672)))
            row(add(dst, 2560), add(rows, 7040), mload(add(powers, 8704)))
            row(add(dst, 0), add(rows, 7168), mload(add(powers, 8736)))
            row(add(dst, 512), add(rows, 7168), mload(add(powers, 8768)))
            row(add(dst, 1024), add(rows, 7168), mload(add(powers, 8800)))
            row(add(dst, 1536), add(rows, 7168), mload(add(powers, 8832)))
            row(add(dst, 2048), add(rows, 7168), mload(add(powers, 8864)))
            row(add(dst, 2560), add(rows, 7168), mload(add(powers, 8896)))
            row(add(dst, 2560), add(rows, 9856), mload(add(powers, 8928)))
            row(add(dst, 0), add(rows, 9984), mload(add(powers, 8960)))
            row(add(dst, 512), add(rows, 9984), mload(add(powers, 8992)))
            row(add(dst, 1024), add(rows, 9984), mload(add(powers, 9024)))
            row(add(dst, 1536), add(rows, 9984), mload(add(powers, 9056)))
            row(add(dst, 2048), add(rows, 9984), mload(add(powers, 9088)))
            row(add(dst, 2560), add(rows, 9984), mload(add(powers, 9120)))
            row(add(dst, 0), add(rows, 10112), mload(add(powers, 9152)))
            row(add(dst, 2048), add(rows, 10240), mload(add(powers, 9184)))
            row(add(dst, 2560), add(rows, 10240), mload(add(powers, 9216)))
            row(add(dst, 0), add(rows, 10368), mload(add(powers, 9248)))
            row(add(dst, 2048), add(rows, 10496), mload(add(powers, 9280)))
            row(add(dst, 2560), add(rows, 10496), mload(add(powers, 9312)))
            row(add(dst, 0), add(rows, 10624), mload(add(powers, 9344)))
            row(add(dst, 0), add(rows, 10752), mload(add(powers, 9376)))
            row(add(dst, 1536), add(rows, 10752), mload(add(powers, 9408)))
            row(add(dst, 2048), add(rows, 10752), mload(add(powers, 9440)))
            row(add(dst, 2560), add(rows, 10752), mload(add(powers, 9472)))
            row(add(dst, 0), add(rows, 10880), mload(add(powers, 9504)))
            row(add(dst, 512), add(rows, 10880), mload(add(powers, 9536)))
            row(add(dst, 1024), add(rows, 10880), mload(add(powers, 9568)))
            row(add(dst, 1536), add(rows, 10880), mload(add(powers, 9600)))
            row(add(dst, 2048), add(rows, 10880), mload(add(powers, 9632)))
            row(add(dst, 1024), add(rows, 11008), mload(add(powers, 9664)))
            row(add(dst, 0), add(rows, 11136), mload(add(powers, 9696)))
        }
    }

    // All remaining columns repeat for the 49 windows. Apply them once
    // using the sum of the 49 moment vectors for each relative slot.
    function controls(Window memory w) private pure {
        uint256[1024] memory totals = w.totals;
        uint256[340] memory sums = w.sums;
        uint256[48] memory roots = w.roots;
        uint256 m = w.m;
        assembly ("memory-safe") {
            function addRow(dst, row) {
                mstore(dst, add(mload(dst), mload(row)))
                mstore(add(dst, 32), add(mload(add(dst, 32)), mload(add(row, 32))))
                mstore(add(dst, 64), add(mload(add(dst, 64)), mload(add(row, 64))))
                mstore(add(dst, 96), add(mload(add(dst, 96)), mload(add(row, 96))))
            }
            function scaled(dst, row, k) {
                mstore(dst, add(mload(dst), mul(mload(row), k)))
                mstore(add(dst, 32), add(mload(add(dst, 32)), mul(mload(add(row, 32)), k)))
                mstore(add(dst, 64), add(mload(add(dst, 64)), mul(mload(add(row, 64)), k)))
                mstore(add(dst, 96), add(mload(add(dst, 96)), mul(mload(add(row, 96)), k)))
            }
            let depth := add(22, add(mul(2, gt(m, 4)), eq(m, 32)))
            let tag := add(0x52030000, shl(16, add(gt(m, 4), eq(m, 32))))
            let row := totals
            addRow(add(sums, 896), row)
            for { let tree := 0 } lt(tree, add(7, gt(m, 4))) { tree := add(tree, 1) } {
                let n := 32
                let full := 5
                let kind := add(1020, tree)
                switch tree
                case 0 {
                    n := 193
                    full := 32
                    kind := 256
                }
                case 1 {
                    n := 59
                    full := 9
                }
                case 2 {
                    n := 28
                    full := 4
                    kind := 512
                }
                case 3 {
                    n := 36
                    full := 6
                    kind := 768
                }
                default {
                    if and(eq(tree, 7), eq(m, 16)) {
                        n := 16
                        full := 2
                    }
                    depth := sub(depth, sub(3, eq(n, 16)))
                }
                if iszero(eq(tree, 1)) {
                    addRow(sums, row)
                    scaled(add(sums, 768), row, add(tag, kind))
                    addRow(add(sums, 1408), row)
                    addRow(add(sums, 1536), row)
                    scaled(add(sums, 2304), row, n)
                }
                row := add(row, 128)
                if eq(tree, 1) {
                    addRow(sums, row)
                    addRow(add(sums, 768), row)
                    row := add(row, 128)
                    full := sub(full, 1)
                }
                for { let end := add(row, shl(7, full)) } lt(row, end) { row := add(row, 128) } {
                    addRow(add(sums, 128), row)
                }
                addRow(add(sums, 128), row)
                let tail := shl(7, mod(n, 6))
                addRow(add(add(sums, 2176), tail), row)
                for { let k := tail } lt(k, 768) { k := add(k, 128) } {
                    addRow(add(add(sums, 1408), k), row)
                }
                let skip := depth
                if eq(tree, 1) { skip := 20 }
                row := add(row, shl(7, add(skip, 1)))
                addRow(add(sums, 640), row)
                for { let q := add(sums, 2944) } lt(q, add(sums, 3712)) { q := add(q, 128) } {
                    scaled(q, row, mload(roots))
                    roots := add(roots, 32)
                }
                if gt(tree, 2) { addRow(add(sums, 1024), row) }
                if gt(tree, 3) { addRow(add(sums, 1152), row) }
            }
            addRow(add(sums, 1280), row)
        }
    }
}
