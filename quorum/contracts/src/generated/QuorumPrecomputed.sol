// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

library QuorumPrecomputed {
    // forgefmt: disable-start
    bytes internal constant QUORUM_VK_4 =
        hex"d14df4ce970daa69236fa1f967e5ea6bef29e0d0ad9a04719e3e519d0d5dde58d90d90314489ad787e8341c0a3f9afbf";
    bytes internal constant QUORUM_L1B_VK_DIGEST_4 =
        hex"9c80e33188ab6af5a29a4ae131da5c093f70394c49935887984fd53bc52de9773f7d0d1cff194818a7b64fff13a6d30f";
    bytes internal constant QUORUM_VK_16 =
        hex"5027f6e8666afcc0e0b84e96d35493122d53526fbf97b3b37885f4a4b2a2145d6a3332686489355bddf6bed16e8d322d";
    bytes internal constant QUORUM_L1B_VK_DIGEST_16 =
        hex"e6de4d349f3b94108c9227d42b334dc4ccbd991aaf145ab0d919cee604880a905ede60092b97b010a03717cebb204393";
    bytes internal constant QUORUM_VK_32 =
        hex"ef113c3ad8dee815f8943e127562f584d971d43080349e611de9146c83645e1ad90c1a945db3578b6c2f4aa1d2672ddb";
    bytes internal constant QUORUM_L1B_VK_DIGEST_32 =
        hex"bec5658e6ed61f5e37ae990e410c15d953b7ed6ee66405ea8022f294194f5e0a1b561224c2fd053fc69c4fc876cc20f9";
    bytes internal constant L1B_NEXT =
        hex"000102030405060708090a0b898a8b8c8d8e8f909a9b9ca6a7a8aeb1b2b3b4b5b6b7b8f4f9fa";
    bytes internal constant L2_PREFIX =
        hex"e559239c117cbf48189e033da6e7fcb86e029be21736167e95929f86212f28e9624adc51fafdfcb329f25fef4660a3e2";
    bytes internal constant L2_NEXT =
        hex"000102030405060708090a0b2425262728292a2b2c2d2e2f3031323334363738393a3b3c3d3e3f404142434445";
    uint256 internal constant L2_ROWS = 32768;
    uint256 internal constant L2_MAIN = 70;
    uint256 internal constant L2_OOD = 123;
    uint256 internal constant L2_RESIDUALS = 116;
    uint256 internal constant L2_BLOWUP = 512;
    uint256 internal constant L2_QUERIES = 17;
    uint256 internal constant L2_GRINDING = 29;
    uint256 internal constant L2_ARITY = 8;
    uint256 internal constant L2_FINAL_LEN = 65;
    uint256 internal constant L1B_CONTEXT_BYTES = 9032;
    bytes32 internal constant PROGRAM_ID = 0xbbbd2665219018f248fb1c9f4dada14c3af0b44de983362fd56beb883735ed56;

    bytes internal constant ROUNDS =
        hex"13dcf33aba214f4630b3b654a1da6d831fc634ada6159b56937459964dc03466edd2ef2ca7949924ede9affde0e22f68"
        hex"8515b9d6bac9282d6b5c07b4e9e900d81ec66368838c8a089042367d80d1fbab400283564a3c37994a00be0466bca75e"
        hex"7913beee58e3817ff545e88532237d9022f8cb87360420056f04990e247a2623fe22e87ba37c38cdd20e32c85ffe2815"
        hex"117227674048fe734e9fb7ea98a6b145e0866c232b8af08b00bbc779168849647031c0fb990d7116240a9e87cf35108f"
        hex"2e6363a5a12244b35e1c3787d1b5011c4132660e2a196e8b3a013b648d3d4327f79839f49888ea43fe85658ebafe1439"
        hex"b6889825a14240bd578453605541382b4508cda8f6b63ce99c3ef35848684c910812bde23c87178cfe49638f7f722c14"
        hex"8e3f688ce885cbf5b8e110acf746a87db4b2e8973a6dabef9e714c5da3d462ec6438f9033d3d0c1524312f7cf1a27199"
        hex"23f843bb47acbf719183f11a34be9f01839062fbb9d45dbf24b56e7e6c2e43fae1683da61c962a72a95c63971a19bfa7"
        hex"4adf842aa75d4316f8fbb871aa4ab4eb68e85b6eb2dd6aeb07a0b06b2d270380d94e0228bd282de48bdd91d3250c5278"
        hex"209c68b88bba778fb5e18cdab77f3877b296a3e808da93fa8370ecbda11a327e3f9075283775dad8b78095bb23c6aa84"
        hex"3f36b9fe72ad4e5f69bc96780b10b5533f1d341f2eb7b8814e939e9815838818da366b3ae2a31604bc89db1e7287d509"
        hex"6102f411f9ef565958725c5e7ac1f0ab0df5856c798883e7f7bb62a8da4c961bc68be7c94882a24daf996d5d5cdaedd9"
        hex"9717f025e7daf6a56436679e6e7216f48a223d99047af267bb512e35a133ba9afbbf44097671aa03f04058ebf6811e61"
        hex"5cca84703fac7ffb9b55c7945de6469f8e05bf09808e934f2ea900de876307d77748fff2b38dfb896b99a676dd3b5d81"
        hex"ac4bb7c627cf7c13adb6ebe5e9e2f5ba2d33378cafa24ae31e5b73807543f8c209208814bfebb10f782e64b6bb5b93dd"
        hex"add5a48eac90b50fadd4c54c736ea4b1d58dbb86ed817fd86d5ed1a533f34ddd28686aa3e36b7cb9591abd3476689f36"
        hex"047d766678f13875a2a11112625f5b4921fd10a3f8304958f9b40711443b0280d2697eb8b2bde88e3493790b51731b3f"
        hex"11caf9dd737640237acfb8f72878164e744ec4db23cefc261e00e58f422c634021dd28d906a62ddaf32a46ab5f465b5f"
        hex"bfce13201f3f7e6bf30d2e7adb5304e2ecdf4ee4abad48e9f94e82182d3950194ee52e3744d887c5a1341c7cac0083b2"
        hex"2302fb26c30c834aaea3c587273bf7d3f798e24961823ec7962deba3e9a2cd94";

    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant WIDE = 0x1fffffffffffffffffffff;

    function validInput(bytes calldata context, uint256 m, uint256 z) internal pure returns (bool) {
        return context.length == L1B_CONTEXT_BYTES && (m == 4 || m == 16 || m == 32) && uint64(z) != 0;
    }

    function openings(bytes calldata context) internal pure returns (bytes calldata) {
        return context[336:7464];
    }

    function traceBits(uint256 m) internal pure returns (uint256) {
        return m == 4 ? 15 : m == 16 ? 17 : 18;
    }

    function prepare(
        uint256[] memory r,
        bytes calldata context,
        uint256 m,
        uint256 z,
        uint256 gamma,
        uint256 beta,
        uint256 publicEval
    ) internal pure {
        loadWide(r, openings(context));
        r[297] = wide(z);
        r[298] = wide(gamma);
        r[299] = wide(beta);
        r[300] = wide(publicEval);
        r[301] = m << 170;
        r[302] = uint256(m == 4 ? 0x158ee068c8241329 : m == 16 ? 0xcc9e5a57b8343b3f : 0x22e1fbf03f8b95d6) << 170;
    }

    // Reserve the register file at its fixed address without clearing it. The
    // evaluators allocate it first and store every register before reading it.
    function allocate(uint256 words) internal pure returns (uint256[] memory r) {
        assembly ("memory-safe") {
            if iszero(eq(mload(64), 128)) { revert(0, 0) }
            r := 128
            mstore(r, words)
            mstore(64, add(160, shl(5, words)))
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
            let src := ood.offset
            let end := add(src, ood.length)
            for {} iszero(gt(add(src, 96), end)) { src := add(src, 96) } {
                mstore(d, open(src))
                mstore(add(d, 32), open(add(src, 24)))
                mstore(add(d, 64), open(add(src, 48)))
                mstore(add(d, 96), open(add(src, 72)))
                d := add(d, 128)
            }
            for {} lt(src, end) { src := add(src, 24) } {
                mstore(d, open(src))
                d := add(d, 32)
            }
        }
    }

    // Techniques adapted from MuncleUscles/pq-ratchets (#983, #984, #988, #990, MIT).
    function isCanonicalFp3(uint256 value) internal pure returns (bool valid) {
        assembly ("memory-safe") {
            // Subtract from three packed copies of P - 1. The lowest limb
            // exceeding P - 1 borrows from the next limb, flipping its low
            // bit relative to value because every bound limb is even.
            let bound := 0xffffffff00000000ffffffff00000000ffffffff00000000
            let borrows := 0x1000000000000000100000000000000010000000000000000
            valid := iszero(or(shr(192, value), and(xor(sub(bound, value), value), borrows)))
        }
    }

    // Horner on eight low-to-high chunks, then multiply by zn - 1.
    function quotient8(bytes calldata ood, uint256 start, uint256 zn) internal pure returns (uint256 value) {
        assembly ("memory-safe") {
            let d := add(ood.offset, mul(24, start))
            let x := shr(128, zn)
            let y := and(shr(64, zn), MASK)
            let z := and(zn, MASK)
            let twiceY := shl(1, y)
            let twiceZ := shl(1, z)
            let c := calldataload(add(d, 168))
            let a := shr(192, c)
            let b := and(shr(128, c), MASK)
            c := and(shr(64, c), MASK)
            // squareN supplies 64-bit zn limbs. With M = 2^64 - 1,
            // one step bounds (a,b,c) by (5M^2+M, 4M^2+M, 3M^2+M).
            // The second step is at most 19M^3+5M^2+M < 2^197.
            for { let ptr := add(d, 168) } gt(ptr, add(d, 24)) {} {
                ptr := sub(ptr, 48)
                {
                    let k := calldataload(add(ptr, 24))
                    let u := add(shr(192, k), add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY)))
                    let h := add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)))
                    c := add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                    a := u
                    b := h
                }
                {
                    let k := calldataload(ptr)
                    let u := mod(add(shr(192, k), add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY))), P)
                    let h := mod(add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ))), P)
                    c := mod(add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                    a := u
                    b := h
                }
            }
            {
                let k := calldataload(d)
                let u := add(shr(192, k), add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY)))
                let h := add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)))
                c := add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                // x + P - 1 <= 2M, so the final product is at most
                // 24M^3+6M^2 < 2^197 even without reducing x first.
                x := add(x, sub(P, 1))
                value := or(shl(128,
                    mod(add(add(mul(u, x), mul(h, twiceZ)), mul(c, twiceY)), P)), or(shl(64,
                    mod(add(add(mul(u, y), mul(h, x)), mul(c, twiceZ)), P)),
                    mod(add(add(mul(u, z), mul(h, y)), mul(c, x)), P)))
            }
        }
    }

    function checkFold(uint256 base, uint256 quorum, uint256 rhs, uint256 alpha) internal pure returns (bool valid) {
        assembly ("memory-safe") {
            function wide(a, b, c) -> v { v := or(shl(170, a), or(shl(85, b), c)) }
            function expand(v) -> u { u := or(shl(170,shr(128, v)),or(shl(85, and(shr(64, v), MASK)), and(v, MASK))) }
            function reduce(v) -> u {
                u := or(shl(170,mod(shr(170, v), P)),or(shl(85, mod(and(shr(85, v), WIDE), P)), mod(and(v, WIDE), P)))
            }
            function narrow(v) -> u {
                u := or(shl(128, mod(shr(170, v), P)), or(shl(64, mod(and(shr(85, v), WIDE), P)), mod(and(v, WIDE), P)))
            }
            function times(v, w) -> result {
                // Keep one shared multiplier under the legacy optimizer.
                if iszero(v) { leave }
                let a := shr(170, v)
                let b := and(shr(85, v), WIDE)
                let c := and(v, WIDE)
                let x := shr(170, w)
                let y := and(shr(85, w), WIDE)
                let z := and(w, WIDE)
                result := or(shl(170,
                    mod(add(mul(a, x), shl(1, add(mul(b, z), mul(c, y)))), P)),or(shl(85,
                    mod(add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z))), P)),
                    mod(add(add(mul(a, z), mul(b, y)), mul(c, x)), P)))
            }
            let power := shl(170, 1)
            alpha := expand(alpha)
            for { let e := 249 } e { e := shr(1, e) } {
                if and(e, 1) { power := times(power, alpha) }
                alpha := times(alpha, alpha)
            }
            valid := eq(narrow(add(expand(base), times(power, expand(quorum)))), rhs)
        }
    }
    // forgefmt: disable-end
}
