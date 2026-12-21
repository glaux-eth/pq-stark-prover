// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

library QuorumPrecomputed {
    // forgefmt: disable-start
    bytes internal constant QUORUM_VK_4 =
        hex"b9f8b4d24a3942cc708186aceffd49dc09a8a7710f15b730a8da2c93cfe0cbcf45c231990fed6491ffdb707fe1d5d403";
    bytes internal constant QUORUM_L1B_VK_DIGEST_4 =
        hex"f718f0dc162f3e3097c8f4a2fd93e7772dca898895a2e1da283586f8dc7d5d28a421e5712e9b9320a07d025b17b2bb56";
    bytes internal constant QUORUM_VK_16 =
        hex"b2e8cf27efd8028a615b78e7c0688f8d694b1e297b157a11626266e4ea8d0b0b9d706f350b20e3f8efc02dba7cb13335";
    bytes internal constant QUORUM_L1B_VK_DIGEST_16 =
        hex"fc84417bf38f6647517fddb3d94a046474ff82a0a676f02e8811a762677fc403b8193a520f63d2bb9b71d76819113c55";
    bytes internal constant QUORUM_VK_32 =
        hex"5d7fa32a17c7c6badcb89a45b772d7af2317721f84099056fe22a8c7be2c56510f88589140e9729abd586f1d424a19b4";
    bytes internal constant QUORUM_L1B_VK_DIGEST_32 =
        hex"1ef0f67a7854b05d1288897585823d5a4a81c3c924850519b355ed3bfa9dc101ee68890db45eb99a4bef0f21129c5307";
    bytes internal constant L1B_NEXT =
        hex"000102030405060708090a0b898a8b8c8d8e8f909a9b9ca6a7a8aeb1b2b3b4b5b6b7b8f4f9fa";
    bytes internal constant L2_PREFIX =
        hex"7a38f9d1f4468ba5a751370b58bf024bbc01598a9bc7211302a4002c1696a1d801739fe8a17a8825a7393a81304a3557";
    bytes internal constant L2_NEXT =
        hex"000102030405060708090a0b2425262728292a2b2c2d2e2f3031323334363738393a3b3c3d3e3f4041424344";
    uint256 internal constant L2_ROWS = 32768;
    uint256 internal constant L2_MAIN = 69;
    uint256 internal constant L2_OOD = 120;
    uint256 internal constant L2_RESIDUALS = 114;
    uint256 internal constant L2_BLOWUP = 512;
    uint256 internal constant L2_QUERIES = 17;
    uint256 internal constant L2_GRINDING = 29;
    uint256 internal constant L2_ARITY = 8;
    uint256 internal constant L2_FINAL_LEN = 64;
    uint256 internal constant L1B_CONTEXT_BYTES = 8984;
    bytes32 internal constant PROGRAM_ID = 0xffdeeeeb3449936c0291c21100b7e37b248a49ec0aabda321c48168d56925390;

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
        return context[336:7440];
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
        r[296] = wide(z);
        r[297] = wide(gamma);
        r[298] = wide(beta);
        r[299] = wide(publicEval);
        r[300] = m << 170;
        r[301] = uint256(m == 4 ? 0x158ee068c8241329 : m == 16 ? 0xcc9e5a57b8343b3f : 0x22e1fbf03f8b95d6) << 170;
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
            for { let src := ood.offset } lt(src, add(ood.offset, ood.length)) { src := add(src, 96) } {
                mstore(d, open(src))
                mstore(add(d, 32), open(add(src, 24)))
                mstore(add(d, 64), open(add(src, 48)))
                mstore(add(d, 96), open(add(src, 72)))
                d := add(d, 128)
            }
        }
    }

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
            for { let e := 247 } e { e := shr(1, e) } {
                if and(e, 1) { power := times(power, alpha) }
                alpha := times(alpha, alpha)
            }
            valid := eq(narrow(add(expand(base), times(power, expand(quorum)))), rhs)
        }
    }
    // forgefmt: disable-end
}
