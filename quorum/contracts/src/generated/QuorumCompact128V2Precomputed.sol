// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

library QuorumCompact128V2Precomputed {
    // forgefmt: disable-start
    bytes32 internal constant PROGRAM_ID = 0x4e224c6f566120062a886c358ee4166f71d3f688bbbbd9ba240678079efc86fd;
    bytes internal constant L2_PREFIX =
        hex"9891e8cb0e7250eec64dffe39aaa919efe02f115ec17b5505d9eccb9a6d23ccb21f6f2b46d8034130b53a51fabfb69af";
    uint8 internal constant PROFILE = 176;
    uint8 internal constant BITS = 26;
    uint8 internal constant GRIND = 28;
    uint256 internal constant BLOWUP = 2048;
    uint256 internal constant QUERIES = 19;
    uint256 internal constant ROUNDS = 3;
    uint256 internal constant FINAL_LEN = 129;
    uint256 internal constant OOD_START = 80;
    uint256 internal constant FRI_START = 3888;
    uint256 internal constant FINAL_START = 4008;
    uint256 internal constant NONCE = 8136;
    uint256 internal constant HEADER_BYTES = 8144;
    uint256 internal constant ROOT_26 = 17096174751763063430;
    uint256 internal constant ROOT_3 = 18446744069397807105;
    uint256 internal constant OMEGA4 = 281474976710656;
    uint256 internal constant OMEGA4_INV = 18446462594437873665;
    uint256 internal constant INV4 = 13835058052060938241;
    // forgefmt: disable-end
}
