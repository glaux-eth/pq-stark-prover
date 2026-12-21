// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

library QuorumRuntime {
    bytes32 internal constant PROGRAM_ID = 0xbbbd2665219018f248fb1c9f4dada14c3af0b44de983362fd56beb883735ed56;

    bytes32 internal constant TRANSCRIPT_HASH = 0x5f31ffc8676453d1eef436631d8dbecba24350e369c0328b8db07359321e8274;
    bytes32 internal constant WRAP_BINDING_HASH = 0x3f81e90609e1bfbdd8a7fc0fc98a7ea93c5b07672e1992bb6b6e712defe0ecb4;
    bytes32 internal constant WRAP_AIR_HASH = 0x6cf14f27d8006d24943628042063a7b175e6d976c2f23ef9f65cc69625429029;
    bytes32 internal constant REC_HASH = 0xe1bf26fa8ec7e9dc9c8008725d4cc7d51b38a9a6489c9878e5bb093e96c1b8f4;
    bytes32 internal constant FOLD_HASH = 0xfb9fcec4c19713febaf8f80c1aa377cb8caf5240a483a9598990df001ebbd7d0;
}
