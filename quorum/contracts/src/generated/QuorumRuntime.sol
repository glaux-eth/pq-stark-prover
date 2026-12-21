// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

library QuorumRuntime {
    bytes32 internal constant PROGRAM_ID = 0xffdeeeeb3449936c0291c21100b7e37b248a49ec0aabda321c48168d56925390;

    bytes32 internal constant TRANSCRIPT_HASH = 0xc0dc9b3385a6fc8154a244aac4d6c8cefa87deb9729959412491265701577eba;
    bytes32 internal constant WRAP_BINDING_HASH = 0x6b4e7e13f5cea21ea05de65735870601dc46269f709c2b66922c5475be81e4a7;
    bytes32 internal constant WRAP_AIR_HASH = 0xa9bfac23dd8bcf79ab2c7bf2a83e992abb0338706c34cffd1c5857a1205fcdf4;
    bytes32 internal constant REC_HASH = 0x90081c00fd1d6b61d278219f75e96613e157830b7ea43b4166721be12744858c;
    bytes32 internal constant FOLD_HASH = 0x766a4823fab6806c8f56225424302c728ebb90bb6f4aee80f719d593c9dd558c;
}
