// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

library QuorumRuntime {
    bytes32 internal constant PROGRAM_ID = 0xbbbd2665219018f248fb1c9f4dada14c3af0b44de983362fd56beb883735ed56;

    bytes32 internal constant TRANSCRIPT_HASH = 0x5f31ffc8676453d1eef436631d8dbecba24350e369c0328b8db07359321e8274;
    bytes32 internal constant WRAP_BINDING_HASH = 0xb6b15c3b319972b1703a836082418a15577b06d88574195ddb1810a261e04e83;
    bytes32 internal constant WRAP_AIR_HASH = 0x517830eeef3e62451e5127ad201f06f929c136903d95fd77cd02634b6a98b5e4;
    bytes32 internal constant REC_HASH = 0xc32822736ab7e20c3e4062a7cfc3e3f910b997e8a604a1789e1e0a390190fbde;
    bytes32 internal constant FOLD_HASH = 0x04ec9a6d0942f55742702b4703b95930190eab63b75efc5430cb78ffc3108e8a;
}
