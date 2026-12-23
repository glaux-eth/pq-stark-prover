// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

library QuorumFp4Runtime {
    bytes32 internal constant PROGRAM_ID = 0xe12a83e4b68d21e9213a8e489b53bec7e906ac60a4d55f804fb955b94d40963a;

    bytes32 internal constant TRANSCRIPT_HASH = 0x0aa5bce1b93205faf1e0c28e8fd7305916b2931b451769a46f329e10eb2793bc;
    bytes32 internal constant WRAP_BINDING_HASH = 0xde0244f09769679a8922a7d6b738e8c6bded4c33e018756966ddcce860416f03;
    bytes32 internal constant WRAP_AIR_HASH = 0x83dd42f7acc13bed99a1233618bae492a48da923a2019b25bba80f2490308c06;
    bytes32 internal constant REC_HASH = 0x8eed1838aba79520edb9233fa451df1a10d9c063548fb6bf6606ef383865cd6e;
    bytes32 internal constant FOLD_HASH = 0xe411046ea2638954ca2e6b11f71886d054ebe44e7398ba7757bab2854a380911;
    bytes32 internal constant WINDOW_EVAL_HASH = 0xa732fb37239cbc429478d7a834bfe2bf0b246cac9274c82a98a04b9291621ec1;
}
