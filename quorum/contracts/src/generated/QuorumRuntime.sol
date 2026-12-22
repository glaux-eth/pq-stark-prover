// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

library QuorumRuntime {
    bytes32 internal constant PROGRAM_ID = 0xbbbd2665219018f248fb1c9f4dada14c3af0b44de983362fd56beb883735ed56;

    bytes32 internal constant TRANSCRIPT_HASH = 0x1573655264ddd9d682c64f99cd005d9938c2b058c476ee719a17d7752d134404;
    bytes32 internal constant WRAP_BINDING_HASH = 0x09f32df376c9f26429977058fc0584c080f1066ff8d8488155cbac35f9cd11e0;
    bytes32 internal constant WRAP_AIR_HASH = 0x597c6dabd3eb3baf59bed7edbb1432b6bb5f6873948e2764eaf9dcb7839f47db;
    bytes32 internal constant REC_HASH = 0x1c4135d3ac0b210b74a6831409b850388b64b6556b598c28ceb592ce176b8953;
    bytes32 internal constant FOLD_HASH = 0x494ef371b0b85f22a5322601ec83a46c2fe0d504a4d8f856faf24db7641445d6;
}
