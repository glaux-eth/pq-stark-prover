// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

library QuorumRuntime {
    bytes32 internal constant PROGRAM_ID = 0xb885ee0bba72d586f189e922bfd765e93d262d20153fedc8f7be30ea3ba0ba7a;

    bytes32 internal constant TRANSCRIPT_HASH = 0x7ee4cb2b8bfe3ff0afe124b5db8b243da63514ab6905765b9e4b30699579521c;
    bytes32 internal constant WRAP_BINDING_HASH = 0x59a4d86765451c91853cf84e6509d70ac2968884b802487b36bbc36ec80489e9;
    bytes32 internal constant WRAP_AIR_HASH = 0xa9bfac23dd8bcf79ab2c7bf2a83e992abb0338706c34cffd1c5857a1205fcdf4;
    bytes32 internal constant REC_HASH = 0xabe4cfc257a24a1de9141380b192be98a8a83ba4ac256e796f915c7186a7f29a;
    bytes32 internal constant FOLD_HASH = 0xc69c97c362a610dc4810b2e4b3cba5800f1bfb5a16327c86338261a4c56de1e6;
}
