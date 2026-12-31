# Security policy

This repository contains **unaudited research software**. Use it only for local testing and testnets, with test keys. **Do not use real funds.**

**Safe 1.5.0 fund-lock warning (#128).** Do not deploy either `Fp4Compact128` signer (V1 or V2) as the sole owner on a chain with Osaka's EIP-7825 `16,777,216` transaction gas cap. If `execTransaction` needs more gas than the cap allows, the Safe can lock its funds. [Signer deployment warning](quorum/examples/fp4-erc8569/README.md)

## Reporting security issues

Report suspected vulnerabilities privately to glaux-eth@protonmail.com or through **Report a vulnerability** in the repository's Security tab when available. Include the affected commit or release tag, reproduction steps with synthetic inputs, and the observed impact. For deployed contracts, include the chain ID and contract address. Please keep details private until a fix or disclosure date is agreed.

## Scope (`v2.0.0`)

Please report issues across all components:

- The historical core prover and Solidity verifier are preserved at the `v0.3.1` tag. The Solidity sources under `contracts/src/` match that tag. The historical Ethereum Mainnet verifier and aggregator demonstrate batch verification only. [Mainnet evidence](docs/evidence-v3.md#ethereum-mainnet-demonstration)
- The five active schemes below have direct Solidity and recursive STARK L2 verifiers with draft ERC-8569 adapters. [Scheme comparison](docs/pq-signature-comparison.md)
- The standalone [`crates/eip8288-adapter/`](crates/eip8288-adapter/) crate covers four pinned EIP-8288 draft profiles. Its vector coverage includes wire formats, commitments, and local models. The proof-frame profile delegates aggregate verification to a backend. [Compatibility notes](docs/eip8288-compatibility.md)
- The separately hardened `MergeTreeL2Verifier`, which aggregates externally authenticated records. [Merge Tree L2](quorum/docs/merge-tree-l2.md)
- The separate experimental `P2SPX-C-GL8-128s` signature scheme, which has a pending security proof.

| Quorum scheme (`SCHEME_ID`) | Standard / status | Key security note |
| --- | --- | --- |
| `SLH-DSA-SHA2-128s` (`0x01`) | NIST FIPS 205, stateless | Baseline hash-based scheme (SHA-256). |
| `leanSPHINCS-160` (`0x02`) | Non-NIST draft, stateless within key budget | Keccak-based. The [standard stateless signing profile](crates/balanced-fors/README.md#capacity) has a budget of 130,687 signatures per key. |
| `Falcon-512` (`0x03`) | Round-3 padded, stateless | Direct quorum fixtures use distinct Round-3 keys. The `C16` L2 fixture uses one Round-3 KAT approval with inactive padding. |
| `ML-DSA-65` (`0x04`) | NIST FIPS 204, stateless | Module-lattice scheme (Category 3). |
| `leanXMSS` (`0x06`, `H = 32`) | Non-NIST Target-Sum XMSS, **strictly stateful** | Requires unique signing epochs under each public key. |

Calendar-SHRINCS was retired in `v2.0.0`. Scheme ID `0x05` and its L2 program ID are reserved.

## Stateful scheme warnings

- **`leanXMSS` (`0x06`, `H = 32`, `GoldilocksPoseidon2W12`).** Each 32-bit epoch under a public key selects a one-time key, with **no stateless fallback**. Signing two distinct messages at the same epoch under the same public key breaks unforgeability. Restoring a seed or backup on a second device, or rewinding a VM snapshot, can roll back the signer and cause epoch reuse. Neither the STARK proof nor stateless on-chain verification can detect off-chain state rollback. This implementation has not been checked against upstream EIP-8310 test vectors.
