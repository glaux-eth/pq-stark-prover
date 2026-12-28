# Security policy

This repository contains **unaudited research software**. Use it only for local testing and testnets, with test keys. **Do not use real funds.**

**Safe 1.5.0 fund-lock warning (#128).** Do not deploy either `Fp4Compact128` signer (V1 or V2) as the sole owner on a chain with Osaka's EIP-7825 `16,777,216` transaction gas cap. If `execTransaction` needs more gas than the cap allows, the Safe can lock its funds. [Signer deployment warning](quorum/examples/fp4-erc8569/README.md)

## Reporting security issues

Report suspected vulnerabilities privately to glaux-eth@protonmail.com. You can also use **Report a vulnerability** in the repository's Security tab when available. Include the affected commit or release tag, reproduction steps with synthetic inputs, and the observed impact. For deployed contracts, include the chain ID and contract address. Please keep details private until a fix or disclosure date is agreed.

## Scope (`v1.2.0`)

Please report issues across all components:

- The historical core prover and Solidity verifier are preserved at the `v0.3.1` tag. The Solidity sources under `contracts/src/` are identical in `v0.3.1` and `v1.2.0`. The historical Ethereum Mainnet verifier and aggregator demonstrate batch verification only. Do not rely on them to authorize transfers or upgrades. [Mainnet evidence](docs/evidence-v3.md#ethereum-mainnet-demonstration)
- The `1.2.x` six-scheme post-quantum suite covers **direct Solidity ERC-8569 verifiers** and **recursive STARK L2 verifiers** with `C16` fixtures. [Scheme comparison](docs/pq-signature-comparison.md)
- The separately hardened `MergeTreeL2Verifier`, which aggregates externally authenticated records. [Merge Tree L2](quorum/docs/merge-tree-l2.md)
- The separate experimental `P2SPX-C-GL8-128s` signature scheme, which has a pending security proof.

| Quorum scheme (`SCHEME_ID`) | Standard / status | Key security note |
| --- | --- | --- |
| `SLH-DSA-SHA2-128s` (`0x01`) | NIST FIPS 205, stateless | Baseline hash-based scheme (SHA-256). |
| `leanSPHINCS-160` (`0x02`) | Non-NIST draft, stateless within key budget | Keccak-based. The [standard stateless signing profile](crates/balanced-fors/README.md#capacity) has a budget of 130,687 signatures per key. |
| `Falcon-512` (`0x03`) | Round-3 padded, stateless | Pre-standard (NIST FN-DSA pending). Direct quorum fixtures use distinct Round-3 keys (`v1.0.0` fixtures); the `C16` L2 fixture uses one KAT approval with inactive padding. |
| `ML-DSA-65` (`0x04`) | NIST FIPS 204, stateless | Module-lattice scheme (Category 3). |
| `Calendar-SHRINCS` (`0x05`) | **Experimental**, hybrid | **Stateful** fast path (`0x01`) with stateless `leanSPHINCS-160` fallback (`0x02`). |
| `leanXMSS` (`0x06`, `H = 32`) | Non-NIST Target-Sum XMSS, **strictly stateful** | No stateless fallback; unverified against upstream EIP-8310 test vectors. |

## Stateful scheme warnings

- **`Calendar-SHRINCS` (`0x05`, experimental).** The fast path (`0x01`) consumes one-time WOTS+C leaves. It requires durable write-before-sign storage, exclusive per-replica ownership, monotonic time, and crash/restore epoch quarantine. Reusing a leaf compromises signing key security. The fallback path (`0x02`) is a stateless `leanSPHINCS-160` signature.
- **`leanXMSS` (`0x06`, `H = 32`, `GoldilocksPoseidon2W12`).** Each 32-bit epoch under a public key selects a one-time key, with **no stateless fallback**. Signing two distinct messages at the same epoch under the same public key breaks unforgeability. Restoring a seed or backup on a second device, or rewinding a VM snapshot, can roll back the signer and cause epoch reuse. Neither the STARK proof nor stateless on-chain verification can detect off-chain state rollback. This implementation has not been checked against upstream EIP-8310 test vectors.
