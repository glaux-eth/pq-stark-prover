# Local v1 measurements

> **Legacy / P2SPX v1.** Superseded by the FIPS 205 Mainnet profile; see [SLH-DSA recursion](slh-recursion.md) and [v3 measurements](evidence-v3.md).

The [vectors](../vectors/v1/manifest.json) contain scheme 3 proofs with B = 16, q = 19 and 24 grinding bits. Each passed native verification and the deployed Solidity verifier on both local hardforks. Repeating generation produced identical binaries, manifest and Solidity metadata.

## Native results

The offline Rust workspace release suite passed 33 tests and ignored one by default. The separate `--ignored` run passed the extended three- and four-signer test, bringing the total to 34.

One release run on arm64 macOS with Rust 1.100.1, eight available CPUs and the prover’s `std` feature enabled. [xtask](../xtask/src/vectors.rs) times `prove_batch` after signing, then times one `verify_batch_proof` call. Proving includes trace construction, fixed-column preprocessing, commitments, grinding and serialization. Timings vary with machine load and the first valid nonce.

| Vector | Ops | Signers | N | Proof bytes | Prove (s) | Verify (µs) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| n1_single_op | 1 | 1 | 1 | 76,026 | 4.1080 | 675.709 |
| n2_two_signer_op | 1 | 2 | 2 | 81,279 | 4.0189 | 747.542 |
| n3_non_pow2 | 3 | 3 | 4 | 82,538 | 9.3332 | 749.625 |
| n4_four_ops | 4 | 4 | 4 | 85,088 | 8.7873 | 731.208 |

## EVM results

Foundry 1.7.1 reported `prague` and `osaka` through `vm.getEvmVersion()`. Both builds used solc 0.8.28, 10,000 optimizer runs, legacy code generation and no CBOR metadata. This compiler targets Prague in both artifacts. All 70 tests across six suites passed on each execution hardfork, including 55 negative verifier tests.

| Production artifact | Prague bytes | Osaka bytes | Byte-identical |
| --- | ---: | ---: | --- |
| P2SpxBatchVerifier | 14,264 | 14,264 | yes |
| P2SpxAirEval | 9,482 | 9,482 | yes |
| BatchBridge, GoldilocksExt2, KeccakMultiproof, P2SpxPrecomputed (each) | 31 | 31 | yes |
| IStarkBatchVerifier | 0 | 0 | yes |

[Size checks](../contracts/test/SizeAndBytecodeParity.t.sol) compare compiler runtime artifacts before immutable substitution and measure both deployed contracts against the 24,576-byte limit. Internal libraries need no separate deployment. The verifier checks the helper’s code hash against the compiled runtime in its constructor.

The [Rust collision test](../crates/prover/src/tests.rs) constructs a [four-slot preprocessed opening](../vectors/preprocessed-n4.hex) for queries 7, 2²⁰ + 6 and 2²⁰ + 7. Both Rust and the [Solidity harness](../contracts/test/PreprocessedCollision.t.sol) authenticate rows 6 and 7 against the pinned N = 4 root. The first and last queries reuse the same 304-byte row at index 7.

### Direct verifier call

The [vector tests](../contracts/test/P2SpxBatchVerifierVectors.t.sol) read execution gas from `vm.lastCallGas()` immediately after the verifier returns. The floor and transaction columns are calculated locally from the complete ABI calldata including selector, public hash, offset, length and padding. Under [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623#specification), let T equal the number of zero bytes plus four times the number of nonzero bytes. The floor is 21,000 + 10T. The direct transaction cost is the larger of that floor and 21,000 + 4T + execution gas. The execution term dominates in every case.

| Signers | Prague execution | Osaka execution | Floor on both | Prague tx | Osaka tx |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 6,220,586 | 6,220,586 | 3,020,830 | 7,441,518 | 7,441,518 |
| 2 | 6,618,247 | 6,618,247 | 3,232,640 | 7,923,903 | 7,923,903 |
| 3 | 6,814,177 | 6,814,177 | 3,303,820 | 8,148,305 | 8,148,305 |
| 4 | 6,904,322 | 6,904,322 | 3,404,550 | 8,278,742 | 8,278,742 |

### ERC-4337 v0.7 integration

The [integration fixture](../contracts/test/E2EAggregatorEntryPoint.t.sol) installs the test account, aggregator and mock EntryPoint runtimes at the deterministic addresses in each header. It registers a real proof, checks each account’s enrolled key set, validates the aggregated operations and executes each account once. The fixture rejects a changed operation, a changed four-leaf path, a duplicate header, a changed sequence with the original proof and reused account nonces. Registration tracks distinct header hashes. Sequence numbers are bound by the proof and do not impose a global submission order.

The mock EntryPoint rejects a replay with `InvalidNonce()`. Each call used the same gas on both forks.

| Ops | Signers | `submitBatch` | `handleAggregatedOps` | Prague sum | Osaka sum |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 6,301,970 | 67,373 | 6,369,343 | 6,369,343 |
| 1 | 2 | 6,702,222 | 67,834 | 6,770,056 | 6,770,056 |
| 3 | 3 | 6,898,800 | 198,975 | 7,097,775 | 7,097,775 |
| 4 | 4 | 6,990,243 | 264,189 | 7,254,432 | 7,254,432 |

These are callee execution costs within one Foundry test per batch. Accesses may be warm. The sums exclude setup, standalone signature queries and transaction overhead. The mock covers validation and execution without bundler accounting, deposits or paymaster processing.

## Reproduction

Run from the repository root with the pinned Rust and Foundry tools installed and solc 0.8.28 cached. These checks use the committed proofs.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release --offline
cargo test --workspace --release --offline -- --ignored
cd contracts
forge fmt --check
forge build --offline --force
FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --force --out out-osaka --cache-path cache/osaka
forge test --offline -vv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka -vv
```

To reproduce the native timings separately, run the generators from the repository root. The first rebuilds both native and Solidity keys. The second regenerates the signed statements and proofs from public test seeds.

```sh
cargo run --release -p xtask -- precomputed
cargo run --release -p xtask -- vectors
git diff --exit-code -- crates/prover/src/roots.rs contracts/src/generated contracts/test/generated vectors/v1
```
