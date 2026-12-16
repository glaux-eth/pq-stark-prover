# Recursive SLH-DSA verifier measurements

The six [SLH-DSA-SHA2-128s fixtures](../vectors/slh) passed native verification, Solidity verification and batch registration. The 128-signature fixture used 3,110,856 verification gas and 4,940,029 total submission gas. Its Type 2 transaction occupied 107,544 bytes, leaving 23,528 bytes under the transaction size limit. All four release limits passed on Prague and Osaka.

| 128 signatures | Verification gas | Effective submission gas | Gas per signature, rounded up | RLP bytes |
| --- | ---: | ---: | ---: | ---: |
| Prague and Osaka | 3,110,856 | 4,940,029 | 38,594 | 107,544 |
| Limit | 3,500,000 | 5,000,000 | 39,000 | 131,072 |

## Transaction sizes

| Fixture | Signatures | Bridge bytes | Wire bytes | Proof including bridge | ABI calldata | Type 2 RLP bytes | Remaining bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `n5.bin` | 5 | 644 | 98,128 | 98,772 | 99,204 | 99,320 | 31,752 |
| `n16.bin` | 1 | 417 | 98,320 | 98,737 | 99,172 | 99,288 | 31,784 |
| `n16-distinct.bin` | 16 | 1,392 | 98,752 | 100,144 | 100,580 | 100,696 | 30,376 |
| `n64.bin` | 64 | 4,512 | 96,544 | 101,056 | 101,476 | 101,592 | 29,480 |
| `n128.bin` | 128 | 8,672 | 98,320 | 106,992 | 107,428 | 107,544 | 23,528 |
| `entrypoint.bin` | 1 | 417 | 97,120 | 97,537 | 97,988 | 98,104 | 32,968 |

The five-signature fixture contains four operations, with two keys on the first. The padded `n16.bin` fixture contains one operation. Each operation in the distinct-operation fixtures contains one key. The [test encoder](../contracts/test/E2EAggregatorEntryPointV2.t.sol) serializes the actual submission calldata in a representative envelope with chain ID one, nonce zero, priority and maximum fees of one and two gwei, gas limit 16,777,216, zero value, an empty access list and two 32-byte signature placeholders. The transactions ran locally.

## Isolated gas

Both profiles returned these measurements with Foundry 1.7.1 and Solidity 0.8.28. Gas per signature uses the number of real signatures.

| Fixture | `verifyProof` | `submitBatch` execution | Standard total | EIP-7623 floor | Effective total | Gas per signature, rounded up | `handleAggregatedOps` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `n5.bin` | 2,807,979 | 2,903,669 | 4,500,149 | 3,959,700 | 4,500,149 | 900,030 | — |
| `n16.bin` | 2,795,196 | 2,890,868 | 4,486,872 | 3,958,510 | 4,486,872 | 4,486,872 | — |
| `n16-distinct.bin` | 2,822,155 | 2,918,633 | 4,537,513 | 4,015,700 | 4,537,513 | 283,595 | — |
| `n64.bin` | 2,953,875 | 3,050,871 | 4,684,555 | 4,052,710 | 4,684,555 | 73,197 | — |
| `n128.bin` | 3,110,856 | 3,211,365 | 4,940,029 | 4,290,160 | 4,940,029 | 38,594 | — |
| `entrypoint.bin` | 2,807,692 | 2,902,692 | 4,480,292 | 3,912,500 | 4,480,292 | 4,480,292 | 103,817 |

The verifier value measures the static call. Under isolation the submission call includes intrinsic gas. For calldata cost units `T = zero_bytes + 4 * nonzero_bytes`, standard gas is `21000 + 4 * T + execution`. The floor is `21000 + 10 * T`. Effective gas is the greater of those totals. The release gate applies the per-signature limit to the 128-signature fixture.

The [mock v0.7 EntryPoint test](../contracts/test/E2EAggregatorEntryPointSlh.t.sol) registers `entrypoint.bin`, validates the enrolled key set, executes the packed operation and rejects nonce replay. The `handleAggregatedOps` value measures that separate isolated call. The other fixtures use synthetic operation hashes and exercise verification and registration. The distinct-operation fixtures use one deterministic key across distinct digests. The bridge reuses the validated key-set hash for consecutive single-key operations using that key. Key distribution affects the gas measured for a batch.

The bridge tests recompute the Merkle root and header hash for equal keys, decreasing key IDs and excess signature slots. The deployment test copies the verifier runtime to an address with empty storage and checks that the aggregator constructor rejects it.

## Deployed bytecode

Both profiles use optimization with 10,000 runs, `via_ir = false` and metadata disabled. The scanner compares the compiled artifacts, checks each runtime against the EIP-170 limit and follows source-mapped instructions to inspect external call sites.

| Contract | Runtime bytes | Remaining bytes |
| --- | ---: | ---: |
| `SlhRecursiveBatchVerifier` | 24,153 | 423 |
| `SlhWrapBindingAndAir` | 24,173 | 403 |
| `SlhRecAirEval` | 21,416 | 3,160 |
| `StarkBatchAggregatorSlh` | 8,721 | 15,855 |

```text
74 identical runtimes, 63 nonempty runtimes within EIP-170, 0 CLZ, 63 call-site scans, 0 MODEXP
```

The [deployment boundary](slh-recursion.md#solidity-and-test-vectors) checks evaluator code hashes in the verifier and aggregator constructors. The verifier checks them again on each proof call. The contracts are unaudited.

## Soundness

The classical Johnson-regime union bound uses the padded capacity. The five-signature fixture, the one-signature fixture, the distinct 16-operation fixture and the EntryPoint fixture use the 16-slot profile. The estimates include cleared denominators and lookup poles and exclude hash attacks and quantum reductions. The Rust generator reported the following values. See the [proof geometry](slh-recursion.md#proof-geometry) for the parameters.

```text
N=16 SLH union bits=101.820621
N=64 SLH union bits=101.637585
N=128 SLH union bits=101.424695
SlhRec native schedule ops=1148, residuals=247
```

## Reproduction

Use Rust 1.100.1, Foundry 1.7.1 and a locally cached Solidity 0.8.28 compiler. The vector check verifies the committed bundles and compares the decoded records to the deterministic inputs.

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo run --release --offline -p xtask -- slh-recursion-keys --check
cargo run --release --offline -p xtask -- precomputed-slh-recursive --check
cargo run --release --offline -p xtask -- slh-recursive-vectors --check
cargo test --workspace --release --offline
cd contracts
forge fmt --check
forge build --offline --force
FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --force --out out-osaka --cache-path cache/osaka
python3 check_runtime.py
forge test --offline
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka
python3 check_recursive_gas.py
```

The native vector check reported the following sizes.

```text
capacity=16 ops=4 wire=98128 total=98772
capacity=16 ops=1 wire=98320 total=98737
capacity=16 ops=1 wire=97120 total=97537
capacity=16 ops=16 wire=98752 total=100144
capacity=64 ops=64 wire=96544 total=101056
capacity=128 ops=128 wire=98320 total=106992
```

The full Solidity suite passed 383 tests across 27 suites on each fork, with zero failures and zero skips.
