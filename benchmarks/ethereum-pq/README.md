# Offline Ethereum PQ benchmark

From the repository root, reproduce the full benchmark with Python 3 and the standard library.

```sh
python3 scripts/bench_ethereum_pq.py --offline --suite full
```

The command verifies every pinned local input, including the byte count and SHA-256 of
[`vectors/slh/n128.bin`](../../vectors/slh/n128.bin). It writes `environment.json`,
`inputs.json`, `measurements.jsonl`, `results.json`, `results.csv`, `report.md` and
`checksums.sha256` under `target/ethereum-pq-bench/latest`. Outputs are deterministic for
the same inputs, options and environment fields. The scripts use local evidence and
require no RPC, network access, signing keys, Rust toolchain or third-party Python packages.

```sh
python3 scripts/verify_benchmark_manifest.py --offline
python3 scripts/check_benchmark_report.py --input target/ethereum-pq-bench/latest/results.json --strict
```

## Evidence columns

| A · pq-stark-prover and quorum | B · Raw EVM PQ verifiers | C · EIP-8288 and leanVM |
| --- | --- | --- |
| Mainnet package, local EVM fixtures, quorum testnet receipts and historical prover runs | Mainnet receipts, one-time MLDSA65 registration and upstream `evm run` figures | Draft protocol profiles and payload pricing scenarios |

- **A.** The `one-key-128` row records the Pure SLH-DSA-SHA2-128s Mainnet demonstration in block
  26640928, chain ID 1. The deployed v0.3.0 verifier was preserved in v0.3.1. The recorded totals
  give 24,203 verification gas and 38,277 submission gas per signature, both rounded up. The
  `key_regime` value `one-key` denotes key reuse across synthetic digests. `distinct-keys`
  denotes the separate direct quorum receipts, local Safe nine-approval fixture and historical solo
  leanXMSS C16 run. The quorum rows cover leanSPHINCS-160 on Ethereum, Base and OP Sepolia.
  The Arbitrum Sepolia receipts are omitted because their 240,693 and 453,479 gas totals fall
  below the EIP-7623 floor. The C64 and C128 capacity fixtures use repeated inactive groups
  and are also omitted.
  [Mainnet evidence](../../docs/evidence-v3.md) · [Quorum receipts](../../quorum/reports/v1-testnet/README.md)
- **B.** The label `mainnet-tx` includes the receipt, transaction hash and block. The verification
  totals exclude the separate registration transactions. `upstream-readme-evm-run` covers
  execution-only figures, including undeployed FNDSA512. `single-key` identifies individual
  verifier calls and the two registration parts for one key. [Source pins](upstream/sources.json)
- **C.** Every row has `measurement_class = "protocol-model"`. EIP-8288 master describes
  dependency frames. PR #13057 describes proof frames and specifies a 1 MiB dependency-proof
  limit, which the benchmark uses as its payload pricing scenario. PR #12667 covers committed
  verification keys, and PR #12323 covers aggregation circuit properties. leanVM
  `bindings-v0.27.1` uses protocol version 18. `MergeTreeL2` aggregates proofs only.
  [Profiles](models/eip8288-profiles.json)

| EIP-8288 draft profile | Commit from the [upstream lock](../../vectors/eip8288/upstream-lock.json) |
| --- | --- |
| Master | `f24ee0a7e7fe8e302bb05309d3bab861400f7e2e` |
| PR #13057 | `871538db79532fb54bd238daea741a584f01837a` |
| PR #12667 | `11b66caa80d8a69604271e2bc55e07d3938ce79d` |
| PR #12323 | `b306efcefafa3c423967de391b52d00c735d45ab` |

## Calldata floor models

| Schedule | Base gas | Gas per zero byte | Gas per nonzero byte |
| --- | ---: | ---: | ---: |
| EIP-7623 | 21,000 | 10 | 40 |
| Post-Osaka Ethereum Sepolia | 15,000 | 64 | 64 |

Both floor totals appear wherever calldata applies. The 40 gas/B figure prices the actual
byte mix when available and uses an all-nonzero upper bound otherwise. Column A's Mainnet
evidence records the signed RLP size, which is an upper bound on the unavailable calldata
size. The 64 gas/B Sepolia model charges the same for zero and nonzero bytes. The live
leanSPHINCS-160 testnet receipts report 478,104 gas on Ethereum Sepolia and 305,580 on
Base and OP Sepolia for identical 7,236-byte calldata in the 1-signature case.
The floor is a threshold. A modeled transaction total, where execution is known, takes
the greater of the floor and the standard calldata charge plus execution and base gas.
Both rows with a modeled 64 gas/B total are floor-bound. The model is not calibrated for
execution-bound transactions. The recorded direct ones cost 5,600 gas less on Ethereum
Sepolia than on Base Sepolia, while the two base charges differ by 6,000.
Recorded receipt totals come directly from the evidence.
[Parameters](models/eip7623.json) · [Repricing receipts](../../quorum/reports/v1-testnet/README.md#direct-4-chain-results-and-ethereum-sepolia-calldata-repricing)

## Suites

- `replay` exercises all three evidence columns. `full` also includes the two historical prover rows.
- `raw-evm` selects column B. `eip8288` selects column C.
- `prover` selects column A with historical prover timings and records local `pqsp`
  and Cargo availability as booleans. `--dry-run-prover` records an explicit dry run.
  Both modes finish with bounded replay and invoke neither binary nor Cargo.
- `--include-experimental r30` adds R30 PORS to a dedicated experimental section in
  JSON and Markdown, with status `experimental/unfrozen-external`. The external numbers
  come from an unfrozen external R30 report not vendored in this repository. R30 PORS and
  `crates/balanced-fors` (leanSPHINCS-160) are separate candidates.

The [manifest](manifest.json) pins byte sizes and SHA-256 digests for local artifacts. A change
to a pinned file, including the root `README.md`, must update its manifest entry too. The
[source registry](upstream/sources.json) records upstream commit IDs for the draft profiles. The
[result schema](schema/result-v1.schema.json) describes the machine-readable output.
