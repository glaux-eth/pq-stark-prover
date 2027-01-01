# pq-stark-prover

**`pq-stark-prover` verified 128 FIPS 205 signatures in one Ethereum Mainnet transaction at 24,203 verification gas and 38,277 total transaction gas per signature.** The demo aggregated signatures on 128 distinct synthetic operation hashes under one key into a hash-only recursive STARK proof, with no pairings or trusted setup. The signed transaction was **105,842 B**, compared with **1,005,568 B** for the raw signatures alone. [Mainnet transaction](https://etherscan.io/tx/0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32) · [Measurements](docs/evidence-v3.md#ethereum-mainnet-demonstration)

In the repository’s direct SLH-DSA model, 17 raw signatures exceed Geth’s 128 KiB transaction-pool limit and 18 exceed Osaka’s 16,777,216 gas cap (EIP-7825). With all signature calldata priced as nonzero, the model costs about 25.7× the Mainnet demo’s total gas per signature. [Raw cost model](quorum/docs/security-council-profiles.md#modeled-transactions)

**`v2.0.0`** includes the following verification and benchmark tooling.

- **Zero-DKG STARK Quorum.** Up to 128 members generate independent keys without distributed key generation. A blinded proof checks a count- or weight-based approval policy. In the capacity-16 fixture model, the quorum first saves gas at five signers and calldata at 14 compared with direct SLH-DSA. [Quorum evidence](#zero-dkg-stark-quorum)
- **Five active schemes through one interface.** The direct Solidity and recursive STARK suites cover `SLH-DSA-SHA2-128s`, `leanSPHINCS-160`, `Falcon-512`, `ML-DSA-65`, and stateful `leanXMSS`. Each has adapters for `IQuorumVerifier` (draft ERC-8569, ERC-165 ID `0xcf61b5e4`). [Five-scheme comparison](#five-scheme-comparison-v200) · [Draft ERC-8569](https://github.com/ethereum/ERCs/pull/2400)
- **Format-preserving prover speedups.** Large FFTs and query work run in parallel, low-blowup Merkle trees cache 16-leaf group roots, and ML-DSA-65 reuses its L1a preprocessing. [Prover changes](#prover-throughput-improvements-and-hardware-expectations)
- **Standalone EIP-8288 draft adapter.** The crate supports `no_std` builds and covers four pinned draft profiles with 211 vectors. [Adapter scope](#eip-8288-draft-adapter)
- **Offline Ethereum PQ benchmark.** One Python command replays 23 rows across project results, raw EVM verifiers, and draft EIP-8288 models, with 40 and 64 gas/B floors wherever calldata applies. [Benchmark replay](#offline-ethereum-pq-benchmark)

[Five-scheme table](#five-scheme-comparison-v200) · [EIP-8288 adapter](#eip-8288-draft-adapter) · [Offline benchmark](#offline-ethereum-pq-benchmark) · [Live Testnet Receipts](quorum/reports/v1-testnet/README.md) · [Verify Mainnet](#verify-mainnet) · [Zero-DKG Quorum](#zero-dkg-stark-quorum) · [Try FIPS 205 offline](#try-it) · [Local E2E](#local-e2e-verified-rust--foundry-pragueosaka) · [Research](#research--spec-stage) · [Repository map](#repository-map) · [Changelog](CHANGELOG.md)

## Five-Scheme Comparison (`v2.0.0`)

Each scheme has a Goldilocks L0 STARK AIR, a direct Solidity suite, and a Solidity verifier for recursive STARK L2 proofs. The suites below compile with `via_ir = false` and produce byte-identical Prague and Osaka runtimes within the EIP-170 limit of 24,576 B, with no `SLOAD`, `SSTORE`, or `CLZ`. The SLH-DSA row and direct `leanSPHINCS-160` figures use `v0.8.0` benchmarks. Direct `Falcon-512` and `leanXMSS` use `v1.0.0` fixtures. The remaining figures use `v0.9.0` benchmarks. The `exec` figures cover execution and the `tx` totals include calldata under EIP-7623 (40 gas/B for nonzero bytes at the floor). Wire sizes cover the proof payload before ABI framing and the signed RLP envelope. Johnson bits report classical interactive proof bounds. [Full five-scheme comparison](docs/pq-signature-comparison.md)

| Scheme (`SCHEME_ID`) | Flags | Direct ERC-8569 (`1-sig` / `2-sig`) | STARK L2 (Prague == Osaka) | L2 Wire (B) |
| --- | --- | --- | --- | ---: |
| `SLH-DSA-SHA2-128s` (`0x01`, FIPS 205) | none | `858k` / `1.64M` exec (`1.01M` / `1.93M` est. tx) | `8.35M–8.38M` direct tx / `9.38M–9.42M` Safe 1.5.0 tx (`v0.8.0`, `C16`–`C128`, `129.20` Johnson bits) | `171,545–172,105` |
| `leanSPHINCS-160` (`0x02`, non-NIST draft) | none | `103k` / `204k` exec (`310k` / `592k` worst-case EIP-7623 tx) | `7.75M` direct exec / `9.98M` direct tx / `10.04M` ERC-8569 tx (`101.82` Johnson bits) | `138,483` |
| `Falcon-512` (`0x03`, Round-3) | none | `892k` / `1.68M` exec (`943k` / `1.76M` tx, distinct Round-3 keys, `v1.0.0` fixtures) | `~5.61M` direct exec / `~8.36M` direct tx / `~8.46M` ERC-8569 tx (`129.20` Johnson bits) | `171,536` |
| `ML-DSA-65` (`0x04`, FIPS 204) | none | `6.07M` / `12.08M` exec (`6.18M` / `12.28M` fixture tx) | `7.85M` direct exec / `10.08M` direct tx / `10.15M` ERC-8569 tx (`101.68` Johnson bits, 4 distinct signers) | `138,911` |
| `leanXMSS` (`0x06`, Poseidon2 `H = 32`) | **stateful** | `7.49M` / `14.97M` exec (`7.55M` / `15.08M` tx; projected above the EIP-7825 cap at `k = 3, 4`) | `10.76M` direct exec / `10.88M` ERC-8569 exec / `14.08M` worst-case ERC-8569 tx (`129.82` Johnson bits; `18.81 s` L0 for 16 distinct keys) | `198,760` |

- **Retired Calendar-SHRINCS.** The `v2.0.0` removal reserves scheme ID `0x05` and the retired L2 program ID. `leanXMSS` keeps `0x06`. The removed `quorum/examples/direct-calendar-shrincs/` suite and the benchmark crate remain available at their historical tags. [`v1.0.0` direct verifier](https://github.com/glaux-eth/pq-stark-prover/blob/v1.0.0/quorum/examples/direct-calendar-shrincs/README.md) · [`v0.7.0` benchmark](https://github.com/glaux-eth/pq-stark-prover/tree/v0.7.0/crates/calendar-shrincs-bench/)
- **Transaction size.** Each L2 proof in the table exceeds Geth's default `128 KiB` (`131,072 B`) limit for a signed transaction before ABI framing. Submission requires an ingress path that accepts the signed size. The reported L2 transaction gas totals are below Osaka's EIP-7825 gas limit cap of `16,777,216`. Nested calls can require a higher transaction gas limit than the gas used. The historical Mainnet batch fit in `105,842 B` signed, and the `v0.5.1` blinded `Fp3` controller fixture has a modeled signed size of `104,504 B`. [Mainnet evidence](docs/evidence-v3.md#ethereum-mainnet-demonstration) · [Quorum baseline](#zero-dkg-stark-quorum)
- **L2 fixtures.** SLH-DSA Single-Statement L2 covers `C16`, `C64`, and `C128` with repeated inactive witnesses. Its Safe figures use a test-only signer subclass to bind the fixture digest. The other four rows use `C16`. `leanSPHINCS-160` uses one approval with repeated inactive witnesses, `Falcon-512` one Round-3 KAT approval with inactive padding, `ML-DSA-65` four distinct signers, and `leanXMSS` 16 distinct keys. [Single-Statement L2 benchmarks](quorum/examples/single-l2-erc8569/README.md)
- **Direct gas accounting.** Falcon-512 (three distinct Round-3 keys), ML-DSA-65, and leanXMSS transaction totals use each fixture's actual calldata byte mix under `--isolate`. The ML-DSA model projects that direct `k = 3` exceeds the Osaka cap. [Direct benchmarks](docs/pq-signature-comparison.md#2-direct-solidity-verification-1-sig-and-2-sig-prague--osaka)
- **Ethereum Sepolia calldata floor.** The tested post-Osaka floor of `15,000 + 64 * bytes` matches the live direct `leanSPHINCS-160` receipts of `478,104` gas for one signature and `928,664` for two. [Direct Sepolia receipts](quorum/reports/v1-testnet/README.md#direct-4-chain-results-and-ethereum-sepolia-calldata-repricing)
- **`v1.0.0` live 4-chain testnet receipts.** All five active direct ERC-8569 suites (`40/40` active-scheme `distinct_keys` transactions across Ethereum, Base, OP, and Arbitrum Sepolia) and `Fp4Compact128V2` (`C64` at `16,232,380` gas / `121,113 B` RLP and `C128` at `16,381,483` gas / `120,729 B` RLP, both under `128 KiB`, on Ethereum Sepolia with repeated inactive groups) are confirmed on live testnets. [Live testnet receipts](quorum/reports/v1-testnet/README.md)
- **`leanXMSS` signer state.** The Goldilocks Poseidon2-W12 implementation requires a fresh epoch for each signature. See the security policy for rollback risks and EIP-8310 vector coverage. [Stateful scheme warning](SECURITY.md#stateful-scheme-warnings)

<a id="prover-hardware-and-latency-expectations"></a>

### Prover throughput improvements and hardware expectations

The `v2.0.0` prover update parallelizes large FFTs (`Fft::apply_threaded`), streaming Merkle reduction, and query evaluation in `stark-core` and `quorum-zk`. The grouped Merkle path (`commit_grouped`) retains 16-leaf group roots for coset trees with blowup at most 64 and at most `2^24` leaves. That covers the documented L0, L1a, and L1b profiles at `C16` and `C64`. The larger L2 profiles still retain coset roots only. ML-DSA-65 reuses the verifier key from `L1a::preprocess()` for L1b, and the root and quorum release profiles use thin LTO with `codegen-units = 1`. Poseidon2-W12 checks its round constants at compile time and retains multiplication-based diagonal evaluation. The release checks passed four `xtask --check` runs and matched regenerated parity proofs and the checked STARK key root byte for byte, with zero contract diffs. [Prover throughput PR](https://github.com/glaux-eth/pq-stark-prover/pull/135) · [Streaming Merkle details](quorum/docs/streaming-merkle-zk.md)

Direct on-chain verification requires no prover. Multi-core server or CI hardware suits CPU- and memory-intensive recursive STARK proving (`L0 -> L1 -> L2`). The historical runs below used an 8-core Apple Silicon laptop (`16 GiB` RAM, Darwin `arm64`, Rust release builds). The solo `leanXMSS` run completed a `C16` proof with 16 distinct keys in `237.3 s`. [Prover timing notes](quorum/README.md#prover-hardware-and-latency-expectations)

| Scheme / workload | Run mode | Active keys | L0 time | Run wall time | CPU time | Peak RSS | Outcome |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `leanXMSS` (`H = 32`, `C16`) | Solo | `16` distinct | `8.65 s` | `237.3 s` (`L1 178.1 s`, `L2 34.9 s`) | `1,114.5 s` | `1.73 GiB` | Completed through `L2` |
| `ML-DSA-65` (recursive) | Sequential, `600 s` cap | `2` distinct | `76.0 s` (`38.3 s` + `37.7 s`) | `600.6 s` | `3,310.6 s` | `2.61 GiB` | Timed out after `L1a` preprocessing (`35.6 s`) |
| `Falcon-512` (recursive) | Overlapping host workloads, `535 s` budget | `2` distinct | `438.1 s` (`3.5 s` setup) | `535.1 s` | `1,197.3 s` | `998.6 MiB` | Stopped before `L1` finished |
| `leanSPHINCS-160` (`L0` bridge only) | Solo | `1` | `183.8 s` | `184.2 s` | `648.2 s` | `2.33 GiB` | Completed the `L0` bridge |
| `SLH-DSA-SHA2-128s` (`quorum-prover`) | Overlapping host workloads, `280 s` budget | `1` | Incomplete | `280.1 s` | `600.3 s` | `1.73 GiB` | Stopped during `L0` |

- The `600 s` cap covered the full `ML-DSA-65` run, including `L0`. Wall time for incomplete runs is the elapsed time at timeout or early stop. Full sequential laptop timings for `Falcon-512` and `SLH-DSA-SHA2-128s` remain unmeasured.
- In isolated single-key `L0` micro-benchmarks on the same host, without recursive `L1` folding constraints, median times were `1.41 s` for `Falcon-512` (`38.7 MiB` peak RSS) and `5.32 s` for `ML-DSA-65` (`141.4 MiB` peak RSS).
- The `leanXMSS` `8.65 s` `L0` measurement comes from the solo `C16` run above. The `18.81 s` figure in the five-scheme comparison comes from an earlier benchmark.
- Peak RSS uses `1,024`-based units (`1 GiB = 1,073,741,824 B`). The separate `SLH-DSA` `--repeat` batch benchmark [below](#off-chain-prover-performance--reproducibility) reuses one `L0` and one `L1a` proof and does not measure distinct-key quorum proving.

## EIP-8288 Draft Adapter

[`crates/eip8288-adapter`](crates/eip8288-adapter/) implements four draft profiles pinned in [`vectors/eip8288/upstream-lock.json`](vectors/eip8288/upstream-lock.json). It supports `no_std` with default features disabled and offers optional `alloc`. Its offline corpus has **211 vectors** (82 valid and 129 negative). By provenance, 205 are derived, three come from upstream, and three are local. Rust and Python check the corpus independently. [Compatibility notes](docs/eip8288-compatibility.md) · [Wire formats](docs/eip8288-wire-format.md) · [Aggregation properties](docs/eip8288-aggregation-properties.md) · [Vector README](vectors/eip8288/README.md)

| Profile | Status | Scope | Vectors (valid / negative) |
| --- | --- | --- | ---: |
| EIP-8288 master | **Vector-tested** | Mode `5` frame validation, 96-byte dependencies, zero-hash resolution, gas, and wrapper coverage | `21` / `45` (`66`) |
| PR #13057 | **Vector-tested** | Inline and stripped proof frames (6,772 B for aggregation eligibility), a 1,048,576 B dependency-proof limit, EIP-8141 SSZ commitments, exact stripped coverage, and block commitments | `40` / `60` (`100`) |
| PR #12667 | **Vector-tested** | Verification-key identifier `keccak256("EIP8288:vk:v1" \|\| program_commitment[32])` | `8` / `14` (`22`) |
| PR #12323 | **Vector-tested model** | Canonical union, discards, and sample checks against supplied circuit bounds | `13` / `10` (`23`) |

Master reserves scheme `0x11` and leaves `DEPS_HASH` and `AGGREGATED_VK` unspecified. PR #13057 pins leanVM protocol version 18 (`bindings-v0.27.1`). The vectors cover framing and commitments. Signature and aggregate acceptance require activation conformance testing against the pinned bindings. `QuorumStatement::from_message_40` preserves the caller’s full 40-byte message. `QuorumStatement::new` uses the 8-byte `"CALSHR01"` application prefix for compatibility with `leansphincs-verifier v0.1.0`.

```sh
python3 -B scripts/check_upstream_lock.py --offline
python3 -B scripts/check_eip8288_vectors.py --offline
python3 -B -m unittest scripts/test_eip8288_adapter_tools.py -v
cargo test --release --locked --offline -p eip8288-adapter
```

## Offline Ethereum PQ Benchmark

The harness and the paths below are delivered by [benchmark PR #137](https://github.com/glaux-eth/pq-stark-prover/pull/137). Run the full replay from the repository root with Python 3 and the standard library. The replay uses pinned local evidence. [Benchmark README](benchmarks/ethereum-pq/README.md)

```sh
python3 scripts/bench_ethereum_pq.py --offline --suite full
python3 scripts/verify_benchmark_manifest.py --offline
python3 scripts/check_benchmark_report.py --input target/ethereum-pq-bench/latest/results.json --strict
```

The replay verifies the pinned local artifacts and writes `environment.json`, `inputs.json`, `measurements.jsonl`, `results.json`, `results.csv`, `report.md`, and `checksums.sha256` under `target/ethereum-pq-bench/latest`. The outputs are deterministic for the same inputs, options, and environment fields. The full suite replays **23 rows** across three evidence columns.

| Column | Regime / class | What it covers |
| --- | --- | --- |
| **A · `pq-stark-prover` and quorum** | `one-key-128` (`one-key`), `distinct-keys`, historical prover runs | Block `26640928` Mainnet batch (`24,203` verify / `38,277` tx gas/sig, signed RLP upper bound), live Sepolia `leanSPHINCS-160` receipts, local Safe `9-of-12` fixture, and historical solo `leanXMSS` `C16` run |
| **B · Raw EVM PQ verifiers** | `mainnet-tx` (`single-key`), `upstream-readme-evm-run` | Pinned upstream Mainnet verification receipts, separate one-time key registration costs, and execution-only `evm run` figures that include undeployed FNDSA512 |
| **C · EIP-8288 and leanVM** | `protocol-model` | EIP-8288 master dependency frames, PR #13057 proof frames (1 MiB scenario bound), local models for PRs #12667 and #12323, and the scope of `MergeTreeL2` |

- **Dual calldata floors.** Every calldata-bearing row reports both **EIP-7623** (`21,000` base, `10` gas per zero byte, `40` gas per nonzero byte) and post-Osaka **Ethereum Sepolia** (`15,000` base, `64` gas per byte regardless of zero/nonzero). Live direct `leanSPHINCS-160` `1-sig` receipts confirm `478,104` gas on Ethereum Sepolia versus `305,580` on Base and OP Sepolia for identical `7,236 B` calldata. Arbitrum Sepolia receipts and repeated-inactive-group `C64`/`C128` capacity fixtures are omitted from the main table and disclosed in the benchmark README.
- **Report validation.** `scripts/check_benchmark_report.py --strict` checks floor formulas, key regimes, and pinned evidence rows. `--include-experimental r30` adds the external R30 PORS candidate to a dedicated section tagged `experimental/unfrozen-external`.
- **Manifest pinning.** [`benchmarks/ethereum-pq/manifest.json`](benchmarks/ethereum-pq/manifest.json) pins byte counts and SHA-256 digests for local evidence artifacts, including this `README.md`. Update the manifest entry whenever a pinned file changes.

## Live on Ethereum Mainnet

The verification-only demo ran on 2026-12-16 with `v0.3.0`. Its verifier bytecode is preserved in the frozen `v0.3.1` core. Verification used **3,097,972 gas** (`24,203 gas/sig` rounded up) and submission used **4,899,342 gas** (`38,277 gas/sig` rounded up). The direct SLH-DSA model gives **982,517 gas per signature** for verification and all-nonzero signature calldata. Base gas, keys, and ABI framing are outside that per-signature model. [Mainnet evidence](docs/evidence-v3.md#ethereum-mainnet-demonstration)

The Mainnet proof profile has a **101.42-bit classical interactive Johnson soundness bound**. The deployed `SlhRecursiveBatchVerifier` runtime is **24,153 B**, **423 B** below the EIP-170 limit. The verifier stores the `WRAP` and `REC` evaluator addresses at construction and checks both runtime code hashes on each verification. The demo aggregator records batches separately. [Soundness bound](docs/evidence-v3.md#soundness) · [Verifier source](contracts/src/SlhRecursiveBatchVerifier.sol) · [Batch record](contracts/test/StarkBatchAggregatorSlh.sol)

<a id="verify-mainnet-in-10-seconds"></a>

### Verify Mainnet

Use Foundry's `cast` to check the deployment, receipt, and batch record.

```sh
RPC_URL=https://ethereum-rpc.publicnode.com
VERIFIER=0xF54f7a39d4851849eb87039f0E59B0539dC6C7b9
AGGREGATOR=0xDecCafba613998cD227E9B9b01bad181ad19a7D5
TX=0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32
HEADER_HASH=0xf4633b385a8a6049d872c48e8b7df9220dd7653c789532d199964a052cfff0a7

cast codesize "$VERIFIER" --rpc-url "$RPC_URL"
cast codesize "$AGGREGATOR" --rpc-url "$RPC_URL"
cast receipt "$TX" status --rpc-url "$RPC_URL"
cast receipt "$TX" blockNumber --rpc-url "$RPC_URL"
cast receipt "$TX" gasUsed --rpc-url "$RPC_URL"
cast call "$AGGREGATOR" 'batches(bytes32)(bytes32,uint32,uint48)' \
  "$HEADER_HASH" --rpc-url "$RPC_URL"
cast parse-bytes32-string "0x$(cast tx "$TX" input --rpc-url "$RPC_URL" | cut -c 651-714)"
```

- `SlhRecursiveBatchVerifier` has **24,153 bytes** of runtime code and `StarkBatchAggregatorSlh` has **8,721 bytes**.
- The receipt shows `status = 1`, `blockNumber = 26640928`, and `gasUsed = 4899342`.
- `batches(headerHash)` returns `merkleBatchRoot = 0xcc8ce829d4f517e4a382b5eee1d5b0350a023ecb874917c0c3c21c1711661470`, `opCount = 128`, and `validUntil = 1797917929`.
- Calldata word 11 after the `submitBatch` selector is `daCommitment`. It decodes to `The owl flies at dusk of ECDSA`.

See the deployment records and replay commands for the signed transaction size and `verifyProof` trace. [Mainnet evidence](docs/evidence-v3.md#ethereum-mainnet-demonstration) · [Verifier on Etherscan](https://etherscan.io/address/0xF54f7a39d4851849eb87039f0E59B0539dC6C7b9#code) · [Demo aggregator on Etherscan](https://etherscan.io/address/0xDecCafba613998cD227E9B9b01bad181ad19a7D5#code)

## Local E2E Verified (Rust + Foundry Prague/Osaka)

### Zero-DKG STARK Quorum

Members sign a common action digest. A coordinator combines the approvals into one proof for rollup security councils or Safe/Zodiac integrations. The [four-layer STARK](quorum/README.md#four-layer-recursive-stark) checks each signature, verifies roster membership, and counts each signer once. The blinded EVM quorum integrates through `IQuorumVerifier` (draft [ERC-8569](https://github.com/ethereum/ERCs/pull/2400), ERC-165 ID `0xcf61b5e4`). [Raw cost model and limits](quorum/docs/security-council-profiles.md#modeled-transactions) · [Ethereum Magicians #30833](https://ethereum-magicians.org/t/erc-8569-threshold-quorum-verifiers/30833) · [ethresear.ch #26464 (v0.4.0 figures)](https://ethresear.ch/t/zero-dkg-hash-only-post-quantum-threshold-quorums-on-todays-evm-4-69m-gas-t-5-break-even/26464)

Rust and Foundry verified the same blinded two-approval proof at capacity 16 under program ID `keccak256("glaux.quorum.stark.zk.v1")`. The Foundry controller test executed the action, rejected replay, and checked rollback on target failure. The break-even model uses the historical `v0.5.1` gas baseline and holds the capacity-16 proof cost fixed as the threshold varies. The table covers on-chain costs for that fixture. See the quorum README for the current controller measurements. [Quorum gas](quorum/README.md#proof-and-transaction-size) · [Quorum tests and reproduction](quorum/README.md#offline-reproduction)

| Operation | Gas | Basis |
| --- | ---: | --- |
| `verifyQuorumProof` | 3,110,749 | Measured execution |
| `ZeroDkgQuorumController.execute` | 3,224,648 | Measured execution including verification and the target call |
| Fixture transaction | 4,900,324 | Estimated using the actual calldata byte mix and a 2,800 gas refund |
| Worst-case transaction | 4,915,856 | Estimated with all 104,388 bytes priced as nonzero and no refund (`29.3%` of the EIP-7825 gas cap) |

The [wire proof](quorum/vectors/quorum/controller-execute.bin) is **103,993 B** and the `execute` ABI calldata is **104,388 B**. The [estimated signed Type 2 transaction](quorum/README.md#proof-and-transaction-size) is **104,504 B** including the RLP envelope, below Geth's **128 KiB** transaction pool limit. Masking changes multiproof sibling sharing from proof to proof. With no sibling sharing, the execute wire is at most **123,289 B**. For the fixture action, this gives at most **123,684 B** of calldata. Larger target data adds its own ABI-padded length.

The model compares the 4,915,856 gas worst case with raw SLH-DSA transactions costing 3,951,068 gas for four signers and 4,933,585 for five. Holding the capacity-16 fixture proof size fixed, the blinded proof first saves gas at **`t* = 5`** with a **17,729 gas** margin (`4,933,585 - 4,915,856`); without multiproof sibling sharing (up to 123,684 B of calldata), the break-even threshold becomes **`t* = 6`**. Raw signatures take 102,128 B for 13 signers and 109,984 B for 14, so the fixture proof first saves calldata at **`t* = 14`**.

| Threshold | Modeled raw SLH-DSA gas | Quorum worst-case gas | Raw / quorum | Basis |
| --- | ---: | ---: | ---: | --- |
| `9-of-12` (modeled controller) | 8,863,653 | 4,915,856 | 1.8031× | Extrapolated from the 2-approval `C = 16` controller fixture |
| `9-of-12` (Safe 1.5.0 fixture) | 8,863,653 | 5,364,514 | 1.65× | Estimated worst-case total from measured execution, including Safe proxy overhead. The actual calldata byte mix gives an estimated `5,349,394` gas. |
| `100-of-100` (modeled controller) | 98,272,700 | 4,915,856 | 19.9910× | Extrapolated from the 2-approval `C = 16` fixture; raw tx exceeds both gas and 128 KiB limits |

The controller rows hold the two-approval `C = 16` fixture fixed across thresholds. The Safe 1.5.0 row uses a separate local nine-approval proof (`safe-9of12.bin`). The raw model excludes keys, ABI encoding, and Safe overhead. A policy with only one qualifying signing set, such as unanimity (`t = N`), provides zero signer-subset anonymity. [Council cost model](quorum/docs/security-council-profiles.md) · [Safe 9-of-12 measurements](quorum/examples/safe-9of12/README.md#measured-safe-150-transaction) · [Comparison script](quorum/scripts/bench_quorum_comparison.py)

```sh
python3 -B quorum/scripts/bench_quorum_comparison.py \
  --quorum-proof-bytes 103993 --quorum-calldata-bytes 104388 \
  --quorum-verify-gas 3110749 --quorum-execute-gas 3224648
```

#### Raw `leanSPHINCS` comparison

For a `9-of-12` council that can accept a draft, non-NIST scheme, the model puts raw `leanSPHINCS-160` at about half the gas of the STARK quorum on Prague.

| `9-of-12` option | Modeled gas at the EIP-7623 floor rate (40 gas/B) | Modeled gas at the Sepolia floor rate (64 gas/B) |
| --- | ---: | ---: |
| Raw `leanSPHINCS-160` ([draft](https://github.com/ethereum/EIPs/pull/12932)) | **2,458,920** | **3,921,672** |
| Raw `SLH-DSA-SHA2-128s` | 8,863,653 | 8,863,653 |
| Zero-DKG STARK Quorum | 4,915,856 | 6,701,832 |

Both columns price all calldata bytes as nonzero and use a 21,000 gas base to isolate the effect of the floor rate. Holding the capacity-16 fixture fixed, the quorum first saves gas at 5 or 7 signers against direct SLH-DSA and at 19 or 16 signers against direct `leanSPHINCS-160` (40 or 64 gas/B, respectively). Without multiproof sibling sharing, these thresholds rise to 6 or 9 and 20 or 19. Thresholds above 16 extrapolate the fixed fixture cost to a larger capacity. FIPS 205 covers the member signatures. [Council cost model](quorum/docs/security-council-profiles.md#modeled-transactions)

CI checks Prague and Osaka bytecode parity for batch and quorum verifiers and their supported example builds. The quorum checker enforces the no-storage requirement on the verifier contracts. The separate controller holds replay state. [Batch runtime check](contracts/check_runtime.py) · [Quorum runtime check](quorum/scripts/check_runtime.py) · [Example runtime check](quorum/scripts/check_example_runtime.py)

The controller prevents replay and authorizes roster or policy changes through permissionless, STARK-proven `ROTATE_TAG` rotations with sequential rotation nonces and strictly increasing epochs. The roster root is a 48-byte `[Fp; 6]` Poseidon2 digest. The prover streams `C = 128` proofs through resumable checkpoints. [Off-chain proving](quorum/README.md#off-chain-proving) · [Controller](quorum/contracts/src/ZeroDkgQuorumController.sol) · [Quorum profile](quorum/PROFILE.md)

The cubic `Fp3` quorum proof (unchanged from `v0.5.1`) applies L0–L2 trace masks, salted Merkle leaves, and FRI masking. It provides no receipt-freeness or coercion resistance. Classical Johnson soundness is **101.58 / 101.39 / 101.17 bits** at `C = 16 / 64 / 128`. [Claim boundary](quorum/docs/zk-blinding-spec.md#claim-boundary) · [Soundness budget](quorum/README.md#classical-soundness-budget)

### Safe 1.5.0 `9-of-12` and `IQuorumVerifier` (`0xcf61b5e4`)

The [adapter](quorum/examples/ZeroDkgQuorumVerifierAdapter.sol) advertises a single-method interface through ERC-165. `verifyQuorum(bytes32,bytes32,uint256,bytes)` takes the Keccak-256 hash of the packed 48-byte roster root, the action digest, the policy, and the proof. The [ERC-1271 signers](quorum/examples/README.md) support Safe transaction hashes, domain-separated application hashes, and canonical action digests from Zodiac modules.

The [worked council example](quorum/examples/safe-9of12/README.md) uses one contract owner. The roster commits to 12 members. The proof policy requires nine distinct approvals at capacity 16. Safe handles execution and the nonce.

A local Foundry test executes a Safe 1.5.0 transaction with a real nine-approval proof. It costs an estimated **5,349,394 gas**, or **5,364,514 gas** with all calldata priced as nonzero and no refund, on both Prague and Osaka. The modeled raw SLH-DSA call costs **1.65×** the worst-case Safe total (**8,863,653 gas**). Separate tests exercise the two-approval weighted proof through the direct-digest signer. [Safe measurements](quorum/examples/safe-9of12/README.md#measured-safe-150-transaction) · [Direct-digest and binding tests](quorum/examples/safe-9of12/Safe9of12QuorumSigner.t.sol) · [Reproduction](quorum/examples/safe-9of12/README.md#reproduce)

### Quartic Goldilocks (`Fp4`) Quorum Verifier

`v0.6.0` introduced a standalone quartic (`Fp4`, `u^4 = 7`) blinded recursive prover, domain-separated `K384` transcript (`0x0f`), wire codec, and 6-helper Solidity verifier ([`QuorumFp4RecursiveVerifier`](quorum/contracts/src/QuorumFp4RecursiveVerifier.sol)) with **162.12 / 161.63 / 161.16 bits** of classical finite Johnson soundness across `C = 16 / 64 / 128`. Since `v1.2.0`, all seven verifier and helper runtimes fit within EIP-170 (`<= 22,464 B`) with identical Prague and Osaka artifacts. [Quartic wire and runtime table](quorum/docs/fp4-wire.md#solidity-verifier) · [Profile specification](docs/fp4-profile-spec.md#quartic-quorum-solidity-implementation)

- **Gas and integration boundary.** After the `v1.2.0` [`QuorumFp4WindowEval` rewrite](quorum/docs/fp4-v120-gas-cut.md) (`22,464 B`, `2,112 B` EIP-170 headroom, Prague == Osaka), local cold `--isolate` verification gas is **`13,561,234`** (`-323,611` vs `v1.1.0`'s `13,884,845`; `-366,031` vs `v0.6.0`'s `13,927,265`) and estimated direct EIP-7623 transaction gas is **`15,377,170`** (`1,400,046` below Osaka's `16,777,216` EIP-7825 cap) on the reduced C16 test-domain fixture (`112,769 B`, 16 domain bits = 32,768 rows × blowup 2, zero L2 grinding). Production-key (`26`-bit domain, execute wire bounded at `180,305 B`, above Geth's 128 KiB pool limit) gas remains **unmeasured** for this profile. `ZeroDkgQuorumController` and `ZeroDkgQuorumVerifierAdapter` remain on the cubic `v0.5.1` program ID, and some malformed inputs revert inside helpers instead of returning `false`.

<a id="single-statement-l2-merge-tree-l2-and-earlier-milestones-v060v080"></a>

### L2 Verification Profiles

| Profile | Measured scope and deployment limits |
| --- | --- |
| [Single-Statement L2](quorum/docs/single-statement-l2.md) | Across `C16`–`C128`, direct calls use `8.35M–8.38M` EIP-7623 tx gas and Safe 1.5.0 calls use `9.38M–9.42M`, both below Osaka's cap. The `171.5–172.1 KB` wire exceeds Geth's pool limit. The [ERC-8569 adapter and Safe signer benchmarks](quorum/examples/single-l2-erc8569/README.md) use a fixture-digest subclass for the Safe results. |
| [Merge Tree L2](quorum/docs/merge-tree-l2.md) | The [transparent four-way merge tree](quorum/docs/merge-tree-scaling.md) has committed Compact K320 keys for `C16`–`C16384`. The `C16` benchmark uses `12.01M` EIP-7623 tx gas and a `217,649 B` proof, above Geth's pool limit. The `734 gas/record` projection divides that measured gas by `16,384`, rounded up. It uses synthetic, externally authenticated records. Callers handle signature verification, roster membership, threshold checks, and replay protection. |
| [`Fp4Compact128` V1](quorum/docs/wire-pack-l2-compact128.md) | `128,225 B` execute wire bound (`125,985 B` C16 fixture, `130.14` classical Johnson bits). The [Safe 1.5.0 benchmark](quorum/examples/fp4-erc8569/README.md#measured-gas-and-wire-sizes) used `16.84M–16.87M` gas with the `v0.7.0` evaluator, above Osaka's cap. V1 gas with the `v1.2.0` evaluator remains unmeasured. |
| [`Fp4Compact128` V2](quorum/examples/fp4-erc8569/README.md#measured-gas-and-wire-sizes) | `123,033 B` execute wire bound and `129.16` classical Johnson bits at `C64` and `C128`. Local `v1.2.0` fixture transactions use `15,837,613` and `15,986,137` direct gas, respectively, on both forks. Direct, adapter, and standalone ERC-1271 calls fit Osaka's gas limit. Safe 1.5.0 execution uses less gas than the cap, but EIP-150 forwarding through four nested calls requires a gas limit above it. |

`MergeTreeL2Verifier` rejects Smoke keys at construction with `InsufficientSecurityBits()` and checks child keys for canonical Goldilocks limbs. The test suite regenerates the six Compact K320 deployment keys. [Merge Tree L2 validation](quorum/docs/merge-tree-l2.md)

The [Ethereum Sepolia V2 receipts](quorum/reports/v1-testnet/README.md#live-ethereum-sepolia-fp4compact128v2-under-128-kib) use the `v1.0.0` deployment. Both threshold-`1` fixtures with repeated inactive groups fit under `128 KiB`. `C64` used `16,232,380` gas and `121,113 B` signed, and `C128` used `16,381,483` gas and `120,729 B` signed. The `v1.2.0` evaluator figures above come from local fixtures.

**Safe 1.5.0 fund-lock warning.** Do not deploy either `Fp4Compact128` signer (V1 or V2) as the sole owner on a chain with Osaka's EIP-7825 `16,777,216` transaction gas cap. If `execTransaction` needs more gas than the cap allows, the Safe can lock its funds. [Signer deployment warning](quorum/examples/fp4-erc8569/README.md)

[`StreamingMerkleTree`](quorum/docs/streaming-merkle-zk.md) reduces calculated peak Merkle digest array sizes by `99.95%–99.98%` across four L2 profiles. This calculation excludes FFT buffers, coefficients, and FRI field data. See the [changelog](CHANGELOG.md) for the release history.

Additional implementations include the [direct leanSPHINCS verifier](quorum/examples/DirectLeanSphincsQuorumErc8569Verifier.sol) (`k <= 12`), optional stateful [`balanced-fors`](crates/balanced-fors/), zero-dependency [`ML-DSA-65`](crates/ml-dsa-65/) ([benchmark](docs/ml-dsa-65-benchmark.md), [L0 AIR](docs/ml-dsa-65-l0-air.md)), integer-only [`Falcon-512`](crates/falcon-512/) ([benchmark](docs/falcon-512-benchmark.md), [L0 AIR](docs/falcon-512-l0-air.md)), and the [`lean-sphincs-quorum` bridge](quorum/docs/leansphincs-stark-quorum.md) (`SCHEME_ID = 0x02`).

## Research / Spec-stage

### Standalone `fp4-goldilocks` Crate and Benchmarks

The standalone `no_std` crate packs four canonical 64-bit coefficients into one 256-bit EVM word. K384 keeps 48-byte commitments. The quartic quorum prover added in `v0.6.0` uses `crates/pq-hash/src/k384.rs` (with the leading `0x0f` transition), while the standalone [`fp4/`](fp4/README.md) crate preserves the `v0.5.0` benchmark/estimator without `0x0f`. The standalone [`GoldilocksExt4` benchmark](quorum/examples/fp4-bench/README.md) (`fp4-bench`) is checked bit for bit against the Rust golden vectors; its `GoldilocksExt4Bench` runtime is **5,620 B** and identical on Prague and Osaka. [Field encoding](fp4/README.md#field-and-wire-format) · [K384 implementation](fp4/src/k384.rs) · [Solidity benchmark](quorum/examples/fp4-bench/README.md#measurements)

For the separate 128-signature core batch profile, changing the field alone projects **101.430 bits** and the [130.423-bit schedule](docs/fp4-profile-spec.md#four-layer-slh-budget) remains spec-stage: it needs 9,728 L2 slots where 8,192 fit, and at 24 L2 queries reaches 150,552 B, above the 128 KiB pool limit.

### `leanSPHINCS` Recursion

The [Rust verifier](lean-sphincs/README.md#verification-and-trace) supports Keccak-256 and SHAKE256 padding. The [L0 AIR](lean-sphincs/docs/lean-sphincs-air-spec.md) proves one signature verification. L1a aggregates four L0 proofs, and L1b groups 4, 16, or 32 L1a proofs for batches of 16, 64, or 128 signatures.

The [full replay test](lean-sphincs/README.md#recursive-verification) proves and verifies L1a, then checks the L1b witness. The `lean-sphincs-quorum` crate adds a `SCHEME_ID = 0x02` L0-to-L1a quorum bridge ([comparative benchmark](quorum/docs/leansphincs-stark-quorum.md)); `v0.9.0` extends this with a [transparent C16 L2 profile](quorum/docs/leansphincs-stark-l2.md), Solidity verifier, and ERC-8569 adapter for an ordered unanimous public signer set (`9.98M` direct / `10.04M` ERC-8569 tx gas, `138,483 B` wire, above Geth's 128 KiB transaction-pool limit, `101.82` classical Johnson bits; see [five-scheme comparison](docs/pq-signature-comparison.md)).

### `quorum-zk` Blinding

The Rust primitives implement trace masks, salted Merkle leaves, and FRI blinding. On the default cubic `Fp3` quorum path (unchanged from `v0.5.1`) the prover applies them from L0 to L2, and the Solidity verifier checks the salted openings and masked DEEP equality on-chain. The coordinator still sees who signed. Any public signer-subset anonymity claim waits on the [exit criteria](quorum/docs/zk-blinding-spec.md#exit-criteria-before-any-public-anonymity-claim), including independent review of the recursive Fiat–Shamir simulator. [Rust primitives](quorum/crates/quorum-zk/src/lib.rs) · [Blinding specification](quorum/docs/zk-blinding-spec.md)

## Repository Map

| Path | Start here for |
| --- | --- |
| [`crates/`](crates/) · [`xtask/`](xtask/) | Rust prover and CLI, code generation, and benchmarks |
| [`crates/eip8288-adapter/`](crates/eip8288-adapter/) | Standalone `no_std` EIP-8288 draft adapter (`211` vectors, `Vector-tested`) |
| [`crates/balanced-fors/`](crates/balanced-fors/) | Optional leanSPHINCS signer with per-replica occupancy tracking and unchanged signature encoding |
| [`crates/ml-dsa-65/`](crates/ml-dsa-65/) · [`crates/falcon-512/`](crates/falcon-512/) | Zero-dependency pure-Rust FIPS 204 ML-DSA-65 and integer-only Falcon-512 verifiers and benchmarks |
| [`crates/falcon-512-air/`](crates/falcon-512-air/) · [`crates/ml-dsa-65-air/`](crates/ml-dsa-65-air/) | Falcon-512 and ML-DSA-65 L0 STARK AIRs |
| [`crates/lean-xmss-poseidon/`](crates/lean-xmss-poseidon/) · [`crates/lean-xmss-air/`](crates/lean-xmss-air/) | Stateful Target-Sum XMSS (`H = 32`, Poseidon2-W12) reference crate and 256-row Goldilocks L0 STARK AIR |
| [`crates/falcon-512-recursion/`](crates/falcon-512-recursion/) · [`crates/ml-dsa-65-recursion/`](crates/ml-dsa-65-recursion/) · [`crates/lean-xmss-recursion/`](crates/lean-xmss-recursion/) | `v0.9.0` L2 recursion crates across Falcon-512, ML-DSA-65, and leanXMSS |
| [`benchmarks/ethereum-pq/`](benchmarks/ethereum-pq/README.md) | One-command offline three-column benchmark harness, pinned manifest, and schemas |
| [`contracts/`](contracts/) | Solidity batch verifiers, Foundry tests, and gas checks |
| [`quorum/`](quorum/) · [`quorum/examples/`](quorum/examples/) | Threshold proofs (`Fp3` controller, standalone `Fp4` verifiers), Safe/Zodiac, all five direct ERC-8569 suites (`direct-slh`, `direct-leansphincs`, `direct-falcon512`, `direct-mldsa65`, `direct-lean-xmss`), and all five STARK L2 suites (`single-l2-erc8569`, `leansphincs-stark-l2`, `falcon512-stark-l2`, `mldsa65-stark-l2`, `lean-xmss-stark-l2`) |
| [`quorum/crates/quorum-merge/`](quorum/crates/quorum-merge/) | Recursive merge tree prototype, in its own Cargo workspace |
| [`quorum/reports/v1-testnet/`](quorum/reports/v1-testnet/README.md) | Historical 4-chain Sepolia direct (`40/40` active-scheme `distinct_keys`) and Ethereum Sepolia `Fp4Compact128V2` (`C64`/`C128`, repeated inactive groups) manifests and receipts |
| [`lean-sphincs/`](lean-sphincs/) | Signature verification, Keccak proofs, recursion, and `SCHEME_ID = 0x02` L0-to-L1a bridge |
| [`fp4/`](fp4/) | Standalone `v0.5.0` quartic arithmetic, K384 benchmark, and Johnson estimator |
| [`docs/`](docs/) · [`vectors/`](vectors/) · [`vectors/eip8288/`](vectors/eip8288/README.md) | Protocol specifications, measurements, EIP-8288 draft snapshots/vectors, fixtures, and negative cases |

**Rust workspace lockfiles.** The six lockfiles contain only local packages. [Root workspace](Cargo.lock) · [ML-DSA-65](crates/ml-dsa-65/Cargo.lock) · [Quorum](quorum/Cargo.lock) · [Quorum merge tree](quorum/crates/quorum-merge/Cargo.lock) · [Fp4](fp4/Cargo.lock) · [leanSPHINCS](lean-sphincs/Cargo.lock)

## Try it

Build the `pqsp` CLI offline with Rust 1.100.1 and verify the committed FIPS 205 (`SLH-DSA-SHA2-128s`) recursive proof bundles from the repository root.

```sh
cargo build --release --offline -p pqsp-cli
cargo run --release --offline -p xtask -- slh-recursive-vectors --check
```

Verify the committed 128-signature FIPS 205 bundle (`vectors/slh/n128.bin`) directly with `pqsp`. `SLH_PROGRAM_ID` is `keccak256("glaux.slh.sha2_128s.stark.v1.scheme1")` and `PUBLIC_HASH` is `keccak256(proof[0..352])`.

```sh
SLH_PROGRAM_ID=8051004fae53fb3d5b18eeb0251e0c29724a3e9809743656ef1a5263ee0e85db
PUBLIC_HASH=f74fbdeb57d718800672c82a26221b46838c5ec76ce0bd36e4bc0148608c3e7f
target/release/pqsp verify-slh-recursive \
  --proof vectors/slh/n128.bin \
  --public-inputs-hash "$PUBLIC_HASH" \
  --program-id "$SLH_PROGRAM_ID"
```

To prove and verify a custom FIPS 205 batch, supply a bridge file and one raw 7,856-byte Pure signature per real slot, ordered by bridge record and then by key ID within each record. The prover pads the batch to 16, 64, or 128 slots, binds `publicInputsHash = keccak256(proof[0..352])` in the outer K384 transcript, and prints JSON containing `public_inputs_hash`. Applications should verify against an independently computed header hash. [CLI input format](docs/slh-recursion.md)

```sh
SLH_PROGRAM_ID=8051004fae53fb3d5b18eeb0251e0c29724a3e9809743656ef1a5263ee0e85db
report=$(target/release/pqsp prove-slh-recursive \
  --bridge batch-slh.bridge --signatures signatures.bin --out batch-slh.proof)
PUBLIC_HASH=$(printf '%s' "$report" | jq -r .public_inputs_hash)
target/release/pqsp verify-slh-recursive \
  --proof batch-slh.proof \
  --public-inputs-hash "$PUBLIC_HASH" \
  --program-id "$SLH_PROGRAM_ID"
```

## Recursive SLH-DSA batches

The frozen `v0.3.1` core verifier checks four-layer (`L0 -> L1a -> L1b -> L2`) recursive proofs of NIST FIPS 205 `SLH-DSA-SHA2-128s` signatures with `16`, `64`, or `128` signature slots. The aggregation supports ERC-4337 batches. [Solidity verifier](contracts/src/SlhRecursiveBatchVerifier.sol) · [SLH recursion specification](docs/slh-recursion.md) · [Reproduction details](docs/evidence-v3.md#reproduction)

### Off-chain prover performance & reproducibility

The `--repeat` benchmark pads **one signature** to each capacity. It reuses one `L0` proof and one `L1a` proof, then proves and verifies `L1b` and `L2` at full capacity. **Full-batch `SLH-DSA` proving benchmarks with distinct keys remain open.** The timings and peak RAM below cover only `--repeat`. See [prover throughput improvements and hardware expectations](#prover-throughput-improvements-and-hardware-expectations) for the other laptop runs and the server and CI recommendation.

Wall time includes setup and native verification on an 8-core Apple M1 Pro (16 GiB RAM, macOS arm64, Rust 1.100.1).

| Padded slots (`--n`) | Wall time | Max RSS | Peak footprint |
| ---: | ---: | ---: | ---: |
| 16 | 345.38 s | 2.21 GiB | 3.74 GiB |
| 64 | 393.50 s | 2.03 GiB | 3.74 GiB |
| 128 | 498.32 s | 4.09 GiB | 5.74 GiB |

Run from the workspace root with `--n 16`, `--n 64`, or `--n 128`. See [per-layer timings](docs/evidence-v3.md#off-chain-prover-timing-and-memory) and [macOS memory reporting](docs/evidence-v3.md#reproduction).

```sh
cargo run --release --offline -p xtask -- bench-slh-recursion --n 128 --repeat
```

### Local gas benchmarks

For the [Prague and Osaka fixtures](docs/evidence-v3.md#isolated-gas), gas per signature is the effective submission gas divided by the number of real signatures (`N`), rounded up.

| `N` | Fixture | Padded slots (`M`) | Distinct `L0` / `L1a` proofs | `verifyProof` gas | Effective submission gas | Gas/sig | Type 2 RLP bytes |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | `entrypoint.bin` | 16 (4) | 1 / 1 | 2,807,692 | 4,480,292 | 4,480,292 | 98,104 |
| 1 | `n16.bin` | 16 (4) | 1 / 1 | 2,795,196 | 4,486,872 | 4,486,872 | 99,288 |
| 5 | `n5.bin` | 16 (4) | 5 / 2 | 2,807,979 | 4,500,149 | 900,030 | 99,320 |
| 16 | `n16-distinct.bin` | 16 (4) | 16 / 4 | 2,822,155 | 4,537,513 | 283,595 | 100,696 |
| 64 | `n64.bin` | 64 (16) | 64 / 16 | 2,953,875 | 4,684,555 | 73,197 | 101,592 |
| 128 | `n128.bin` | 128 (32) | 128 / 32 | 3,110,856 | 4,940,029 | 38,594 | 107,544 |

Both Prague and Osaka passed all four release limits. The [`SlhRecursiveBatchVerifier` runtime](docs/evidence-v3.md#deployed-bytecode) is 24,153 B, leaving 423 B under EIP-170 (24,576 B). The [SLH recursion specification](docs/slh-recursion.md#proof-geometry) gives the classical Johnson bounds for each capacity.

### Header negative corpus

The corpus holds 104 cases across four pinned fixtures (`n5`, `n16`, `n64`, `n128`). Each fixture has one control and 25 mutations. Each mutation XORs one mask into one ABI word of the 352-byte `BatchHeader` prefix. The Solidity test replays every case on both entry points. [Header corpus](vectors/slh/header-negatives/cases.json) · [Solidity test](contracts/test/SlhRecursiveVerifierHeaderNegatives.t.sol)

- `verifyProof(keccak256(mutated[0..352]), mutated)` must return `false`, and so must the stale pinned hash with the mutated proof.
- `submitBatch` receives the same 352 bytes as raw calldata, so dirty words reach the ABI decoder. The revert data must match the recorded bytes exactly.

| Cases per fixture | Mutation | Expected `submitBatch` revert |
| --- | --- | --- |
| `control` | none | none, the batch registers and `verifyProof` returns `true` |
| `<field>-flip` for all 11 words | XOR `0x02` into the low byte | `InvalidHeader(1)` version, `(2)` chainId, `(3)` entryPoint, `(4)` aggregator, `(5)` programId, `(8)` opCount above 128 (`n128` only), otherwise `InvalidBatchProof()` |
| `<field>-dirty-low` for `version`, `chainId`, `entryPoint`, `aggregator`, `batchSeq`, `opCount`, `validUntil` | set the lowest bit above the type width (bit 32, 64, 160, or 48) | empty revert data from the calldata ABI validator |
| `<field>-dirty-top` for the same seven slots | set bit 255 | empty revert data from the calldata ABI validator |

`submitBatch` runs against an aggregator at the pinned `aggregator` address, with the pinned chain ID and entry point, one day before the pinned `validUntil`. The generator models `_checkHeader` in that context and also records the mutated `publicInputsHash` from a pure Python Keccak-256. The test recomputes the hash in Solidity and requires both values to match. These commands regenerate or check the corpus without third-party packages.

```sh
python3 vectors/slh/header-negatives/gen_header_negatives.py
python3 vectors/slh/header-negatives/gen_header_negatives.py --check
```

CI also runs [`cross_check.py`](vectors/slh/header-negatives/cross_check.py). It requires the regenerated file to be byte-identical and hashes every mutated header on two independent paths, the pure Python Keccak-256 and `cast keccak`, against the recorded values.

## Legacy P2SPX profiles

> **Legacy / Experimental · P2SPX v2.** The current core batch profile uses FIPS 205 [`SLH-DSA-SHA2-128s`](#recursive-slh-dsa-batches). The P2SPX security proof is pending. [Mainnet results](#live-on-ethereum-mainnet)

The [v2 verifier](contracts/src/P2SpxRecursiveBatchVerifier.sol) accepts [recursive proofs](docs/recursion.md) with 16, 64, or 128 signature slots. At 128 signatures, verification used 3,070,482 gas and submission used 4,904,109 gas (38,314 gas/signature rounded up, 107,800 B RLP, 101.027347 classical Johnson bits). See the [v2 wire format](docs/wire-format-v2.md), [v2 measurements](docs/evidence-v2.md), [security assumptions](docs/security-budget.md), and [cryptographic security analysis](docs/security-reduction.md).

Legacy experimental P2SPX v1 instructions (CLI signing, v1 batch proofs, v1 EVM verification, and the scheme 3 statement bridge) live in [`docs/legacy-p2spx-v1.md`](docs/legacy-p2spx-v1.md).

## Related projects

- [glaux](https://github.com/glaux-eth/glaux) for Ethereum smart accounts with hash-based authorization.
- [slh-dsa-verifier](https://github.com/glaux-eth/slh-dsa-verifier) for direct Solidity verification of SLH-DSA.
- [leansphincs-verifier](https://github.com/glaux-eth/leansphincs-verifier) for direct Solidity verification of leanSPHINCS.
- [fips205-evm-bench](https://github.com/glaux-eth/fips205-evm-bench) for direct-verification gas benchmarks.
- [glaux-eth](https://github.com/glaux-eth) for the organization profile.

## Status / Security

This unaudited research software is intended for local testing and testnets.

[MIT license](LICENSE) · [Security reports](SECURITY.md)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

AI tools assisted with implementation and review.
