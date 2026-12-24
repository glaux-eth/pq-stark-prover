# v1.0.0 campaign probes

`quorum/scripts/run_v1_full_benchmark_suite.py` runs these files. Run every
command below from the repository root.

| File | Role |
|---|---|
| `DirectGas.t.sol` | Osaka gas of the direct ERC-8569 quorum verifiers, 1 and 2 signers |
| `StarkGas.t.sol` | Osaka gas and exact-point capacity models of the committed L2 proofs |
| `V1Benchmark.sol` | Metering and JSON output shared by the two probes |
| `bench` | Native signature timings, the distinct-key prover, and fixture staging |

**The full campaign does not complete with the provers in this repository.**
See [Limits](#limits). The prerequisite check and the gas probes do not depend
on that.

## Prerequisites

`bench` must be executable:

```sh
chmod +x quorum/benchmarks/v1/bench
python3 -B quorum/scripts/run_v1_full_benchmark_suite.py --check-prereqs
```

`--check-prereqs` checks tools and files only. It does not show that anything
below has been built.

Both Forge probes need the generated Solidity dependencies:

```sh
cargo run --release --locked --offline --manifest-path quorum/Cargo.toml \
  -p quorum-prover -- generate --out-dir quorum/target/generated
```

`DirectGas.t.sol` also needs three fixtures that the frozen `quorum/foundry.toml`
cannot read. Export the Calendar-SHRINCS vectors, then copy all three into
`quorum/out-osaka/v1-bench-fixtures/`, which is ignored by git:

```sh
cargo run --release --locked --offline -p calendar-shrincs-bench \
  --example export_solidity_fixtures > quorum/target/calendar-shrincs-fixtures.json
./quorum/benchmarks/v1/bench stage
```

The campaign never runs `stage`. Run it again after `forge clean`.

`bench direct` needs OpenSSL 3.5 or newer on `PATH` (the macOS system
`openssl` is LibreSSL and does not work) and three prebuilt examples:

```sh
cargo build --release --locked --offline -p falcon-512 --example benchmark \
  --target-dir quorum/target/v1-native/falcon-512
cargo build --release --locked --offline -p calendar-shrincs-bench --example benchmark \
  --target-dir quorum/target/v1-native/calendar-shrincs-bench
cargo build --release --locked --offline -p lean-xmss-poseidon --example bench \
  --target-dir quorum/target/v1-native/lean-xmss-poseidon
```

`bench prove` needs the prover:

```sh
cargo build --release --locked --offline --manifest-path quorum/Cargo.toml \
  -p quorum-prover --target-dir quorum/target
```

`bench` never builds anything. A missing tool or binary is an error. For
OpenSSL, put the real installation's `bin` directory on `PATH`. The launcher,
tool and artifact paths must be free of symlinks.

## Running the gas probes alone

```sh
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka \
FOUNDRY_TEST=quorum/benchmarks/v1 \
forge test --offline --isolate --match-path quorum/benchmarks/v1/DirectGas.t.sol -vv
```

Use `StarkGas.t.sol` for the other. Each `V1_BENCHMARK` line is one row or one
model. Execution gas is `vm.lastCallGas()` around the real call. Calldata and
zero bytes are counted from the encoded call.

## Running the prover alone

```sh
python3 -B scripts/bench_offchain_distinct_keys.py --run \
  --scheme slh-dsa-sha2-128s --runs 3 --out target/offchain-bench/receipt.json \
  -- ./quorum/benchmarks/v1/bench prove --scheme slh-dsa-sha2-128s --n 16
```

`cpu_s` is the CPU time of the whole prover process, including key generation
and signing. `verify_ms` is the prover's own check of its final proof.

## What is measured

Direct gas (`DirectGas.t.sol`):

- The default probes cover all six schemes at 1 and 2 signers through their
  ERC-8569 adapters, subject to the gas cap.
- The `Falcon-512` direct gas probe uses the committed Round-3 reference test
  vectors (`crates/falcon-512/tests/vectors/real-quorum-vectors.txt`, public
  deterministic seeds), staged via `bench stage`, and emits non-synthetic rows
  without `V1_BENCHMARK_SYNTHETIC=1`.
- A call above the EIP-7825 cap of 16,777,216 gas is logged and not emitted.

L2 gas (`StarkGas.t.sol`). A row exists only for the signer count a committed
proof really holds:

| Scheme | N | Note |
|---|---:|---|
| `slh-dsa-sha2-128s` | 1 | one approval, repeated inactive padding |
| `leansphincs-160` | 1 | one signature, `Fp3` |
| `falcon-512` | 1 | one Round-3 KAT approval |
| `calendar-shrincs` | 2 | one fast and one fallback signer, `Fp3`, no soundness figure |
| `lean-xmss-poseidon2` | 16 | sixteen distinct keys |
| `ml-dsa-65` | none | the proof holds 4 signers, so only a model at 4 is emitted |

The capacity schema knows two verifier labels. Every single-statement verifier
is filed under `fp4-single-statement-l2`, including the three `Fp3` ones. Their
`model_id` contains `ext3`.

The merge-tree proof covers **synthetic records and verifies no signature**.
The probe runs with `V1_BENCHMARK_SYNTHETIC=1`. The committed fixture has a
scheme tag outside the campaign, so the probe verifies it and omits its row and
model. Repeated-witness Forge runs are unsupported. The `bench` launcher
rejects both `--repeat` and `--synthetic`.

Native timings (`bench direct`):

| Scheme | N | Figures | Source |
|---|---:|---|---|
| `slh-dsa-sha2-128s` | 1, 2 | sign, verify | OpenSSL command line, median of 5 |
| `ml-dsa-65` | 1, 2 | sign, verify | OpenSSL command line, median of 5 |
| `falcon-512` | 1 | verify | `falcon-512` example, one KAT |
| `calendar-shrincs` | 1 | verify (fast path) | `calendar-shrincs-bench` example |
| `lean-xmss-poseidon2` | 1 | sign (single run), verify | `lean-xmss-poseidon` example |

The OpenSSL figures include one process start and key load per operation. For
`ML-DSA-65` that overhead is much larger than the signature operation, so do
not compare these figures with the in-process ones.

## Limits

- `bench prove` works only for `slh-dsa-sha2-128s` with N = 1, 2, 16, 64 or
  128. No other scheme or count has a distinct-key prover that reports layer
  times here, and the command fails for them. The campaign asks for all 54
  slots, so its off-chain step stops.
- The SLH prover ends in the blinded `Fp3` quorum wrap, not the single-statement
  verifier that `StarkGas.t.sol` measures. It reports the verifier as
  `fp3-quorum-l2-wrap`, which the capacity report does not accept, and leaves
  `conjectured_bits` empty because the repository states none for it.
- `bench direct` has no tool for `leansphincs-160` at all, none for two
  `falcon-512`, `calendar-shrincs` or `lean-xmss-poseidon2` signers, and no
  signing time for `falcon-512` or `calendar-shrincs`.
- Gas and timings depend on the toolchain and the host. Nothing here is an
  audit or a security claim.
