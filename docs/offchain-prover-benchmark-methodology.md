# Off-chain prover benchmark methodology

[`bench_offchain_distinct_keys.py`](../scripts/bench_offchain_distinct_keys.py) records prover time and memory for benchmarks with one key per slot. The provers are unaudited research code.

A batch prover looks faster than it is if the benchmark proves one signature once and copies the proof into every slot. The [recursive SLH-DSA measurements](evidence-v3.md#off-chain-prover-timing-and-memory) use such a `--repeat` mode and say so. This benchmark requires a different key in every slot and records nothing otherwise.

## What can be measured

| Scheme | Stateful | Experimental | Layers | Slots and keys | Best possible status |
| --- | --- | --- | --- | ---: | --- |
| `slh-dsa-sha2-128s` | no | no | L0, L1, L2 | 16 | `MEASURED` |
| `leansphincs-160` | no | no | L0 | 1 | `PARTIAL` |
| `falcon-512` | no | no | L0 | 1 | `PARTIAL` |
| `ml-dsa-65` | no | no | L0 | 1 | `PARTIAL` |
| `calendar-shrincs` | yes | yes | L0 (fast path `0x01`) | 1 | `PARTIAL` |
| `lean-xmss-poseidon2` | yes | no | L0 | 1 | `PARTIAL` |

- **SLH-DSA** uses the [quorum prover](../quorum/README.md#off-chain-proving) at capacity 16 with 16 approvals. The `9-of-12` preset is unsuitable here because seven of its 16 slots hold padding proofs under one public dummy key.
- **leanSPHINCS, Falcon, ML-DSA, Calendar-SHRINCS and leanXMSS** each have a Rust test that proves one signature. These tests save no proof file and have no second layer, so their results stay partial. **Do not multiply a one-slot time by a batch size and report it as a batch measurement.**
- **Calendar-SHRINCS** is wired to `calendar-shrincs-air`'s `tests::measured_fast_proof` test (fast path `0x01`, stateful because it uses one-time keys; see [`docs/calendar-shrincs-l0-air.md`](calendar-shrincs-l0-air.md) for the separate stateless fallback test `tests::measured_fallback_proof` and [native verification benchmark](pq-signature-comparison.md#7-instrumented-calendar-shrincs-verification-breakdown)).
- **Lean XMSS with Poseidon2** is wired to `lean-xmss-air`'s `tests::measured_proof` test (`H = 32`; see [`docs/lean-xmss-poseidon-l0-air.md`](lean-xmss-poseidon-l0-air.md)).

All six schemes are wired in `scripts/bench_offchain_distinct_keys.py` with zero blockers. No committed receipt is checked into the repository for these runs, so schemes without a recorded run stay `UNMEASURED` until measured.

"Experimental" matches the canonical selection dossier schema (`calendar-shrincs` only). Unmarked schemes can still have unaudited or draft provers. Falcon's standard is a draft, and leanSPHINCS and lean-xmss-poseidon2 are research drafts.

The status values mean the following.

- `MEASURED`: every run recorded L0, L1, L2 and total time, peak memory, final proof size, a soundness estimate and a saved proof.
- `PARTIAL`: the runs succeeded, and the `missing` field lists what was not recorded.
- `UNMEASURED`: there are no numbers, and the `reason` field says why.

## Reproduce

Run from the repository root on macOS or Linux with Python 3.9 or later and the pinned Rust toolchain. Linux also needs GNU time at `/usr/bin/time`, often packaged as `time`. Cargo runs offline, so its dependencies must already be cached.

First print the commands and check them against the source tree. Neither command builds or proves anything.

```sh
python3 -B scripts/bench_offchain_distinct_keys.py --plan
python3 -B scripts/bench_offchain_distinct_keys.py --dry-run
```

Then measure one scheme at a time into the same receipt.

```sh
out=target/offchain-bench/receipt.json
for scheme in slh-dsa-sha2-128s leansphincs-160 falcon-512 ml-dsa-65 calendar-shrincs lean-xmss-poseidon2; do
  python3 -B scripts/bench_offchain_distinct_keys.py \
    --run --scheme "$scheme" --runs 3 --out "$out" || break
done
python3 -B scripts/bench_offchain_distinct_keys.py --validate "$out"
```

The SLH-DSA run is long. Applying the earlier [16-slot timings](evidence-v3.md#off-chain-prover-timing-and-memory) to 16 L0 proofs, four L1a proofs, one L1b proof and one L2 proof gives about 50 minutes per run on that eight-core laptop. Those timings come from a different, unblinded prover, so treat this as a rough guide.

`--run` builds the prover before the timed section. `--skip-build` uses the existing build, which may be out of date. A recorded scheme is overwritten only with `--replace`.

Run the tests of the script itself with this command. They use a small stand-in program and never call Cargo.

```sh
python3 -B -m unittest discover -s scripts -p 'test_bench_offchain_distinct_keys.py' -v
```

## One job at a time

The provers can use all available cores, so running two jobs together can affect both results. The script runs its repetitions in sequence and holds a per-user lock in `/tmp` across checkouts and output paths. It records the one-minute load average before each run and warns when that exceeds a quarter of the logical cores. In a sequence, the previous run can also raise this figure.

Before a long run, close other work, connect power and prevent the machine from sleeping. Temperature, power settings and background load still affect the results.

The script discards a run if Cargo compiled code during it, since compiler time and memory would be counted. It compares the commit and tracked changes before and after the benchmark. The receipt records the commit and whether tracked files had local edits. The comparison excludes untracked files.

## Distinct keys

The number of distinct keys must equal the number of slots. How this is established is recorded in `distinct_key_evidence`.

| Value | Meaning |
| --- | --- |
| `pubkey-digests` | The prover listed one SHA-256 digest per public key. The script checks that the list has one entry per slot and no duplicates. |
| `prover-check` | The prover reported the count after its own check. The script cannot confirm it independently. Accepted only from a prover in this repository, or from an external prover with a single slot. |
| `single-slot` | There is one slot, so no key can repeat. |

A command that passes `--repeat`, `--repeat=N`, `--repeat-witness` or `--repeat_witness` is refused before it runs, and a receipt that records such a command is rejected. The same two rules, the repeat flag and the digest requirement for external provers, are applied again by `quorum/scripts/v1_schema_adapter.py` and `quorum/scripts/bench_full_6schemes_capacity.py` when they read a receipt, because the rows they produce no longer carry the command.

SLH-DSA provides `pubkey-digests` when `quorum-prover bench --json` emits `pubkey_digests` (one `0x`-prefixed lowercase SHA-256 digest per active signer's raw 32-byte public key, rejected on any duplicate); older prover builds fall back to `prover-check`. The [quorum benchmark](../quorum/crates/quorum-prover/src/bench.rs) also compares all public keys and signatures before proving and stops on any repetition. The script additionally requires 16 newly generated signer proofs and no padding proofs. Each run starts with an empty directory, so no earlier proof can be reused.

Digests show that the listed keys differ. They do not show that the proof used those keys. That depends on the prover's own verification.

## Time

`total_s` is the wall-clock time of the whole command, measured by the script. The layer times come from the prover.

| Field | SLH-DSA quorum prover | One-signature tests |
| --- | --- | --- |
| `l0_s` | Proving all 16 signatures | Proving one signature |
| `l1_s` | The L1a and L1b proofs | not recorded |
| `l2_s` | The L2 proof | not recorded |
| `total_s` | Also key generation, signing, setup, verification and file writes | Also Cargo startup, setup, verification and negative tests |

The layers therefore add up to less than the total. A receipt is rejected if they exceed it by more than 0.01 seconds, which allows for rounding.

Each timing has `min`, `median`, `p95`, `max` and `runs`. The median of an even number of runs is the mean of the middle two. `p95` is the nearest-rank value, so **with fewer than 20 runs it equals the maximum.** All individual runs are kept in `samples`, and validation recomputes the summaries from them.

## Memory

`peak_rss_mb` is the largest value over all runs, in decimal MB (1,000,000 bytes), matching `docs/pq-selection-dossier-schema.md`.

| System | Command | Line used | Unit |
| --- | --- | --- | --- |
| macOS | `/usr/bin/time -l` | `maximum resident set size` | bytes |
| Linux | `/usr/bin/time -v` | `Maximum resident set size (kbytes)` | KiB |

Resident memory is the part of a process held in physical RAM. Some limits apply.

- **The systems count differently.** macOS can compress memory or move it to swap, which lowers the resident figure. In an [earlier run](evidence-v3.md#off-chain-prover-timing-and-memory) macOS reported 2.21 GiB resident and a peak footprint of 3.74 GiB. Do not rank a macOS result against a Linux result by this field alone. The complete macOS report, including the footprint where available, stays in the saved `stderr.txt`.
- **It is a single-process peak.** If a command starts other processes, the figure is the largest one, not their sum. The provers use threads within one process, so their memory is counted together.
- **It covers the whole command.** It cannot be assigned to one layer. For the one-signature tests it also includes the negative checks that follow the proof.

The script rejects a value above the recorded physical memory (converted from GiB to decimal MB) plus an 8 MB allowance for rounding. This catches a common unit error, treating bytes as KiB.

## Proof files, size and soundness

The script saves each run's logs and proof files beside the receipt, for example in `receipt.json.evidence/`. When a run directory is present, `--validate` rehashes its files, checks proof file sizes and compares the reported key evidence, layer times, sizes and RSS with the logs. It reports how many runs have no local evidence. The proof file set is bound by the SHA-256 of the `sha256sum` listing in name order.

- For SLH-DSA the saved files are the 16 L0 proofs, the four L1a proofs, `l1b-proof.bin`, `l2-proof.bin` and a manifest. When `quorum-prover bench --json` emits `artifacts`, the script verifies that the reported SHA-256 digests and byte sizes match every proof file on disk (including `l1b-proof.bin` and `l2-proof.bin`) and that `l2-proof.bin` matches `wire_bytes`. Older builds without `artifacts` or `l1b-proof.bin`/`l2-proof.bin` stay accepted under the legacy file set, leaving the final size unverified against disk.
- `proof_bytes` is the size of the bare encoded proof payload (without ABI framing or a signed RLP transaction envelope). For SLH-DSA, `quorum-prover bench --json` reports this field as `wire_bytes`, which the harness normalizes to `proof_bytes` so it does not collide with full RLP transaction `wire_bytes` in the selection dossier schema. It includes the statement, action and L2 proof, varies slightly between runs, and the largest value is reported. One-signature tests leave it empty and report `l0_proof_bytes`, because an L0 proof is not the final proof.
- `soundness_bits` for SLH-DSA is the capacity-16 value from the [quorum soundness budget](../quorum/README.md#classical-soundness-budget), copied into the script. It is a classical estimate that excludes hash attacks and Fiat–Shamir losses. It is not measured by the run.

Digests detect accidental changes. They do not authenticate a receipt, since anyone who edits the files can compute new digests.

## Measuring another prover

A prover outside this repository can be measured by adding its command after `--`.

```sh
python3 -B scripts/bench_offchain_distinct_keys.py --run --scheme lean-xmss-poseidon2 \
  --runs 3 --out target/offchain-bench/receipt.json -- ./my-prover --slots 2
```

The program must exit with status zero and print exactly one line that starts with `OFFCHAIN_BENCH`, followed by a space and a JSON object on the same line. The object is shown here over several lines for readability.

```json
{
  "slot_count": 2,
  "distinct_keys_count": 2,
  "pubkey_digests": [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a"
  ],
  "l0_s": 12.5,
  "l1_s": 3.25,
  "l2_s": 1.5,
  "proof_bytes": 100000,
  "l0_proof_bytes": 500000,
  "soundness_bits": 100.0
}
```

Use the same keys in every run. `pubkey_digests` is a list of lowercase SHA-256 digests in slot order and must match across repetitions. **It is required when `slot_count` is above 1:** the script cannot inspect an external prover, so the prover's own count is not accepted as evidence that the keys differ. With one slot the field may be omitted, which records the count supplied by the prover. No other field may be omitted. `l0_s` is required. Use `null` for L1 or L2 time, proof size or soundness when those values are unavailable. JSON fields must be unique and numbers must be finite. To have its proof hashed, the program writes it to the directory named by `OFFCHAIN_BENCH_ARTIFACT_DIR`. Any `{artifacts}` in the command is replaced by that directory.

Such results have `command_source` set to `override`. The script checks their format and consistency, but it cannot tell whether the program implements the named scheme.

## Receipt contents

The receipt is a JSON file with `schema_version` set to `pq-stark-prover.offchain-bench.v1`. It always lists all six schemes, and each entry states `stateful` and `experimental` explicitly. The host section records the CPU model, logical cores, operating system, architecture and RAM. It omits the host name, and recorded commands have the home and repository paths replaced. **The saved program output is not filtered,** so review it before publishing.

Extending a receipt requires the same recorded host specifications, commit and dirty flag. Two machines with identical recorded specifications can match, so use a separate receipt for each machine.
