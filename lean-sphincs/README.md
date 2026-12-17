# leanSPHINCS and Keccak AIR

**Experimental / pre-freeze.** Tracks [ethereum/lean-sphincs@d06a1ad1](https://github.com/ethereum/lean-sphincs/tree/d06a1ad1).
That revision marks the scheme under audit. This workspace has no independent audit
or production security claim. [Issue #118](https://github.com/ethereum/lean-sphincs/issues/118)
concerns the hash suffix. The pinned verifier uses `DomainPad::Keccak256` (`0x01`).
`verify_with_pad` and `verify_with_trace_and_pad` can select `DomainPad::Shake256`
(`0x1f`) for every verifier hash. Both use a 136-byte rate.

All three crates use `no_std`, forbid unsafe code and have no registry dependencies.
The workspace has its own lockfile. Tests enable the local STARK backend's
`std` feature for parallel execution.

## Verification and trace

`lean_sphincs_core::verify` accepts a 40-byte public key, 40-byte message and
6,772-byte signature without allocating. `verify_with_trace` returns the ordered
permutations on success. Each entry includes the call tag, block index, padded
rate block and all 25 lanes before XOR, after XOR and after permutation.

| Operation | Hash calls | Keccak-f permutations |
| --- | ---: | ---: |
| Message digest | 1 | 1 |
| FORS leaves and paths | 187 | 187 |
| FORS roots | 1 | 3 |
| WOTS+C encoding | 3 | 3 |
| WOTS+C chains | 675 | 675 |
| WOTS+C public keys | 3 | 21 |
| Hypertree paths | 30 | 30 |
| **Total** | **900** | **920** |

Each accepted digit vector sums to 375, leaving 40 × 15 − 375 = 225 chain
steps per layer. The [EVM fixtures](crates/lean-sphincs-core/tests/vectors)
cover ten valid signatures, six invalid digit sums and 21 root mismatches.

## Signature proof

`lean-sphincs-air` proves one successful scheme 2 verification. The public
statement consists of the 40-byte key and 40-byte message, packed separately
as seven big-endian limbs each. The 6,772-byte signature is a witness.
**There is no zero-knowledge guarantee.**

Pass the same `DomainPad` to `prove_lean_sphincs_l0(pk, msg, sig, pad)` and
`verify_lean_sphincs_l0(pk, msg, pad, &proof)`. Each profile has a pinned fixed
commitment and transcript prefix. The prover checks the signature with the
core verifier before allocating the main trace.

The [AIR](docs/lean-sphincs-air-spec.md) uses 22,080 round rows, 2,145
semantic rows and 8,543 padding rows. A 52-port LogUp bus connects the
rate blocks, digests and ordered FORS roots and WOTS+C tips. The semantic
rows enforce framing, address construction, authentication paths, chain
steps, the per-layer digit sum and the final public root. The release suite
checks all rows on ten upstream signatures and a synthetic SHAKE256 signature.
It also proves and verifies one upstream signature. Allow several GiB of
free memory for that run.

## Standalone Keccak proof

`keccak-air` proves an ordered public batch of absorb blocks and claimed full
outputs. Use `sponge_permutations` for a message or `KeccakPermInput::from`
on trace entries, starting at block index zero. Pass the same statement to
`prove_keccak_batch` and `verify_keccak_batch`. The verifier rebuilds the
Poseidon2W12 fixed commitment over the schedule, blocks, chain flags and all
preceding outputs. The final output supplies 50 public 32-bit limbs.

The AIR uses 24 rows per permutation, padded with zero rows to a power of two.
It constrains boolean input bits and theta parities, wires rho and pi into the
theta result, then evaluates chi and iota. The next input XOR the carried
output must equal the absorbed block, with zero capacity bits in the block.
Reset edges discard the previous state. Packing 32 bits at a time prevents
Goldilocks wraparound. The maximum constraint degree is five.

The caller supplies the expected padded blocks and chaining boundaries.
The AIR proves the permutation and absorption relations. Padding construction,
signature parsing, address selection, WOTS+C digit checks and the signature
verdict remain outside the proof. All block data is public.

## Local release measurements

Single runs on arm64 macOS with Rust 1.100.1, blowup 8, 72 queries, no
grinding and FRI arity 8. Times include fixed preprocessing on each side.
Proof sizes use `Proof::to_bytes()` and exclude the statement.

| Input | Permutations | Active / padded rows | Prove | Proof bytes | Verify |
| --- | ---: | ---: | ---: | ---: | ---: |
| Keccak-256, 135 bytes | 1 | 24 / 32 | 149 ms | 2,379,584 | 96 ms |
| SHAKE256, 135 bytes | 1 | 24 / 32 | 131 ms | 2,379,584 | 95 ms |
| Keccak-256, 136 bytes | 2 | 48 / 64 | 249 ms | 2,393,408 | 101 ms |
| SHAKE256, 136 bytes | 2 | 48 / 64 | 251 ms | 2,393,408 | 100 ms |
| `key0_0` entries 176..208, including FORS compression | 32 | 768 / 1,024 | 4.291 s | 2,490,224 | 175 ms |
| `key0_0` full permutation trace | 920 | 22,080 / 32,768 | 211.867 s | 2,652,752 | 3.813 s |

The regular test suite ran during part of the full proof measurement.
Timings vary with CPU and memory load.

## Offline reproduction

Run from the repository root with the pinned Rust toolchain installed.

```sh
cargo test --offline --locked --release --manifest-path lean-sphincs/Cargo.toml -- --nocapture
cargo clippy --offline --locked --manifest-path lean-sphincs/Cargo.toml --all-targets -- -D warnings
```

For isolated timings including the full trace, allow several GiB of free memory.

```sh
LEAN_SPHINCS_FULL_BATCH=1 cargo test --offline --locked --release \
  --manifest-path lean-sphincs/Cargo.toml --test proofs -- --nocapture --test-threads=1
```
