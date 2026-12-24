# leanXMSS (Poseidon2) L0 AIR

> **Unaudited research benchmark.**
>
> **STATEFUL.** One-time leaf discipline is required. The scheme is unsuitable as a standalone multi-device self-custody key without durable write-before-sign state.

The [reference crate](../crates/lean-xmss-poseidon/) implements a Target-Sum XMSS modeled on `leanEthereum/leanSig` in two parameter profiles. The [AIR crate](../crates/lean-xmss-air/) proves one verification of the Goldilocks profile with this repository's `stark-core`. Neither profile has been checked against the EIP-8310 text or an upstream test vector.

**Measurement status.** Compiled and verified on Darwin arm64 (`Rust 1.100.1`, release mode, `12/12` `lean-xmss-air` + `10/10` `lean-xmss-poseidon` tests, `clippy -D warnings`, `cargo fmt --check`). Counts and sizes marked † are asserted by tests.

## Profiles

Both use 46 chains, digits 0 to 7, digit sum 200 and no checksum chains.

| | `Eip8310KoalaBear` | `GoldilocksPoseidon2W12` |
|---|---|---|
| Field | `2^31 - 2^24 + 1`, S-box `x^3` | `2^64 - 2^32 + 1`, S-box `x^7` |
| Poseidon2 | widths 16 (8+20 rounds) and 24 (8+23 rounds) | width 12 (8+22 rounds), `pq_hash` |
| Constants | **local reference constants** | pinned Plonky3 constants already in the repository |
| Node | 8 words, 248 bits | 4 words, 256 bits |
| Public parameter | 5 words | 3 words |
| Randomness | 7 words | 3 words |
| Leaf hash | width-24 sponge, rate 15, 25 blocks | W12 sponge, rate 6, 48 blocks |
| Public key | 52 B † | 56 B † |
| Signature, H = 8 / 10 / 32 | 1,760 / 1,824 / 2,528 B † | 1,756 / 1,820 / 2,524 B † |
| Verify permutations, H = 32 | 1 + 122 + 25 + 32 = 180 † | 1 + 122 + 48 + 32 = 203 † |
| Verify permutations, H = 10 | 158 † | 181 † |

**The KoalaBear profile does not interoperate with leanSig.** It keeps the 31-bit shape so that costs are comparable. Its round constants come from a domain-separated Keccak-256 stream. Its [internal diagonals](../crates/lean-xmss-poseidon/src/koalabear.rs) are written out in the source. Tests check that the internal matrices are invertible with distinct diagonal entries. They do not establish the security of the round counts. Interoperability needs upstream constants, tweak encoding, message encoding and leaf format, all pinned to upstream vectors.

A public key is `root || parameter`. A signature is `epoch (4 B) || randomness || 46 chain values || H siblings`. Words are canonical and big-endian. The height is agreed out of band and enters the message tweak.

### Construction

* **Encoding.** One permutation hashes the randomness, message, parameter and tweak. Both profiles reject the single field value that would bias the digits. The signer retries until the digits sum to 200. A normal approximation gives an acceptance rate near 0.11%, or about 900 attempts.
* **Chains.** The signer walks `digit` steps and the verifier walks the remaining `7 - digit`. The signer total is 200, so the verifier total is always `46 × 7 - 200 = 122`.
* **Tweaks.** Each hash binds a domain, the epoch or node index, and the chain and position or tree level.
* **Goldilocks leaf.** Each endpoint takes one six-lane block with two zero lanes. Dense packing would need 32 permutations instead of 48. The extra 16 let the AIR absorb a chain on the row where it ends.

### Keys at H = 32

A full tree would need 2^32 leaves. `keygen_window` builds a real subtree for an aligned window of at most 2^20 epochs and fills the siblings above it with pseudorandom nodes. Verification does full-height work, but only epochs inside the window can sign. The H = 32 fixtures use 8 or 16 active epochs. H = 8 and H = 10 use full trees.

## Statement

The proof attests that a valid signature exists for 15 public words: root (4), parameter (3), message (5), epoch, parameter identifier and the acceptance word 1. The message words pack the 32 bytes injectively. The identifier combines the profile and height.

The verifier builds the fixed columns itself with `Program::new(height)`. The proof does not reveal which signature was used, but the trace is unblinded, so this is **not a zero-knowledge claim**. A proof also cannot show that an epoch was used only once.

## Trace geometry

| Quantity | Value |
|---|---:|
| Rows | 256 |
| Active rows, H = 32 | 203 † |
| Main / fixed / auxiliary columns | 244 / 10 / 0 † |
| Shifted openings | 73 † |
| Constraints per row | 261 † |
| Maximum degree | 7, from the S-box † |
| Degree of all other constraints | 2 † |
| Main witness words | 62,464 |

Each row holds one full permutation in 130 cells: 12 inputs and 118 S-box or round outputs. The other 114 columns carry the scheme state.

| Rows | Phase |
|---|---|
| 0 | Message hash, digit recomposition, digit sum |
| 1 | Leaf sponge prefix: parameter and tweak |
| 2 to 169 | 122 chain steps interleaved with 46 endpoint absorptions |
| 170 | Leaf sponge padding |
| 171 to 170 + H | Merkle path |
| Remaining | Idle permutations of zero |

The fixed digit sum gives every phase a fixed boundary, whatever the digits are. That removes the need for lookups and auxiliary columns.

### Why the trace implies verification

* **Permutations.** Every row is constrained as a complete Poseidon2-W12 permutation. Fixed selectors and one Boolean flag route its inputs.
* **Digits.** Row 0 writes each of five hash words as `30 digit bits + 2^30 × 2 bits + 2^32 × 32 bits`. An inverse shows that the upper half is not `2^32 - 1`. This makes the decomposition unique and excludes the rejected value.
* **Ranges and sum.** A 50-entry queue moves every digit past a three-bit check, including the four unused ones. Row 0 checks that the first 46 sum to 200. With digits in range the sum cannot wrap.
* **Chains.** The position starts at the digit, increases by one per step and must equal 7 on absorption. The chain counter must reach 46 at row 170. The 168 rows therefore contain exactly 46 absorptions and 122 steps.
* **Leaf.** The sponge state is held during steps and updated on absorptions. Row 170 adds the padding and passes on the digest.
* **Merkle path.** The node index starts at the public epoch, halves with a Boolean remainder and must end at zero. That remainder orders the node and its sibling. The last output must equal the public root.

### KoalaBear inside this AIR

Not implemented. A KoalaBear verification applies 122 width-16 and 58 width-24 permutations, or `122 × 148 + 58 × 215 = 30,526` cubic S-boxes. In Goldilocks each S-box needs two reductions modulo the 31-bit prime, each with a range-checked quotient and remainder. Bit decomposition would cost about 124 cells per S-box, or 3.8 million cells before the linear layers. The whole Goldilocks trace has 62,464 main cells. Lookups would narrow the roughly 60-fold gap. This is an **arithmetic estimate, not a measurement**. A native 31-bit prover would avoid the overhead.

## Proof parameters

The [parameters](../crates/lean-xmss-air/src/lib.rs) match `ml-dsa-65-air`: Keccak transcript, cubic challenges, blowup 8, 120 queries with replacement, no grinding, FRI arity 4 and final length 16. `falcon-512-air` uses K384, 100 queries and final length 8, so its figures are not directly comparable.

The serialized layout gives an expected proof size of 480,832 bytes. The `measured_proof` test prints the actual size and the repository's classical Johnson estimate. That estimate excludes hash attacks, and the 256-bit Keccak commitments limit classical collision resistance to 128 bits.

## Measurements

Measured on Darwin arm64 (`Rust 1.100.1`, release mode, `H = 32`, `johnson_bits = 143.51`) across three separate runs of `measured_proof` (host load varied across runs).

| Run | Program setup (ms) | Prove (ms) | Verify (ms) | Proof bytes |
|---|---:|---:|---:|---:|
| 1 | 9.657 | 120.128 | 5.959 | 480,832 |
| 2 | 70.050 | 239.642 | 3.478 | 480,832 |
| 3 | 4.439 | 219.543 | 3.446 | 480,832 |
| **Median** | **9.657** | **219.543** | **3.478** | **480,832** |

Native verification uses ten warmups and eleven batches of 100 calls (`cargo run -p lean-xmss-poseidon --release --offline --example bench`).

| Profile | H | Median verify (µs) | Range (µs) |
|---|---:|---:|---:|
| `Eip8310KoalaBear` | 32 (window) | 132.125 | 131.667–149.251 |
| `Eip8310KoalaBear` | 10 | 128.223 | 111.380–1,086.034 |
| `GoldilocksPoseidon2W12` | 32 (window) | 630.417 | 418.055–834.026 |
| `GoldilocksPoseidon2W12` | 10 | 579.153 | 295.211–857.025 |

The KoalaBear code is scalar and unoptimized, so its timing does not represent leanSig or leanVM.

## State and self-custody

Two signatures at one epoch reveal chain values at two sets of positions. An attacker can combine them to sign other messages.

`SecretKey` spends an epoch before signing and refuses that epoch and all earlier ones. `sign_durable` passes the new counter to a persistence callback and signs only if it reports success. A failed write still spends the epoch.

The type **cannot** protect against:

* restoring a backup or VM snapshot, which rewinds the counter
* the same seed on two devices
* regenerating a key without calling `advance_to` with the stored counter
* storage that reports a write as durable before it is

A deployment needs one signer per window, or disjoint windows per device, together with rollback-resistant storage. A wallet restored from its seed alone cannot know which epochs were used. It should move to a fresh key, authorized through another mechanism. Validator-style signing, with one duty per slot, fits this model better than general self-custody. A stateless scheme avoids the problem at the cost of larger signatures.

The signer does not zeroize secrets, and its side-channel behavior has not been reviewed.

## Reproduction

`Cargo.lock` needs entries for the two workspace crates. The first build without `--locked` adds them. There are no crates.io dependencies.

```sh
cargo fmt --all -- --check
cargo clippy -p lean-xmss-poseidon -p lean-xmss-air --all-targets --offline -- -D warnings
cargo test -p lean-xmss-poseidon -p lean-xmss-air --release --offline
cargo test -p lean-xmss-air --release --offline measured_proof -- --nocapture
cargo run -p lean-xmss-poseidon --release --offline --example bench
```

The [AIR tests](../crates/lean-xmss-air/src/tests.rs) evaluate every constraint on every row. They mutate digits, chain steps, the leaf hash, siblings, epoch bits and the root one cell at a time. Other tests rebuild the whole trace around a forged signature, so that only the root comparison fails, or around digits that keep the sum but do not match the message hash. One test commits an invalid trace without the prover's checks and requires the verifier to reject it.
