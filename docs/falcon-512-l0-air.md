# Falcon-512 L0 proof measurements

The [v0.7.0 workspace crate](../crates/falcon-512-air/) proved and verified the first [Round-3 padded fixture](../crates/falcon-512/tests/vectors/round3.txt) with Goldilocks, K384 and cubic extension challenges. It used 544 draws, 4,900 payload bits and a squared norm of 29,863,776. All 16 fixtures passed direct evaluation of every constraint on every trace row. See the [fixture provenance](falcon-512-benchmark.md#fixture-provenance) for the reference implementation and suite. These are repository reference vectors. No certification is implied.

## Measured cost

| Quantity | Value |
|---|---:|
| Trace rows | 512 |
| Main / fixed / auxiliary columns | 3,046 / 25 / 0 |
| Total columns | 3,071 |
| Shifted columns | 2,183 |
| Constraints per row | 3,085 |
| Maximum total degree | 7 |
| Serialized proof bytes | 2,914,680 |

The earlier 4,096-row estimate assumed separate phases for NTT butterflies, hashing, sampling and the norm. This trace runs a Keccak round and up to two direct convolution checks in parallel. The 512 signed rotation columns trade width for a deterministic product check. Wide row openings account for most of the proof bytes.

| Isolated run | Program setup (ms) | Prove (ms) | Verify (ms) |
|---|---:|---:|---:|
| 1 | 5.606 | 2,172.757 | 34.350 |
| 2 | 18.921 | 5,357.042 | 184.866 |
| 3 | 46.521 | 8,861.888 | 205.333 |
| Median | 18.921 | 5,357.042 | 184.866 |

Three separate release test processes on Darwin arm64, Rust 1.100.1, showed considerable timing variation. Setup commits the fixed program once. Proving includes padded decoding and trace generation. Verification uses the prepared key. Both times exclude fixture parsing, public instance construction and serialization. Size is the length of the actual `stark_core::Proof::to_bytes()` result, excluding public inputs and verifier key.

The [parameters](../crates/falcon-512-air/src/lib.rs) use blowup 8, 100 independent query draws with replacement, zero grinding bits, FRI arity 4 and final length 8. The implementation uses the existing STARK protocol and its computational soundness assumptions. The algebraic argument below addresses satisfying traces. It gives no independent security rating for the proof system. The trace is unblinded.

## Statement and public inputs

The verifier constructs `Instance::new(pk, message, salt)` from the canonical 897-byte key, a 32-byte message and the 40-byte salt. It calls `Program::verify` without receiving a signature. The statement asserts existence of a valid padded signature with that salt. The proof does not identify a unique compressed byte string.

The verifier rejects an incorrect key header or any big-endian 14-bit coefficient outside [0, 12288]. It derives both the polynomial and the absorb blocks from the same public bytes. The transcript absorbs Keccak-256 of `pk || salt || message` and 17 public field words. The AIR compares the first eight words with Keccak-256 of the key and the next eight with Keccak-256 of `salt || message`, in little-endian 32-bit chunks. It enforces a final success word of one. No hash output, coefficient or schedule comes from an unverified prover-supplied key.

The [witness builder](../crates/falcon-512-air/src/witness.rs) checks the 666-byte signature, header, salt, sign and unary encoding, negative zero and trailing padding. The AIR independently proves encodability. A sign and 11 magnitude bits bound each signed coefficient to ±2,047. With zero encoded positively, each coefficient requires `9 + floor(abs(s2)/128)` bits. The sum plus a 9-bit nonnegative slack must equal 5,000. The minimum length is 4,608 bits, so nine bits cover every legal slack. Zero padding fills any unused bits.

## Why the trace implies verification

### Keccak and sampling

The [fixed schedule](../crates/falcon-512-air/src/keccak.rs) resets the state to a padded public input, then constrains all 24 rounds of each permutation. SHAKE256 uses suffix `0x1f`, the two Keccak-256 digests use `0x01`, and the last rate byte includes `0x80`. Later key blocks XOR into the rate while retaining capacity. The nine SHAKE blocks, one message digest block and seven key blocks take 408 round transitions.

Every state bit is determined by the reset, round, hold, absorb and clear transitions. Starting with public bits, XOR as `a+b−2ab` and AND as multiplication preserve Boolean values by induction. Five-way column parity has degree five. Separate parity and theta correction columns keep each rotated bit at degree two. Chi has degree six. Round selection and the selected iota correction raise the maximum to seven. The tests propagate symbolic degrees through the same equations.

A load copies 68 big-endian 16-bit words from the rate into a shifting queue. The next 34 rows consume two words each, including the row that loads the following block. For each draw the AIR enforces `raw = 12289 m + c`. Two 14-bit decompositions of `c` and `12288 − c` give a canonical remainder. The Boolean rejection flag forces m = 5 on rejection and m in 0 through 4 otherwise. These small integers cannot wrap. Rejection therefore occurs exactly at or above 61,445.

The count starts at zero. Each lane can increment it only on an accepted draw during sampling, and must increment on such a draw until the count reaches 512. The second lane uses the updated count. The terminal count is 512, so no later draw can contribute. A transcript needing more than 612 draws cannot satisfy this profile. That cap limits completeness for unusual transcripts.

### Negacyclic product and norm

For each accepted coefficient, the [arithmetic constraints](../crates/falcon-512-air/src/constraints.rs) equate the current rotation head to the range-checked signed value. The rotation advances by one position, negating the entry crossing the end. For two accepted draws the second check uses the once-rotated vector and the next row uses the twice-rotated vector. A rejected draw leaves the rotation unchanged.

Exactly 512 advances expose every starting entry once with a known sign. Calling these heads `s2[0..512]`, the starting vector must be `[s2[0], −s2[511], …, −s2[1]]`. At step i the dot product with h is therefore

```text
P[i] = sum(j <= i) h[j] s2[i-j] − sum(j > i) h[j] s2[512+i-j]
s1[i] + P[i] − c[i] = 12289 K[i]
```

This checks all coefficients modulo X^512 + 1 directly. The signed quotient K is a 21-bit unsigned integer minus 2^20. The magnitude of P is at most 512 × 12,288 × 2,047 = 12,878,610,432. Even adding 6,144 + 12,288 leaves room inside the quotient range. Both sides together have absolute bounds summing to less than 2^35, far below the Goldilocks modulus. Field equality implies integer equality.

The 14-bit decompositions of `6144 + s1` and `6144 − s1` enforce the centered interval. The accumulator starts at zero and takes exactly 512 sums of two signed squares. Its maximum is 21,472,739,840. The terminal norm plus a 26-bit slack must equal 34,034,726. Neither side can wrap modulo the field. Thus the inequality includes equality and excludes every larger norm.

## Reproduction and checks

From the repository root, repeat the last command three times for the timing table.

```sh
cargo fmt --all -- --check
cargo clippy -p falcon-512-air --all-targets --locked --offline -- -D warnings
cargo test -p falcon-512-air --release --locked --offline
cargo test -p falcon-512-air --release --locked --offline measured_round3_proof -- --nocapture
```

The [tests](../crates/falcon-512-air/src/tests.rs) compare all 612 draws per fixture against the sibling SHAKE implementation. They flip one s1 or s2 sign while preserving the norm and corresponding range or rotation data. They also mutate the sponge, queue, rejection decision, acceptance, remainder, commitments and success word. The exact bound passes. The archived signature one unit above it fails only the terminal norm equation and the prover returns `Error::Constraint`. The real proof fails verification with altered public words, a different message or a changed Merkle opening.
