# ML-DSA-65 L0 proof measurements · v0.8.0

The [workspace crate](../crates/ml-dsa-65-air) proves one pure-mode FIPS 204 verification over Goldilocks. The key, signature, message and context are public. The verifier derives a statement-specific fixed commitment from them. A digest alone is insufficient to reconstruct this key.

## Measured proof

The fixture matches the [native benchmark](ml-dsa-65-benchmark.md). Key generation takes a 32-byte seed filled with `0x11`. Deterministic signing uses 32 bytes of `0x42` and an empty context. The fixture checks the resulting signature with the reference verifier before timing. The prover and verifier independently prepare their keys.

| Quantity | Measured value |
| --- | ---: |
| Rows | 1,024 |
| Main columns | 4,761 |
| Fixed columns | 272 |
| Cubic extension auxiliary columns | 15 |
| Total logical columns | 5,048 |
| Shifted openings | 1,650 |
| Constraints per row | 6,814 |
| Maximum trace degree | 8 |
| Public Goldilocks elements | 53 |
| Serialized proof bytes | 5,394,464 |

The run used Rust 1.100.1, release mode, Darwin arm64 and the `std` feature of `stark-core`. The table records wall-clock milliseconds from three invocations of the proof test run alone. Setup includes expansion and the fixed Merkle commitment. Proving includes trace creation. Verification uses a freshly prepared key. Proof size comes from `Proof::to_bytes()` outside the timers. Serialization, key generation, signing, native verification and the negative tests are excluded.

| Run | Prover setup (ms) | Prove (ms) | Verifier setup (ms) | Verify (ms) | Verifier setup + verify (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 219.851958 | 30,971.943958 | 333.253917 | 59.276750 | 392.530667 |
| 2 | 205.016500 | 22,939.515500 | 367.846041 | 93.621708 | 461.467749 |
| 3 | 199.305542 | 25,130.647541 | 182.635500 | 64.909208 | 247.544708 |
| **Median** | **205.016500** | **25,130.647541** | **333.253917** | **64.909208** | **392.530667** |

The last column reports the sum within each run. Its median is computed from those sums. Host load varied, so the timings describe this sample only.

The protocol uses the Keccak backend, cubic extension challenges, blowup 8, 120 independent query draws, no grinding, folding arity 4 and final length 16. The measurements cover one L0 proof only. There is no signature privacy claim, recursive aggregation, on-chain verification measurement or independent security audit.

## Statement and preprocessing

Construct `Statement { pk, message, context, signature }` and call `prepare()` on each side. The prover calls `prove()` and the verifier calls `verify(&proof)` with its own prepared statement. The public API keeps the AIR and fixed key private.

* [Preprocessing](../crates/ml-dsa-65-air/src/inputs.rs) checks context length and canonical hint coding, unpacks signed responses and scales the ten-bit public coefficients by 8,192. It expands each public SHAKE128 stream from `rho || column || row`, rejects candidates outside the modulus and applies the inverse NTT to obtain coefficient order. It runs SampleInBall from the public 48-byte challenge. It also computes `tr` from the key and `mu` from the formatted message with native SHAKE256, because both digests are public words and fill the fixed sponge prefixes. These two digests, the two rejection samplers and the inverse transform of public A are verifier work outside the trace. The in-trace key and message sponges recheck digests the verifier already holds. Only the challenge sponge depends on w1, which the verifier never computes. The verifier never computes the matrix-vector product or UseHint, and never calls the reference signature verifier.
* The public vector contains 16 little-endian 32-bit words of `tr`, 16 of `mu`, 12 of the challenge, eight of the acceptance commitment and a final one. The commitment is the first 32 bytes of SHAKE256 over the ASCII string `ml-dsa-65-air.accept.v1`, followed by `tr || mu || signature || 0x01`. The verifier computes this commitment. The AIR checks the one and binds all 53 words to the fixed columns by polynomial evaluation at a second transcript challenge. The core absorbs the fixed root and public words before committing to the auxiliary phase.
* The [sponge](../crates/ml-dsa-65-air/src/sponge.rs) checks SHAKE256 on the encoded key, then on `tr || 0x00 || len(ctx) || ctx || message`, then on `mu || w1Encode`. Each digest is compared to the public words. The same words supply the next prefix. The trace enforces absorption, all 24 Keccak rounds per block, SHAKE padding via the fixed schedule, squeezing and a reset to zero. A 34-word shift register feeds each 136-byte challenge block. Eight little-endian four-bit UseHint outputs form each pushed word.
* The benchmark executes 15 + 1 + 7 permutations in the trace. The first 402 rows cover the key and formatted message, including resets. Challenge absorption overlaps the 192 arithmetic rows. The last reset is at zero-based row 665, followed by idle rows through 1,023. Longer messages can increase the power-of-two trace length. The earlier 16,384-row estimate included in-trace sampling and a different arithmetic layout.

## Integer checks and polynomial identity

The [arithmetic chip](../crates/ml-dsa-65-air/src/arithmetic.rs) proves both `524091 + z` and `524091 - z` have 20-bit nonnegative representations. Their sum is below the Goldilocks modulus, so these checks enforce the strict interval for all 1,280 coefficients. The same decoded response polynomials supply each of the six output groups.

For each group let `P = sum_j A_j z_j - (8192 t1) c` be the ordinary integer polynomial before reduction. The prover commits to degree-at-most-255 polynomials W, K and U. With r sampled in the cubic extension after this commitment, the AIR enforces

```text
P(r) = W(r) + 8380417 K(r) + (1 + r^256) U(r).
```

U contains the upper half of the ordinary product, while K is the quotient after negacyclic folding. Fifteen auxiliary columns evaluate the twelve factors and the three committed polynomials by Horner recurrences, with eight coefficients per step and a fresh boundary every 32 rows. An incorrect identity gives a nonzero polynomial of degree at most 511. At a uniform extension point its root probability is at most 511 divided by the extension field size per identity, separately from the core proof error. The public-word check has degree at most 52 in its independent challenge.

Each ordinary or folded coefficient has absolute value bounded by `256 (q-1) (5 × 524091 + 1) < 2^53`. U is constrained to signed 54 bits and K to signed 31 bits. The absolute coefficient discrepancy is bounded by the product bound plus `2^53 + q × 2^30 + q`, below even `2^63`. Consequently a zero field coefficient gives an integer equality. The use of a signed representative for W handles the interval wrapping through q.

With `g = 261888`, W is `2g × high + low` for a four-bit high part. Positive low values are `mag + 1` and nonpositive values are `-mag`. A bounded slack enforces `mag ≤ g - 1` except for the single permitted pair `(high, low) = (0, -g)`. This yields exactly q representatives. Hints are Boolean. The four-bit output must differ from the adjusted high value by zero or ±16. A cyclic running count resets at the last coefficient group and requires the total plus a six-bit nonnegative slack to equal 55.

## Reproduction

```sh
cargo test -p ml-dsa-65-air --release --locked --offline measured_proof -- --nocapture
cargo test -p ml-dsa-65-air --release --locked --offline
cargo clippy -p ml-dsa-65-air --all-targets --locked --offline -- -D warnings
cargo fmt --all -- --check
```

The [tests](../crates/ml-dsa-65-air/src/tests.rs) evaluate the actual AIR emitter, count its residuals and exercise both strict norm endpoints, a modified product coefficient with regenerated auxiliary columns, hint and weight changes, a changed challenge, sponge wiring, public inputs and corrupted proof data. Additional arithmetic tests alter a nibble and its matching queue word together. A bad challenge also exercises the full prover's constraint rejection. A degree test propagates formal degrees through both chips.
