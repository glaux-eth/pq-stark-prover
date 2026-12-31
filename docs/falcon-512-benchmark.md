# Falcon-512 verification and quorum costs

> **Archived `v0.6.0` / `v0.7.0` measurements and projections.** This page records the Rust verifier benchmark and Round-3 KAT provenance, the `4,096`-row L0 projection and the historical EVM verifier that took a precomputed NTT key. The implemented L0 AIR uses `512` rows. The `v0.9.0` direct verifier takes the canonical key and uses `831,810–879,145` execution gas across 16 Round-3 KATs. Its packed key-and-signature model gives `t* = 6`. The `v0.9.0` C16 STARK L2 fixture has one Round-3 KAT approval with inactive padding and uses `~5.61M` direct execution / `~8.36M` direct tx / `~8.46M` ERC-8569 tx with `171,536 B` of wire. These unaudited benchmarks are for local testing and testnets only. [Implemented L0 AIR](falcon-512-l0-air.md) · [Five-scheme comparison](pq-signature-comparison.md)

The [v0.7.0 verifier](../crates/falcon-512/src/lib.rs) accepted **16/16** Round-3 padded signatures. Median verification took **18.605 µs** across all 16 inputs. The archived signature-only model first saved gas at **four SHAKE approvals** with the historical SLH-DSA controller transaction held fixed.

## What was measured

| Per approval | SLH-DSA-SHA2-128s | leanSPHINCS-160 | ML-DSA-65 | Falcon-512 |
|---|---:|---:|---:|---:|
| Public bytes | 32 | 40 | 1,952 | 897 |
| Signature bytes | 7,856 | 6,772 | 3,309 | 666 |
| Packed total bytes | 7,888 | 6,812 | 5,261 | 1,563 |
| Fixed input median, µs | 701.197 | 806.127 | 124.349 | 15.697 |
| Batch average range, µs | 698.463–711.405 | 800.426–813.827 | 122.902–127.198 | 15.693–15.729 |
| SHA-256 compression blocks | 2,124 | 0 | 0 | 0 |
| Keccak-f[1600] permutations | 0 | 920 | 174 | 8 on row 0, 8–9 overall |
| Forward / inverse NTTs | 0 / 0 | 0 / 0 | 12 / 6 | 2 / 1 |
| Butterflies | 0 | 0 | 18,432 | 6,912 |
| Pointwise products | 0 | 0 | 9,216 | 512 |

All four software verifiers use integer arithmetic. The timings are optimized Rust 1.100.1 on Darwin arm64. Each fixed-input measurement uses ten warmups and eleven batches of 100 successful calls, reporting the median of the batch averages. The [Falcon benchmark](../crates/falcon-512/examples/benchmark.rs) also cycles over all 16 KATs, with 100 complete passes per batch and a range of 18.168–33.877 µs per approval. Inputs pass through `black_box`. Timing includes canonical decoding and the forward transform of the public polynomial. It excludes fixture parsing, signing, trace construction and layout calculations. Host load, CPU frequency, input choices and implementation differences affect the results.

The comparison used the [SLH code](../crates/slh-dsa), [lean core](../lean-sphincs/crates/lean-sphincs-core) and a separate v0.7.0 ML-DSA-65 checkout compiled read-only with `rustc -O`. Its comparison example measured all three. ML uses [FIPS 204](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf) pure mode, a 32-byte seed filled with `11` hex and a zero signing randomizer. Its count splits into 150 SHAKE128 permutations for matrix expansion and 24 SHAKE256 permutations. SLH uses three 16-byte seeds filled with 1, 2 and 3. Both sign 32 bytes of `42` hex with empty context. Lean uses the native 40-byte message from [key0_0.bin](../lean-sphincs/crates/lean-sphincs-core/tests/vectors/key0_0.bin). The ML source is now included in this repository under [`crates/ml-dsa-65`](../crates/ml-dsa-65) (see the [ML-DSA-65 benchmark](ml-dsa-65-benchmark.md)). Only the Falcon timings and counters run in this crate.

## Profile and parity

The wire target is [Falcon Round 3](https://falcon-sign.info/falcon.pdf), category 1, [padded format](https://falcon-sign.info/impl/falcon.h.html). The `0x39` byte identifies the signature encoding. The `0x1f` suffix selects SHAKE256. The transcript contains exactly the 40-byte nonce followed by the caller's message, here a 32-byte digest. There is no implicit prehash, context framing or public-key hash. The [NIST FN-DSA update](https://csrc.nist.gov/presentations/2025/fips-206-fn-dsa-falcon) describes changes including the BUFF transform. These KAT results establish Round-3 parity only. A deployment must pin the precise transcript and signature profile. Signing involves Gaussian sampling and floating-point implementation and side-channel considerations off-chain. This crate performs verification only.

* The public encoding starts with `09` hex. All 512 big-endian 14-bit coefficients must be below 12,289.
* The 625-byte compressed field encodes sign, seven low magnitude bits, then a unary quotient terminated by one. The decoder rejects negative zero, magnitudes above 2,047, missing bits and any nonzero trailing bit.
* HashToPoint consumes big-endian 16-bit draws, discards values at least 61,445 and reduces accepted draws modulo 12,289 until it has 512. The 72-byte KAT transcript fits one rate block. Each 136-byte output block supplies 68 draws. Four KATs use eight permutations and twelve use nine. The verifier places no KAT-derived cap on sampling.
* The transform uses root 49 of order 1,024 and evaluates at odd powers in bit-reversed order. Compute `s1 = c − s2·h` modulo both `X^512 + 1` and 12,289, then center in [−6,144, 6,144]. The combined squared norm uses a 64-bit accumulator. The two archived wire cases give exactly **34,034,726 accepted** and **34,034,727 rejected**.

### Fixture provenance

The [compact fixtures](../crates/falcon-512/tests/vectors) are self-contained in this repository under `crates/falcon-512/tests/vectors` (originally extracted from the retired private `pq-compact-module` benchmark archive, `test/vectors/falcon512`). The archive manifest attributes generation and verification to the unmodified [official Round-3 implementation](https://falcon-sign.info/Falcon-impl-20211101.zip) (`FALCON_SIG_PADDED`). These are seeded reference cases, with no claim of NIST validation.

| Original file | SHA-256 |
|---|---|
| `round3_padded_kats.json` | `3bddbac1e3fa75fe07647b21649fd2bb93805c4c664c91671b37ae874009ec89` |
| `boundary_vectors.json` | `f0c98542c8b6bca44e0bf2d280e60f9e406daaa36ae9e34f23d3712efe1ec5e3` |

`pk.txt` stores three distinct canonical encodings. Each line in `round3.txt` preserves the original row order and contains a zero-based public polynomial index, digest hex, signature hex, draw count, payload bit count, squared norm and 32-byte SHAKE256 fingerprint. The fingerprint covers the concatenated NTT residues, challenge residues and signed decoded coefficients as big-endian 16-bit words. It was generated independently with Python hashlib from the archived arrays. The [component tests](../crates/falcon-512/tests/components/mod.rs) check those intermediates and compare multiplication against schoolbook convolution. The remaining files cover the two wire norms, extreme coefficients, the tenth SHAKE block and a synthetic 101-rejection stream. The latter two are component cases only.

## Goldilocks L0 projection

[Operation counters](../crates/falcon-512/src/stark_cost.rs) run inside the verification loops. Each transform has 9 stages of 256 butterflies, giving 4,608 forward and 2,304 inverse butterflies. Including 512 pointwise multiplications and 512 inverse scales gives 7,936 modular products. There are 512 centered s1 values, 512 bounded s2 values, 1,024 squares and 1,024 additions into a zero-initialized sum. The range counts include bounds enforced by construction.

For canonical residues modulo `q = 12289`, both sides of `a·b = q·k + r` are below the Goldilocks modulus `2^64 − 2^32 + 1` when k and r are also canonical. Even the maximum decoded norm is only 21,472,739,840. No limb splitting is needed. The AIR must still constrain quotients, remainders, signs, modular corrections and index routing.

| Phase | Scheduling assumption | Active rows over the 16 inputs |
|---|---|---:|
| Unpacking | 8 public coefficients per row, 1 signed codeword per row, then 24 padding bits per row | 579–581 |
| SHAKE256 | One Keccak round per row | 192 or 216 |
| Sampling | One draw per row including rejected draws | 538–561 |
| Ring arithmetic | 8 butterflies, pointwise products or scales per row | 992 |
| Norm | 8 coefficient pairs per row plus one final comparison | 65 |
| Total on individual inputs | Round up to a power of two | **2,367–2,415 → 4,096** |

The width starts from the [Keccak AIR](../lean-sphincs/crates/keccak-air/src/columns.rs) with 3,584 main columns and 4,004 constraints. The model adds 34 rate words and 64 control columns, reserves 128 fixed and 64 auxiliary columns and budgets 192 arithmetic constraints per lane plus 256 shared codec and routing constraints. For scale, decomposing a residue and its slack to q − 1 takes 28 bit checks. Five such values consume 140 of a lane's 192 constraints. Arithmetic phases reuse the wide Keccak columns. The model assumes fused byte routing, header checks and sponge padding. It requires a working lookup or permutation argument and a policy for variable draw counts before it can become a fixed AIR.

| L0 basis | Rows | Main / fixed / auxiliary | Constraints | Rows × constraints |
|---|---:|---:|---:|---:|
| [SLH AIR](../crates/slh-air/src/lib.rs) | 262,144 | 216 / 66 / 12 | 282 | 73,924,608 |
| [lean AIR](../lean-sphincs/crates/lean-sphincs-air/src/lib.rs) | 32,768 | 3,618 / 90 / 9 | 5,729 | 187,727,872 |
| ML-DSA-65 projection | 16,384 | 3,690 / 128 / 64 | 6,564 | 107,544,576 |
| Falcon-512 projection | 4,096 | 3,682 / 128 / 64 | 5,796 | 23,740,416 |

The alternative **360,448-row** lean comparison is an assumed input. No AIR or measurement in this repository derives it. It is 88 times the proposed Falcon row count. The [implemented lean layout](../lean-sphincs/docs/lean-sphincs-air-spec.md) uses 22,080 permutation rows, 2,145 semantic rows and 8,543 padding rows, or eight times the Falcon estimate in total. SLH reserves 4,096 SHA-256 compression slots. The companion ML model uses 10,407 active rows with eight arithmetic lanes. Dense constraint counts omit degree, blowup, FFTs, commitment work and recursion. No Falcon proof size, proving latency or memory use was measured.

## Direct EVM gas and ERC-8569

The archived `VerifierVectorsTest` ran under Forge 1.7.1, Solidity 0.8.28, optimizer 200, Prague, via-IR disabled. The table counts gas inside successful `verify` static calls. Each suite verified its own 16 signatures. Cross-suite calls, deployment, key conversion, caller overhead and transaction calldata are excluded. Both contracts take a **1,024-byte precomputed NTT public polynomial** and a digest. The Rust benchmark starts from 897 canonical bytes and performs one extra forward NTT.

| Archived contract | Minimum | Median | Maximum observed | Row 0 |
|---|---:|---:|---:|---:|
| `Falcon512PaddedShake` | 1,282,095 | 1,363,867 | 1,365,693 | 1,283,040 |
| `Falcon512PaddedKeccak` | 566,175 | 567,398.5 | 569,267 | 567,422 |

The second contract hashes `nonce || digest || uint32_be(counter)` with EVM Keccak-256 starting at zero. This separate suite changes HashToPoint. Its gas cannot be substituted for Round-3 SHAKE verification.

The archived model assumes enrolled keys, packed signatures, all-nonzero calldata, no refund and one transaction for t approvals. For execution cost E and signature length B, the marginal cost is `M = max(E + 16B, 40B)`. The raw transaction costs `21,000 + t·M`. The `v0.5.1` blinded capacity-16 controller fixture costs `21,000 + 3,224,648 + 16 × 104,388 = 4,915,856` gas, including `3,110,749` gas for proof verification. Holding the full transaction fixed gives first strict savings at `t* = floor((4,915,856 − 21,000) / M) + 1`. [Repository transaction model](../quorum/scripts/bench_quorum_comparison.py) · [Controller fixture](../README.md#zero-dkg-stark-quorum)

| Direct case | Execution per signature | Marginal gas | Projected t* |
|---|---:|---:|---:|
| SLH | 856,821 | 982,517 | 5 |
| lean | 91,330 | 270,880 | 19 |
| ML, calldata floor only | 0 assumed | 132,360 | 37 |
| ML, illustrative execution | 1,000,000 assumed | 1,052,944 | 5 |
| Falcon SHAKE, sample maximum | 1,365,693 | 1,376,349 | **4** |
| Falcon Keccak, sample maximum | 569,267 | 579,923 | **9** |

At three and four SHAKE approvals the raw totals are 4,150,047 and 5,526,396 gas. Using the smallest measured SHAKE frame also gives four. The Keccak crossover stays at nine across its sample. The illustrative ML-DSA-65 rows predate the direct verifier. The floor-only case gives an upper bound on the crossover under this model. Thresholds above 16 exceed the measured fixture capacity. Raw transactions omit key retrieval, ABI framing, authorization and replay checks. Changing the proof program, capacity, sibling sharing or calldata mix can move the crossover.

The draft [IQuorumVerifier](../quorum/examples/IQuorumVerifier.sol) receives a roster root, action digest, policy and proof. The [adapter](../quorum/examples/ZeroDkgQuorumVerifierAdapter.sol) binds a specific proof program. A Falcon deployment would need an AIR, recursive verifier and distinct program binding including the signature profile. The standalone verifier and cost model leave that interface and its contracts unchanged.

## Reproduction

Run from the repository root. The root workspace includes `crates/*`. Direct Cargo's generated lockfile and build artifacts into the crate to preserve the tracked workspace lockfile.

```sh
export CARGO_TARGET_DIR="$PWD/crates/falcon-512/target"
mkdir -p "$CARGO_TARGET_DIR"
export CARGO_RESOLVER_LOCKFILE_PATH="$CARGO_TARGET_DIR/Cargo.lock"
cargo fmt --manifest-path crates/falcon-512/Cargo.toml --all -- --check
cargo clippy --manifest-path crates/falcon-512/Cargo.toml --all-targets --offline -- -D warnings
cargo test --manifest-path crates/falcon-512/Cargo.toml --release --offline
cargo run --manifest-path crates/falcon-512/Cargo.toml --release --offline --example benchmark
```

The archived EVM comparison command below originally ran against a read-only checkout of the retired private `pq-compact-module` benchmark archive with the same absolute build directory exported (the Rust benchmark and KAT fixtures in `crates/falcon-512/tests/vectors` are fully self-contained in this repository). In each test's trace, select the 16 calls to the matching contract's `verify` that returned true.

```sh
forge test --offline --out "$CARGO_TARGET_DIR/out" --cache-path "$CARGO_TARGET_DIR/cache" \
  --match-test 'test(Round3|Keccak)KnownAnswers' -vvvv
```
