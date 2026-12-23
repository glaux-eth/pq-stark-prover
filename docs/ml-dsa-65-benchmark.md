# ML-DSA-65 and hash-based quorum signatures

The [v0.7.0 reference crate](../crates/ml-dsa-65) verified one ML-DSA-65 approval in **120.300 µs** on this machine. A signature and key together occupy **5,261 bytes**, the smallest of the three payloads. The key alone costs 61 times as many bytes as an SLH-DSA key. That matters for roster distribution even when a proof hides the raw approvals.

The Rust measurements cover successful verification. The ML-DSA L0 layout and gas crossovers are projections. The existing contracts still verify the SLH quorum program. This benchmark adds no ML-DSA AIR, recursive proof, Solidity verifier or program ID.

## One approval

| Metric | SLH-DSA-SHA2-128s | leanSPHINCS-160 | ML-DSA-65 |
| --- | ---: | ---: | ---: |
| Basis | Hash-only, FIPS 205 | Hash-only, experimental | Module lattices, FIPS 204 category 3 |
| Public key, bytes | 32 | 40 | 1,952 |
| Signature, bytes | 7,856 | 6,772 | 3,309 |
| Packed total, bytes | 7,888 | 6,812 | 5,261 |
| Rust verify median, µs | 688.665 | 789.996 | 120.300 |
| Min–max batch average, µs | 686.146–701.734 | 786.841–811.255 | 118.562–191.669 |
| SHA-256 compression blocks | 2,124 | 0 | 0 |
| Keccak-f[1600] permutations | 0 | 920 | 174 |
| Forward / inverse NTTs | 0 / 0 | 0 / 0 | 12 / 6 |
| NTT butterflies | 0 | 0 | 18,432 |
| L0 rows, comparison baseline | 262,144 | 360,448 hypothetical | 16,384 modeled |
| L0 rows, implemented AIR | 262,144 | 32,768 | Unimplemented |
| Quorum L2 verifier execution, gas | 3,110,749 fixture | Unmeasured | Unmeasured |

[FIPS 204](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf) bases ML-DSA on MLWE and SelfTargetMSIS, a variant of MSIS. The choice changes the assumptions on member signatures. The recursive proof has its own soundness budget. A category 3 signature alone gives no category 3 guarantee for the aggregate.

### Measurement protocol

The [benchmark](../crates/ml-dsa-65/examples/benchmark.rs) uses optimized Rust 1.100.1 on Darwin arm64. Each verifier gets ten warmups and eleven batches of 100 calls on one fixed valid input. The table gives the median and range of per-batch averages from one run. Inputs pass through `black_box`. Timing excludes key generation, signing, trace extraction and cost estimation. The ML-DSA figure includes its inline operation counters, since `verify` calls `verify_counted`. Cache warmth, host load and implementation choices affect these numbers.

* SLH and ML sign 32 bytes of `0x42` with an empty context. SLH uses three 16-byte seeds filled with 1, 2 and 3. ML uses 32 bytes of `0x11`. The [SLH verifier](../crates/slh-dsa/src/lib.rs) records the seed block, message hashing and the signature-dependent chains. The AIR reserves 4,096 compression slots including padding.
* lean uses its native 40-byte message from [key0_0.bin](../lean-sphincs/crates/lean-sphincs-core/tests/vectors/key0_0.bin). Its [core trace](../lean-sphincs/crates/lean-sphincs-core/src/lib.rs) contains 920 permutations for 900 calls with Keccak padding.
* ML uses deterministic pure mode, a zero 32-byte signing randomizer and `00 || len(ctx) || ctx || message`. Its [SHAKE implementation](../crates/ml-dsa-65/src/shake.rs) uses suffix `0x1f`. Each verification expands the matrix afresh.

### Exact ML-DSA verification counts

[`verify_counted`](../crates/ml-dsa-65/src/lib.rs) returns counts only after checking the reconstructed 48-byte challenge. The sponge counts each permutation as it runs. The following counts apply to the measured input.

| Operation | Count | Detail |
| --- | ---: | --- |
| SHAKE128, ExpandA | 150 | 30 streams, 7,688 candidates, 7,680 accepted |
| SHAKE256, tr | 15 | 1,952-byte public key |
| SHAKE256, μ | 1 | 64-byte tr plus 34 framed bytes |
| SHAKE256, SampleInBall | 1 | 57 index draws, 49 accepted |
| SHAKE256, challenge | 7 | 64-byte μ plus 768-byte w1Encode |
| SHAKE256 total | 24 | Rate 136 bytes, including final padding |
| Forward NTT | 12 | Five z, six scaled t1, one challenge |
| Inverse NTT | 6 | One per output polynomial |
| Butterflies | 18,432 | 18 transforms × 8 stages × 128 |
| Inverse normalization / t1 shifts | 1,536 / 1,536 | Scale by inverse of 256 / shift by 13 |
| Pointwise products | 9,216 | 30 polynomials in A·z and six in c·(2^13 t1) |
| Modular accumulations / subtractions | 6,144 / 1,536 | Four sums and one difference per output coefficient |
| Strict z range checks | 1,280 | Absolute value below 524,092 |
| UseHint | 1,536 | 33 set bits, maximum 55 |

SHAKE counts can vary with rejection sampling and message length. For example, μ needs a second permutation at 70 message bytes with empty context, since the prefix plus tr already consumes 66 bytes. Hint indices must increase within each polynomial, cumulative offsets must be monotone and bounded, and unused index bytes must be zero.

## Goldilocks trace and prover work

The [estimator](../crates/ml-dsa-65/src/stark_cost.rs) lifts canonical residues modulo `q = 8,380,417` into `p = 2^64 − 2^32 + 1`. For each product, the [arithmetic](../crates/ml-dsa-65/src/poly.rs) computes the residue from an integer product with witness equation `a·b = q·k + r`. With operands, k and r in [0,q), both sides fit below p. An AIR must enforce those bounds. The measured verification has **29,184** such products across butterflies, pointwise multiplication and inverse normalization. The t1 shift fits directly because `1023 × 8192 = q − 1`.

The model reuses a wide Keccak row for eight arithmetic lanes during other phases. It rounds each parallel operation count up to a multiple of eight before dividing. Sampling can pack candidates across stream boundaries. Challenge draws and the 61 hint bytes each take a serial row. It assumes fused z decoding and bounds, t1 decoding and shifting, and hint use and w1 packing.

| Modeled phase | Active rows |
| --- | ---: |
| 174 Keccak permutations × 24 rounds | 4,176 |
| Matrix candidates and challenge draws | 1,018 |
| Butterflies and inverse normalization | 2,496 |
| Linear algebra including t1 shifts | 2,304 |
| z checks, hint decoding and UseHint | 413 |
| Total / next power of two | **10,407 / 16,384** |

The width starts from the [Keccak AIR](../lean-sphincs/crates/keccak-air/src/columns.rs) with 3,584 main columns and 4,004 constraints. The estimate adds 42 rate words and 64 control columns, reserves 128 fixed and 64 auxiliary columns, and budgets 288 gated constraints per arithmetic lane plus 256 for routing and control. For scale, checking a value and its slack against q − 1 takes two 23-bit decompositions. Four such pairs consume 184 bit checks per lane. These are engineering allowances. A complete AIR would still need to demonstrate byte routing, range enforcement, lookup consistency and fixed bounds for variable sampling.

| L0 geometry | Main / fixed / auxiliary | Constraints | Witness words | Dense constraint slots |
| --- | ---: | ---: | ---: | ---: |
| [SLH](../crates/slh-air/src/columns.rs), 262,144 rows | 216 / 66 / 12 | 282 | 66,060,288 | 73,924,608 |
| [lean](../lean-sphincs/crates/lean-sphincs-air/src/lib.rs), 32,768 rows | 3,618 / 90 / 9 | 5,729 | 119,439,360 | 187,727,872 |
| ML estimate, 16,384 rows | 3,690 / 128 / 64 | 6,564 | 63,602,688 | 107,544,576 |

The 360,448-row lean baseline is a hypothetical scenario at 11 times the [repository layout](../lean-sphincs/docs/lean-sphincs-air-spec.md). No layout in this repository produces it. The work table uses the implemented width and row count together. ML has 1/16 of the SLH rows, half of the implemented lean rows and 1/22 of the hypothetical lean baseline. Its projected witness still occupies **0.96×** the SLH words and **1.45×** the dense constraint slots. Auxiliary columns hold cubic extension elements of three Goldilocks words each, so witness words count rows × (main + 3 × auxiliary). Slots count rows × constraints. These proxies omit degree, blowup, FFTs, commitment hashing, grinding and recursion. No ML prover time or peak memory has been measured.

## ERC-8569 and direct verification

The draft [IQuorumVerifier](../quorum/examples/IQuorumVerifier.sol) exposes `verifyQuorum(bytes32,bytes32,uint256,bytes)` with ERC-165 ID `0xcf61b5e4`. Its [adapter](../quorum/examples/ZeroDkgQuorumVerifierAdapter.sol) binds the roster, digest and policy to a specific proof program. Supporting another signature scheme requires a corresponding proof program and verifier binding.

The [blinded SLH fixture](../quorum/README.md) has two approvals, capacity 16 and a 103,993-byte proof. The underlying L2 proof verifier costs **3,110,749 gas**. The controller costs 3,224,648 including verification. The 104,388-byte controller transaction costs **4,915,856 gas** with all bytes nonzero and no refund. These figures exclude any separate adapter overhead. For both alternative backends the model holds that outer cost fixed as a scenario. It does not measure new L2 bytecode or rollup-specific fees.

The [repository comparison](../quorum/scripts/bench_quorum_comparison.py) supplies direct execution inputs for SLH and lean. Here every approval carries **both** key and signature. For packed bytes B and execution E per approval, [Prague calldata pricing](https://eips.ethereum.org/EIPS/eip-7623) gives `G(t) = 21,000 + t × max(16B + E, 40B)` under the all-nonzero assumption. This excludes ABI framing, roster access and policy checks on the direct path. The floor applies to the whole transaction. Gas t* is the first integer t with G(t) above 4,915,856. The byte crossover uses tB above 104,388.

| Direct path | B | E, gas | 16B / 40B, gas | One tx, gas | Gas t* | Byte t* |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| SLH | 7,888 | 856,821 | 126,208 / 315,520 | 1,004,029 | 5 | 14 |
| lean | 6,812 | 91,330 | 108,992 / 272,480 | 293,480 | 18 | 16 |
| ML, calldata floor only | 5,261 | 0 | 84,176 / 210,440 | 231,440 | 24 | 20 |
| ML, illustrative execution | 5,261 | 250,000 | 84,176 / 210,440 | 355,176 | 15 | 20 |
| ML, illustrative execution | 5,261 | 1,000,000 | 84,176 / 210,440 | 1,105,176 | 5 | 20 |

There is no measured direct ML EVM verifier here. At nine approvals, the fixed proof wins if ML execution exceeds **459,696 gas per signature** under these assumptions. The floor-only row gives the latest possible gas crossover in this model. Thresholds above 16 extrapolate beyond fixture capacity. Different proof sizes, sharing, key registration or calldata composition move the thresholds. Including keys shifts lean from the repository's signature-only crossover of 19 to 18.

## Reproduction and limits

Run from the repository root. The standalone workspace uses only the Rust standard library. The comparison script compiles both existing reference libraries directly with the same `rustc -O` flags and writes build outputs under the new crate.

```sh
cargo fmt --manifest-path crates/ml-dsa-65/Cargo.toml --all -- --check
cargo clippy --manifest-path crates/ml-dsa-65/Cargo.toml --all-targets --offline -- -D warnings
cargo test --manifest-path crates/ml-dsa-65/Cargo.toml --release --offline
cargo run --manifest-path crates/ml-dsa-65/Cargo.toml --release --offline --example benchmark
sh crates/ml-dsa-65/compare.sh
```

[Vector tests](../crates/ml-dsa-65/tests/vectors.rs) check SHAKE against [NIST examples](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values) and both encoded keys against SHAKE256 fingerprints of [ACVP keyGen group 2, case 26](https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.43/gen-val/json-files/ML-DSA-keyGen-FIPS204). The deterministic signature fingerprint comes from OpenSSL 4.1.1 with the same test seed, message `abc` and context `quorum`. OpenSSL is unnecessary for running the tests. The crate is variable-time reference code with no secret erasure or certification. Keep production signing keys out of this benchmark.
