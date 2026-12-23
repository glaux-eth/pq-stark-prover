# Stage B · WHIR and multilinear sumcheck

**NO-GO for this configuration.** At 32,768 evaluations the smallest verified proof was **108,288 B**. Its direct transaction cost **8,141,978 gas**. It misses the decimal 85 KB target by 23,288 B and the 3.5M gas target by 4,641,978 gas. The 48 KB stretch target also fails. The measured calldata alone imposes a 4,365,000 gas floor. Optimizing arithmetic alone cannot meet the transaction budget.

The deployment checks pass. Both fork profiles produce **8,276 identical runtime bytes**, leaving 16,300 B under [EIP-170](https://eips.ethereum.org/EIPS/eip-170). Runtime SHA-256 is `494400a2984afd122259b74f7f07a2a00173865583d6e88f967cdcfbb84cf078`.

## Decision table

| Case | Wire or proof B | Execution gas | Total tx gas | Runtime B | Prove ms | Verify ms | Finite classical bits |
|---|---:|---:|---:|---:|---:|---:|---:|
| v0.6.0 FRI, execute upper bound | 180,305 | — | — | — | — | — | 161.157386–162.122066 |
| Stage A FRI, supplied comparison | ~119,000–127,000 | — | ~5,000,000 | — | — | — | — |
| WHIR 1/8, Keccak, target 128 | 108,288 | 6,383,378 | 8,141,978 | 8,276 | 132.839 | 1.037 | 130.5562 |
| WHIR 1/8, K320, target 160 | 137,856 | 7,895,716 | 10,126,144 | 8,276 | 201.991 | 1.740 | 162.5500 |
| WHIR 1/8, K384, target 160 | 148,128 | 7,841,501 | 10,235,825 | 8,276 | 163.261 | 1.776 | 162.5500 |

The [v0.6.0 wire specification](../../quorum/docs/fp4-wire.md) gives a worst-case execute envelope and blinded system budget. Stage A numbers are reference estimates supplied for this experiment. Dashes mark unavailable measurements. Neither baseline was rerun. WHIR rows measure an isolated PCS statement on one deterministic base-field vector with the same table length as L2. They exclude WrapAir constraints, recursion, masking, and application framing. A smaller PCS proof here cannot establish savings for the complete application.

The finite bits column for WHIR bounds **interactive proximity and constraint error** under independent uniform challenges with fixed oracles. It excludes Fiat–Shamir reduction losses, hash security, and quantum security. The 32-byte digest at target 160 is a size experiment with only 128 generic classical collision bits. No end-to-end 160-bit or post-quantum security level is certified for these binaries.

## Measurements

All 12 profiles use the same input and public opening point. Proof bytes exclude the public statement. Calldata includes both arguments with ABI padding, offsets, lengths, and selector. Gas uses the same direct call on each fork.

| Rate | Digest B | Target | Proof B | Calldata B | Execution | Floor incl. base | Total tx | Prove ms | Verify ms | IOP bits |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1/4 | 32 | 128 | 115,392 | 116,196 | 7,556,371 | 4,649,520 | 9,428,779 | 65.476 | 1.177 | 130.1255 |
| 1/4 | 32 | 160 | 138,400 | 139,204 | 9,218,575 | 5,567,440 | 11,458,151 | 182.075 | 1.401 | 162.2968 |
| 1/4 | 40 | 128 | 125,984 | 126,788 | 7,734,303 | 5,071,340 | 9,775,439 | 108.473 | 1.716 | 130.1255 |
| 1/4 | 40 | 160 | 146,632 | 147,460 | 9,340,900 | 5,894,440 | 11,711,276 | 150.021 | 1.956 | 162.2968 |
| 1/4 | 48 | 128 | 131,808 | 132,612 | 7,654,392 | 5,302,170 | 9,787,860 | 108.173 | 1.687 | 130.1255 |
| 1/4 | 48 | 160 | 161,712 | 162,532 | 9,479,648 | 6,496,540 | 12,090,864 | 117.632 | 2.037 | 162.2968 |
| 1/8 | 32 | 128 | 108,288 | 109,092 | 6,383,378 | 4,365,000 | 8,141,978 | 132.839 | 1.037 | 130.5562 |
| 1/8 | 32 | 160 | 129,664 | 130,468 | 7,810,946 | 5,217,850 | 9,910,686 | 183.998 | 1.249 | 162.5500 |
| 1/8 | 40 | 128 | 116,088 | 116,900 | 6,494,512 | 4,676,750 | 8,377,812 | 173.571 | 1.476 | 130.5562 |
| 1/8 | 40 | 160 | 137,856 | 138,660 | 7,895,716 | 5,544,570 | 10,126,144 | 201.991 | 1.740 | 162.5500 |
| 1/8 | 48 | 128 | 123,088 | 123,908 | 6,445,878 | 4,956,530 | 8,441,090 | 172.708 | 1.477 | 130.5562 |
| 1/8 | 48 | 160 | 148,128 | 148,932 | 7,841,501 | 5,954,310 | 10,235,825 | 163.261 | 1.776 | 162.5500 |

[Full sweep](measurements.csv) includes **72 measured and verified profiles** for 15 through 20 variables (2¹⁵ through 2²⁰ table entries). The Rust release binary measures wall time with `Instant` on arm64, rustc 1.100.1. At 15 variables the table gives separate medians of three trials. Larger sizes use one trial each. Proving includes commitment, opening, grinding, and serialization. Input generation, fixture I/O and verification are outside the proving timer. Local load affects timings. Sizes are deterministic.

The [Foundry test](test/WhirSumcheckVerifier.t.sol) uses `lastCallGas` on a STATICCALL for execution, then measures an isolated CALL with exactly the same ABI bytes. It checks the latter against [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623). For `T = zero_bytes + 4 × nonzero_bytes`, total gas is `21,000 + max(4T + execution, 10T)`. There is no creation cost, access list, storage refund, or outer forwarding contract. The 128-target Keccak 1/8 call has 434,400 tokens. The test harness gas includes both calls and the byte-counting loop and is excluded from the table.

### Why the size gate fails

For the smallest profile, the expected payload is 70,197 B of opened rows, 34,769 B of siblings and 2,080 B of fixed messages. Just the two middle layers open about 54,869 B of quartic values. Each such row holds 16 values at 32 B each. Changing the Merkle digest alone leaves those costs in place.

For a tree level with `n` nodes and `q` independent draws, expected occupied nodes are `U(n) = n (1 − (1 − 1/n)^q)`. A proof sends `2 U(n/2) − U(n)` missing siblings on average. [The estimator](src/params.rs) also computes a tight maximum by using `min(q,n)` for occupancy at every level. Even the shortest profile has a 114,336 B maximum. The proof encodes one shared frontier per tree.

## What is verified

This is a non-hiding implementation of the constrained Reed–Solomon reduction in [WHIR, sections 5–7](https://eprint.iacr.org/2024/1586.pdf), using interleaved rows. There is no trusted setup. It uses the two local crates for field arithmetic and Keccak. It has its own transcript and wire format.

1. `commit` takes the Boolean evaluation table of a multilinear polynomial, indexed least significant variable first. For width `w = 2^k`, column `j` is the polynomial with coefficients `f[j + w i]`. A radix-two FFT evaluates each column on the same roots of unity. A leaf contains one evaluation from every column. The commitment includes a Merkle root and the OOD answer `Σ f[i] z^i` at a challenge derived from the header and root alone.
2. `open` accepts an arbitrary point `t` over the quartic field. The initial sumcheck batches the sum of squares, sum of cubes, OOD answer and multilinear value at `t` with powers 0 through 3 of a fresh challenge. The MLE weight is the Boolean equality polynomial. OOD and shift weights are the multilinear extensions of geometric sequences. Each round sends four cubic coefficients. Both verifiers enforce `g(0)+g(1)=claim` and update to `g(r)`.
3. Every four challenges bind four variables. Folding an opened row against the tensor of `(1−r,r)` evaluates the folded coefficient vector at the row point. The prover re-encodes that vector at the next rate, commits, then answers a new OOD challenge. Only then does the verifier sample old-domain rows. The new claim combines the prior sumcheck claim, OOD answer and authenticated folded row evaluations with successive powers of a fresh scalar. The verifier retains these linear constraints through the terminal check.
4. At 15 variables the layers have widths 16, 16, 16, 4 and rates 1/4 or 1/8, then 1/16, 1/64, 1/256. The shortened last group leaves two entries to reveal before the final queries. Both verifiers check those entries against all final sampled rows and directly evaluate the remaining weighted sum. Larger Rust profiles continue multiplying the blowup by four per extra layer.
5. The caller must pin the expected profile, commitment, claims and point. The statement is four header bytes (variable count, initial log blowup, digest bytes, target), root, first OOD answer, square sum, cube sum, MLE value and coordinates. Proof sections contain cubics, next root and OOD answer or terminal pair, big-endian eight-byte nonce, sorted distinct rows, then missing siblings in level order. Trailing bytes fail verification.

The modulus is `2^64 − 2^32 + 1` and `u^4 = 7`. Quartic words contain four canonical big-endian limbs in increasing degree. Initial rows use just the eight-byte base element. For digest length 32, 40 or 48, take the indicated prefix of the local twin Keccak construction. Hash tags 1–7 separate leaves, nodes, initialization, absorption, challenges, queries and grinding. Field draws reject noncanonical words. OOD draws additionally require a nonzero cubic limb. Each nonce must yield eight leading zero bits. Query expansion hashes the full resulting state with a big-endian block counter and uses eight 32-bit words per block. Power-of-two masking samples with replacement. Duplicate indices collapse only after sampling.

## Finite classical error budget

The original WHIR Johnson configuration invokes a conjecture. Here the line bound comes from [the quantitative Johnson theorem, Theorem 4.4, equations 38–39 and Corollaries 6.6–6.7](https://eprint.iacr.org/2026/2056.pdf). The interleaved result applies to each binary fold, since `(1−r) a + r b = a + r (b−a)`. No capacity assumption or security credit for grinding enters the calculation.

For each layer let `N` be the table length, `n` the number of encoded rows, `D = N/w − 1`, `A = ceil(sqrt(n (D+1)))`, and `L = floor(n (A−D)/(A²−nD))`. The chosen agreement is strictly above the finite Johnson threshold for degree D. With slack `sqrt((D+1)/n) − sqrt(D/n)`, the theorem's multiplicity is `max(3,D+1)` by rationalization. Set `t = max(3,D+1) + 1/2`. The exceptional count per binary fold is bounded by `E = 8 n² t³ / (3D)`.

For target `s` and log blowup `b`, draw `q = ceil(2(s+3)/b)` times. At rate 1/8 the schedules are (88,66,44,33) and (109,82,55,41). With `p` the base modulus and `q_prev = 0` initially, the union bound sums these terms over layers.

| Event | Charged probability |
|---|---|
| Two candidates agree at the OOD point | `choose(L,2) (N−1) / (p³ (p−1))` |
| Random combination hides an inconsistent constraint | `L (q_prev+3) / p⁴` |
| A binary fold is exceptional or a cubic identity fails to distinguish a candidate | `k (E+3L) / p⁴` |
| All old-domain samples agree with a distant candidate | `((A−1)/n)^q` |

The OOD test singles out at most one candidate in the new list before old-domain sampling, except on the charged collision event. If its folded agreement reaches A, mutual correlated agreement lifts it to a prior candidate except on the charged fold events. If it falls short, every draw must hit one of at most A−1 rows. The terminal pair is already fixed before sampling. The random combination degree is three initially and at most `q_prev+1` later. Duplicate queries can only reduce that degree. The cubic identity term is charged at every binary step.

Rust rounds each exceptional count up and uses a common denominator of 2²⁵⁵ for field terms. It rounds query probabilities upward at 240 fractional bits and compares integers to the target before converting to display bits. [The independent check](check.py) recomputes the bound with rational arithmetic and actual field sizes. These calculations bound the interactive protocol. Transferring them to a concrete adversarial Fiat–Shamir or quantum query budget would require a separate reduction.

## Reproduce from the repository root

The nested workspace has no registry dependencies. The included fixture pairs are named by log blowup, digest bytes and target. The regular exporter regenerates all twelve verified pairs and estimates the larger profiles. Add `--sweep` as below to time every size. The example uses the standalone workspace without editing production files.

```sh
dir=experimental/whir-sumcheck
cargo fmt --manifest-path "$dir/Cargo.toml" --all -- --check
cargo clippy --manifest-path "$dir/Cargo.toml" --all-targets --offline -- -D warnings
cargo test --manifest-path "$dir/Cargo.toml" --release --offline
cargo run --manifest-path "$dir/Cargo.toml" --release --offline -- --sweep > "$dir/measurements.csv"
FOUNDRY_CONFIG="$dir/foundry.toml" forge test --offline --isolate -vv
FOUNDRY_PROFILE=osaka FOUNDRY_CONFIG="$dir/foundry.toml" forge test --offline --isolate -vv
python3 "$dir/check.py"
git diff --stat
git status --short --untracked-files=all
```

Foundry 1.7.1 and solc 0.8.30 were used with the legacy pipeline, 10,000 optimizer runs, and no CBOR trailer. From inside the experiment use `FOUNDRY_PROFILE=standalone forge test --offline --isolate -vv` for Prague. The repository-root commands retain both build artifacts for comparison. The check script verifies compiler settings, fork names, full runtime equality, deployment size and sweep completeness.
