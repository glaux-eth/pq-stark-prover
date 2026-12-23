# 128-bit classical soundness under 128 KiB

**Unaudited engineering analysis. Nothing here changes a verifier, AIR, wire format, key or program ID.**

> **Status (v0.6.0):** This pre-implementation analysis and its line citations describe the v0.5.1 tree.
> The shipped `Fp4` profile uses a different schedule: L2 is (32,768, 2,048, 26, 32) with K384 digests.
> It bounds the execute wire at 180,305 B, above the 131,072 B limit. See the
> [quartic quorum wire](fp4-wire.md) and the [profile specification](../../docs/fp4-profile-spec.md).
Every number comes from [`scripts/calc_128bit_envelope.py`](../scripts/calc_128bit_envelope.py)
(called `calc` below) or from a cited source line. Integers marked *pinned* are asserted by
[`scripts/test_calc_128bit_envelope.py`](../scripts/test_calc_128bit_envelope.py). Bits shown with `≈`
are rounded from the script's output. The tests assert only `≥ 128` for them.

```sh
python3 quorum/scripts/calc_128bit_envelope.py            # Markdown summary
python3 quorum/scripts/calc_128bit_envelope.py --json --grid --keccak-f-gas G
python3 -m pytest quorum/scripts/test_calc_128bit_envelope.py
```

The goal is a union bound of at least 128 classical Johnson bits for each capacity, with a signed
Type 2 transaction of at most 131,072 B. The size check uses the tight worst-case wire, not an
average.

## 1. Source-verified v0.5.1 baseline (Fp3)

### Soundness

`calc:136` `layer_report` ports [`security.rs:20-56`](../crates/quorum-air/src/security.rs) term by term,
with the field size `p^e` as a parameter. `calc:181` `union_bits` ports `budget` from `security.rs:93-111`:

```text
rate  = (n + r) / (n B)                 r = (2q + 22) rounded up to prod(folds)   params.rs:63
list  = 4 / (rate - 8 / (n B))
query = (1.125 sqrt(rate))^q 2^-g       the only term that queries or grinding reduce
gap   = 4.5^7 (n B)^2 / (rate^1.5 p^e)
error = query + (C-1)/p^e + (K+1) gap/3 + DEEP + masking (gap/3 + list^2/(p^e-1))
        + FRI (gap/6 + 9 (nB+1) sum(folds) / (sqrt(rate) p^e))           K = max(C, OOD)
union = 4m e_L0 + m e_L1a + e_L1b + e_L2 + lookup / p^e                   m = capacity / 4
```

| Layer | (n, B, q, g), folds | Source | Bits (pinned to `security_budget.rs:32-40`) |
| --- | --- | --- | ---: |
| L0 `SlhAir` | (262,144, 16, 48, 24), 8·8·8·4 | `quorum-air/src/l0.rs:8-11`, `slh-air/src/lib.rs:23-30` | 111.569186 |
| L1a `QuorumFoldAir` | (65,536, 64, 30, 24), 8·8·8·2 | `quorum-air/src/l1a.rs:19-22` | 108.562954 |
| L1b `QuorumL1bAir<M>` | (8,192 M, 64, 28, 24) | `quorum-air/src/l1b.rs:18-21` | 102.928932 / 102.928659 / 102.927786 |
| L2 `QuorumWrapAir` | (32,768, 512, 17, 29), 8·8·8 | `quorum-air/src/wrap.rs:22-29` | 102.413398 |
| **Union C16 / C64 / C128** | | | **101.578338 / 101.386772 / 101.165310** |

The often-quoted "~101.4 bits" is the C64 union. The 9-of-12 Safe preset uses C = 16 at 101.58 bits
([safe-9of12/README.md:116](../examples/safe-9of12/README.md)). The L2 query term is
`17 × 4.319 + 29 ≈ 102.42` bits. Fp3 caps the L2 non-query terms near 110 bits
([fp4-profile-spec.md:28-33](../../docs/fp4-profile-spec.md)), so queries alone cannot reach 128.

### Wire

`calc:228` `WireShape` mirrors the execute wire:

```text
wire     = 561 + context + header + Σ_trees [ U0 (32 + 8 w) + D × siblings ]
561      = 112 statement + 1 tag + 14 × 32 preimage                         wire.rs:38-40
context  = 8 (42 + e (297 + 65) + 1)                                        wrap.rs:30-33, l1b.rs:32
header   = 2D + 8e (70 + 8 + 45) + 3D + 8e × 65 + 8                         stark.rs:195-207
trees    = main w=70, quotient w=e(8+1), FRI w=8e×3, depths log2(nB) and log2(nB/8^j)
                                                                            multiproof.rs:128-155
siblings = Σ_h (2 U_{h+1} - U_h)        U_h = distinct nodes at level h     multiproof.rs:43-52
```

Here `e` is the extension degree and `D = 48` is the K384 digest size
([k384.rs:29-36](../../crates/pq-hash/src/k384.rs)). The 32-byte salt per opened leaf comes from
[`leaf.rs:32`](../crates/quorum-zk/src/leaf.rs).

| Sibling count (`calc:284-334`) | Rule | v0.5.1 wire |
| --- | --- | ---: |
| `naive` | `q × depth` per tree. The README bound | **123,289** (pinned, [README.md:30-31](../README.md)) |
| `tight` | `U_h = min(q, 2^(depth-h))`, the exact worst case of a deduplicated multiproof | **106,489** (pinned) |
| `expected` | Mean over q distinct uniform draws (`stark.rs:274-288`) | Within 2% of both fixtures (asserted) |
| Measured | Safe 9-of-12 / controller fixture | 102,937 / 103,993 ([safe-9of12/README.md:100](../examples/safe-9of12/README.md), [README.md:15](../README.md)) |

The README bound is loose by 16,800 B. The top levels of every tree hold at most 1, 2, 4, 8 and
16 nodes, which is fewer than q = 17, so paths must merge there. Each tree therefore sends at most
`17d − 70` siblings, not `17d`. Both fixtures stay within the tight bound.

`calc:363` and `calc:368` reproduce the measured calldata from the wire size: controller
`388 + ceil32(wire)` gives 104,388 B, and Safe `execTransaction` `420 + ceil32(wire + 113)` gives
103,492 B. `calc:357` `rlp_tx_bytes` (from `bench_quorum_comparison.py:54,78-91`) gives 104,504 B.
All three are pinned. Above 65,535 B the RLP size is `calldata + 116`.

## 2. Why raw Fp4 overshoots 131,072 B

**Frozen-core reference.** [fp4-profile-spec.md:226-229](../../docs/fp4-profile-spec.md) defines
`wire4 = 17360 + 776 q + 256 f + 48 s` and `tx = 536 + 32 ceil((8672 + wire4) / 32)`. At the
128-bit `q = 24` with `s = 1,811`, `f = 72`, `calc:475-479` reproduces 141,344 B and **150,552 B**,
which is **19,480 B** over the limit. All four Fp4 rows of that table are pinned.

**Quorum projection (`calc` `fp4-spec-l2`).** Each extension value grows from 24 to 32 B. The
L1b context grows from 9,032 to 11,928 B and the L2 header from 4,760 to 6,264 B. The quotient leaf
grows from 248 to 320 B and each FRI leaf from 224 to 288 B. At v0.5.1 positions the field change
alone adds exactly **8,888 B** (115,377 B tight, pinned), but stays near 101 bits.

128 bits needs about 24 L2 queries at B = 512 (`24 × 4.319 + 29 ≈ 132.65` query bits). The tight
wire is then **152,001 B** and the Safe RLP is **152,664 B** (both pinned), 21,592 B over the limit:

| Component at q = 24 | Bytes | Share |
| --- | ---: | ---: |
| Fixed: prefix, context, header | 18,753 | 12.3% |
| Leaves: 24 × (592 + 320 + 3 × 288) | 42,624 | 28.0% |
| Siblings: (24d − 112) summed over d = 24, 24, 21, 18, 15 = 1,888 × 48 | 90,624 | 59.6% |

The levers must therefore act on **sibling count × digest width**.

## 3. Levers, with formulas

| Lever | Effect | Verdict |
| --- | --- | --- |
| Grinding | Each bit adds one query bit. The K384 cap is 32 ([k384.rs:100](../../crates/pq-hash/src/k384.rs)), L2 is pinned at 29 ([stark.rs:38](../crates/quorum-zk/src/stark.rs)) | Use 32. It saves about one query. Expected prover work is `2^g` nonce checks |
| L2 blowup B | Adds `0.5 log2(B / 512)` bits per query: 4.319, 4.819, 5.319 and 5.819 for B = 512…4096. Every tree gets `log2(B / 512)` levels deeper. The LDE grows by `B / 512` | Fits only at B = 4096 with 48 B digests (candidate A). The prover cost is heavy |
| Digest width D | Sibling bytes scale with D. 40 B = K384 truncated (160-bit classical, ≈107-bit quantum collision). 32 B = first Keccak branch (128-bit classical, ≈85-bit quantum) | The largest lever. 32 B keeps B = 512 |
| Merkle cap of height c | `calc:337`: `Δ = D (2^c − 1 − removed) ≥ 0`, since sending siblings at levels ≥ d − c never costs more than `2^c − U` nodes | **Never helps** a deduplicated multiproof. Pinned for q ∈ {17, 21, 23, 24}, d ∈ [12, 28], c ≤ 10, both tight and expected. Example: q = 17, d = 24, c = 5 adds 768 B |
| Tree arity a | Worst-case siblings per path scale by `(a − 1) / log2 a`, which is 1.5 for a = 4 (`calc:344`) | Worse |
| Merge main and quotient trees | Would share one path per draw | Impossible. α is drawn after the main root ([stark.rs:328-366](../crates/quorum-zk/src/stark.rs)) |
| Extra L2 fold (8·8·8·2 or 8·8·8·4) | Saves `(65 − 33)` or `(65 − 17)` final coefficients × 32 B, but adds a fourth FRI tree with q leaves and roughly `q × (d − 11)` siblings. 8·8·8·8 violates `r < n/8` ([params.rs:92](../crates/quorum-zk/src/params.rs)) | The new tree costs far more than the saved coefficients. `--grid` evaluates both |
| Smaller salts | `5 q × 32` B (2,720 B for A) | Not used, because it weakens leaf hiding ([zk-blinding-spec.md:148-154](zk-blinding-spec.md)) |

## 4. Concrete candidates (`calc:504`)

All Fp4 candidates share the inner layers L0 (16, 63, 24) and L1a (256, 30, 24) from
[fp4-profile-spec.md:150-152](../../docs/fp4-profile-spec.md). L1b is (256, 28, 24) with 28 draws,
the [`T = 7168 = 28 × 256`](../crates/quorum-air/src/wrap/schedule.rs) limit. "Widened" adds
6 L2 main columns, 6 shifted columns and 10 L1b OOD openings for direct register widening, by
analogy with [fp4-profile-spec.md:232-240](../../docs/fp4-profile-spec.md). RLP is the largest of the
Safe and controller encodings, widened or not. Every size below is pinned.

| | Digest | L2 (n, B, q, g) | Tight wire | Safe RLP | Widened wire | **Max RLP** | L2 LDE vs v0.5.1 | Union bits |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| A | 48 | (32,768, 4,096, 17, 32) | 127,617 | 128,280 | 129,137 | **129,816** | 8.7× | C16 ≈ 129.9 |
| B | 40 | (32,768, 1,024, 21, 32) | 127,089 | 127,768 | 128,801 | **129,464** | 2.2× | C16 ≈ 130.6 |
| C | 32 | (32,768, 512, 23, 32) | 117,633 | 118,296 | 119,441 | **120,120** | 1.09× | C16 ≈ 130 |
| D | 32 | (65,536, 512, 23, 32) | 123,361 | 124,024 | 125,169 | **125,848** | 2.2× | ≈ 130.1 / 129.9 / 129.7 |

The LDE column is `nB × (70 + e × 9)` cells against `2^24 × 97`. At C16, A, B and C meet both bounds
**within the current 256-slot L2 schedule**. D meets them at **every capacity**, but needs 512-slot
windows. The test requires at least one candidate with `bits ≥ 128` and `rlp_bytes ≤ 131,072` and
checks `C@16` and `D@{16,64,128}`. `--grid` searches digest, n, B, g and folds for the smallest q.

### Schedule constraints

L2 permutation slots per L1b query (`calc:410`, replaying [schedule.rs:24-40, 96-147](../crates/quorum-air/src/wrap/schedule.rs)).
The Fp3 row reproduces the pins at [wrap.rs:300-302](../crates/quorum-air/src/wrap.rs):

| L1b profile | C16 | C64 | C128 |
| --- | ---: | ---: | ---: |
| Fp3, B = 64 | 206 | 235 | 243 |
| Fp4, B = 64 | 212 | 241 | 250 |
| Fp4, B = 128 | 219 | 249 | 258 |
| Fp4, B = 256 | 226 | **257** | **266** |

With at most 28 draws, L1b needs B = 256 in Fp4. B = 64 gives `28 × 2.819 + 32 ≈ 110.9` query bits
and B = 128 gives `28 × 3.319 + 32 ≈ 124.9`. So C64 and C128 overflow the 256-slot window. Candidate D
doubles L2 rows to 65,536, which `calc:427` assumes doubles the window to 512 and keeps 28 windows.
The final length becomes 129. Under the row model of
[fp4-profile-spec.md:161-173](../../docs/fp4-profile-spec.md), the projected Fp4 inner verifiers fit
after relocating the quorum ports: **15,897 / 16,382** L1a rows and **7,918 / 8,190** L1b rows (`calc:458`,
pinned). Both overrun the current port starts at 12,288 and 7,168 ([PROFILE.md:67,89](../PROFILE.md)).
L1b must also widen L1a query indices from 22 to 24 bits.

## 5. Gas trade-offs (`calc:376-404`)

Calldata is priced at 16 gas/B with every byte nonzero, and the EIP-7623 floor is `21,000 + 40 × bytes`
(`bench_quorum_comparison.py:102-104`). Merkle hashing counts only L2 multiproof authentication in the
tight worst case. Each node and each leaf counts once. KECCAK256 costs `30 + 6 ⌈len/32⌉` per call,
and a call takes `⌊len/136⌋ + 1` Keccak-f[1600] permutations. K384 makes two calls, and a 32 B digest
makes one. **This repository has no EIP-8563 definition or price.** `--keccak-f-gas G` prices a
permutation, and `G* = opcode gas / permutations` is the break-even: an all-in permutation price below
`G*` makes EIP-8563 cheaper for this hashing. The Fp4 fold column multiplies the measured
`friFold8Fp4` cost, 14,452 gas ([fp4-leansphincs-v050-bench.md:101](fp4-leansphincs-v050-bench.md)),
by `q × 3`. That is an absolute cost. The Fp3 fold path has no separate measurement.

| | Safe calldata | Calldata gas (16/B) | KECCAK256 gas | Keccak-f perms | G* | Fp4 fold primitive |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Fp3 v0.5.1, tight | 107,044 | 1,712,704 | 174,024 | 3,370 | ≈ 51.6 | – |
| A | 128,164 | 2,050,624 | 203,196 | 4,016 | ≈ 50.6 | 737,052 |
| B | 127,652 | 2,042,432 | 201,864 | 4,468 | ≈ 45.2 | 910,476 |
| C | 118,180 | 1,890,880 | 104,316 | 2,317 | ≈ 45.0 | 997,188 |
| D | 123,908 | 1,982,528 | 109,836 | 2,432 | ≈ 45.2 | 997,188 |

The Fp3 and C hashing counts are pinned. For comparison, the measured Fp3 fixture uses 103,492 B of
calldata, which costs 1,655,872 gas. Merkle hashing is a small part of the measured 3,131,083-gas
`verifyQuorumProof` ([safe-9of12/README.md:101](../examples/safe-9of12/README.md)). Calldata dominates
the differences: C adds 178,176 gas over the Fp3 tight case, and A adds 337,920. Execution gas for
Fp4 must be measured once a verifier exists.

## 6. Recommendation

1. **C16 (the 9-of-12 preset): candidate C.** It uses Fp4, L2 (512, 23, 32) and 32-byte L2 Merkle
   digests. It keeps the current L2 geometry and prover memory (1.09× LDE), has the smallest wire
   (≤ 120,120 B RLP even widened) and the lowest hashing gas. The cost is a 128-bit classical (≈85-bit
   quantum BHT) collision bound on L2 Merkle digests, matching the 128-bit target with no margin. If
   that is unacceptable, B keeps 160-bit classical collision resistance for 2.2× LDE. A keeps K384 at
   8.7× LDE.
2. **C64 and C128: candidate D** or a grid result with 512-slot windows. 256-slot windows cannot hold
   the B = 256 L1b that 128 bits requires under 28 draws.
3. Before any of this, the prover and verifier need a complete Fp4 integration. That means
   `profile()` pins ([stark.rs:23-43](../crates/quorum-zk/src/stark.rs)), new leaf domains and keys,
   relocated quorum ports, the wider L1a index and fresh soundness pins. Measure gas and size on a real
   proof before claiming any of these figures.

## Limits

- Interactive estimates only, as in [README.md](../README.md#classical-soundness-budget). They exclude
  hash attacks, signature forgery and Fiat–Shamir/QROM losses. Truncated digests weaken the excluded
  hash assumptions.
- The widened column, the row model and the 512-slot window are projections and are labelled as such.
  The tight wire is a deterministic bound. Real proofs share more siblings.
