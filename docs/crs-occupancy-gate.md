# CRS occupancy gate for Pure SLH-DSA-SHA2-128s

**PASS_CRS64_ONLY** under the current verification budget. The heaviest
7/4 batch needs 121 more slots (7,744 rows) after control charges. The
heaviest 6/4 batch leaves 444 slots (28,416 rows). Reclaiming the fixed
tail would change the 7/4 result, leaving 78 slots at its observed peak.

```sh
cargo test --manifest-path quorum/Cargo.toml --release --offline -p quorum-prover --test crs_occupancy_gate -- --nocapture
```

[The experiment](../quorum/crates/quorum-prover/tests/crs_occupancy_gate.rs) signs 1,050 distinct
32-byte messages with distinct deterministic test keys, in index order. All pass
[`trace_verify_pure`](../crates/slh-dsa/src/lib.rs), the verifier used by
[`build_slh_trace`](../crates/slh-air/src/witness.rs). For all 7,350 layers it
counts recorded WOTS blocks and checks the digits. For indices 0, 150, …, 900
it also expands the full witness and checks the pool flags, bypasses, padding
and every native block input against the SHA word columns.

## Live L0 accounting

[`schedule::row`](../crates/slh-air/src/schedule.rs) and the witness run
**4,096 × 64 = 262,144 SHA rounds**. Even dummy slots execute SHA. Classify
each slot by its purpose to avoid counting concurrent work twice.

| Slots (inclusive) | Purpose | Slots per signature |
| --- | --- | ---: |
| 0–4 | Seed midstate and H_msg | 5 |
| 5 | Digest and address decode | 1 |
| 6–191 | FORS, 14 × 13 + 4 | 186 |
| 192–3894 | Seven layers, each 510 pool + 10 WOTS_PK + 9 XMSS | 3,703 |
| 3895 | Final root check | 1 |
| 3896–4094 | Fixed zero tail | 199 |
| 4095 | Recompute seed for cyclic closure | 1 |

**K = 3,894** verification positions (249,216 rows), including bypasses.
The decoder uses 36 rounds and the root comparison uses four, each reserving
a whole slot. Public input, digit, memory and lookup work shares SHA rows.
The 178,173 active table entries occupy fixed columns. No additional row
subtraction applies.

For a layer with checksum C, [WOTS recovery](../crates/slh-dsa/src/wots.rs)
takes C message steps plus 45 minus the sum of C's three hexadecimal digits.
Thus `W(C) = 45 + 15(⌊C/16⌋ + ⌊C/256⌋)` (481/481 checked). Each digit 15
also needs one active `ZERO_STEP` slot to emit a tip. With B such digits
across the signature, native hashes are `H = 324 + Σ W(C)`, control takes
`B + 3` slots including closure, and padding is `199 + 3570 − Σ W(C) − B`.

| Per signature | Sum | Mean | Min | P50 | P95 | P99 | Max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Native compressions | 2302140 | 2192.5143 | 1974 | 2199 | 2319 | 2379 | 2469 |
| Bypass slots | 16882 | 16.0781 | 4 | 16 | 22 | 25 | 30 |
| Native rows | 147336960 | 140320.9143 | 126336 | 140736 | 148416 | 152256 | 158016 |
| Control rows incl. closure | 1282048 | 1220.9981 | 448 | 1216 | 1600 | 1792 | 2112 |
| Padding rows | 126632192 | 120602.0876 | 103232 | 120384 | 128768 | 131520 | 134272 |

Quantiles use nearest rank independently per row. The three row sums total
275,251,200. Expanded signature 0 has 2,124 native slots, 13 bypasses, three
fixed control/closure slots and 1,956 padding slots (135,936 + 1,024 +
125,184 rows).

## Four-child rotation experiment

The worktree has no CRS schedule or acceptance threshold. This gate assumes
four pieces per signature, in order (prefix through layer 0, layers 1–2,
3–4, 5–6). Each layer costs W plus its bypasses plus 19. The prefix adds
191. For each disjoint batch of n consecutive signatures, minimize the largest
child load over all 4^(n−1) cyclic assignments, fixing the first by symmetry.
Every child gets one piece of each signature.

The first count uses K directly. The decision also charges one decoder on
piece 0, one seed on each continuation and a final comparison on piece 3.
Those loads include control, so compare against K + 2 = 3,896, retaining
one cyclic seed and all 199 tail slots per child. A pass requires **all
sampled batches** to fit after those charges. Reclaiming the tail is a
separate sensitivity check that requires changing the fixed program.

| CRS | K = 3,894, including bypasses | With control charges | Charged peak P50 / P95 / P99 / max | Charged with tail reclaimed |
| --- | ---: | ---: | ---: | ---: |
| 7/4 | 104/150 (69.3333%) | 90/150 (60.0000%) | 3882 / 3960 / 4008 / 4017 | 150/150 |
| 6/4 | 175/175 (100%) | 175/175 (100%) | 3337 / 3405 / 3429 / 3452 | 175/175 |
| 5/4 | 210/210 (100%) | 210/210 (100%) | 2788 / 2863 / 2892 / 2894 | 210/210 |

## Architectural consequence

The counts measure packing feasibility for a replacement AIR. The current
AIR accepts one key/message pair. It has **zero independently assignable
extra slots**. [The constraints](../crates/slh-air/src/constraints.rs) hold
`MID` constant, gate `ACTIVE` on seven fixed pools and enforce pool endpoints.
[LogUp](../crates/slh-air/src/logup.rs) keys digits by layer and chain alone.
Rotating witnesses under the current key cannot express these batches.

1. Replace the fixed layer offsets with constrained piece starts, layer and
   chain progression, pool ends, tip emission and padding. Bind each seed
   reload, namespace memory and digit lookups by signature, and keep the
   checksum, bypass, authentication path and final root checks.
2. Expose ordered statement identifiers, piece numbers and boundary state
   (intermediate roots, tree and leaf indices). Have [L1a](../crates/recursion/src/slh/mod.rs)
   verify four shard proofs, enforce exactly one cyclic cover per signature,
   link all three boundaries and bind the ordered key/message pairs. Replace
   the current four-pair, 48-word interface through L1b, wrap and bridge.
3. Recompute constraint degrees, row budgets, opening shapes, preprocessing
   roots, transcript keys, recursive verifier pins and fixtures. Measure
   the added routing costs and implement an overflow fallback before deployment.
   No sharded proof, throughput gain or worst-case fit is established here.
