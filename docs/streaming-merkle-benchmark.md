# Streaming Merkle benchmark

At 2^20 leaves, a K384 tree retained **98,256 bytes** with 1,024-leaf chunks and **6,096 bytes** with 16,384-leaf chunks. The full tree held 100,663,248 bytes of digests. The smaller chunks also made the batch of 26 openings faster. At L2 scale, 16,384-leaf chunks keep each upper tree below 1 MiB.

[StreamingMerkleTree](../crates/stark-core/src/merkle_stream.rs) is an opt-in prover component. The transparent prover entry points still use their original trees. The blinded quorum prover [now streams its trees](../quorum/docs/streaming-merkle-zk.md). L2 figures below are storage projections. This run measured neither end-to-end proving time nor process peak RSS.

## Reproduce

```sh
cargo run -p stark-core --example bench_merkle_stream --release --locked --offline
```

The [example](../crates/stark-core/examples/bench_merkle_stream.rs) ran on macOS arm64 with Rust 1.100.1, release defaults and no optional features. Each row is four Goldilocks elements `[x, x², x + 1, -x]` with the leaf index as `x`. Each batch has 26 evenly spaced indices in permuted order, hitting 26 distinct chunks. The example checks the root, every sibling and the number of regenerated leaves. It drops the full tree before building the streaming tree.

## Digest storage

Let `N = 2^d`, `C = 2^k` leaves per chunk and `S = size_of::<H::Digest>()`. Both hashers use 48 bytes per digest. The engine reduces each chunk in place, saves its root, then appends upper levels through the global root.

- `retained_bytes()` measures the boxed upper slice, exactly `(2N/C - 1) × S` bytes.
- `full_tree_bytes()` counts the reference tree's digest payload, exactly `(2N - 1) × S` bytes. Its private level allocations are not instrumented.
- `scratch_bytes()` counts the reusable `C × S` buffer for either pass. The engine drops it between passes.

Counts exclude allocator overhead, container headers, hashing temporaries, caller-owned data and outputs. A batch also needs query bookkeeping and `q × d` path digests. The multiproof encoder temporarily holds paths and rows for unique indices.

### Measured cases

All byte columns are per tree. Savings compare retained digests with full digests. The last column includes scratch during commitment.

| d | k | Full bytes | Retained bytes | Saved | Scratch bytes | Retained + scratch |
|---:|---:|---:|---:|---:|---:|---:|
| 16 | 10 | 6,291,408 | 6,096 | 99.903106% | 49,152 | 55,248 |
| 20 | 10 | 100,663,248 | 98,256 | 99.902391% | 49,152 | 147,408 |
| 20 | 14 | 100,663,248 | 6,096 | 99.993944% | 786,432 | 792,528 |

### Analytical K384 storage with k = 14

| d | Full bytes | Retained bytes | Retained + scratch | Retained saved | Two trees saved, bytes |
|---:|---:|---:|---:|---:|---:|
| 24 | 1,610,612,688 | 98,256 | 884,688 | 99.993899% | 3,221,028,864 |
| 25 | 3,221,225,424 | 196,560 | 982,992 | 99.993898% | 6,442,057,728 |
| 26 | 6,442,450,896 | 393,168 | 1,179,600 | 99.993897% | 12,884,115,456 |
| 27 | 12,884,901,840 | 786,384 | 1,572,816 | 99.993897% | 25,768,230,912 |

The last column counts the main and joint quotient trees together, after commitment. At `n = 32,768` the current quartic L2 profile uses `B = 2,048` and depth 26, saving nearly 12 GiB across those two trees. Depth 27 with `B = 4,096` is a hypothetical sizing case, saving nearly 24 GiB. No profile change is enabled. Even including scratch, the single-tree digest footprint falls by 99.981690% and 99.987793% respectively. FFT buffers, blinded polynomials and FRI data still contribute to prover memory.

## Wall-clock seconds

Each entry is one run. Commit includes row generation and hashing. Open measures the complete path batch, including regeneration for streaming. Serialization is excluded. Deltas are streaming time minus full time. The reference baseline was rebuilt for each case and varied between runs, so commit deltas should be interpreted cautiously.

| Hasher | d | k | Full commit | Stream commit | Commit Δ | Full open | Stream open | Open Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| K384 | 16 | 10 | 0.098024458 | 0.069522500 | -0.028501958 | 0.000047750 | 0.028194500 | 0.028146750 |
| Poseidon2-W12 | 16 | 10 | 0.233302416 | 0.356393167 | 0.123090751 | 0.000009042 | 0.217552667 | 0.217543625 |
| K384 | 20 | 10 | 1.637334792 | 1.755237917 | 0.117903125 | 0.000033334 | 0.028197750 | 0.028164416 |
| Poseidon2-W12 | 20 | 10 | 6.938814750 | 4.030780000 | -2.908034750 | 0.000017208 | 0.085268000 | 0.085250792 |
| K384 | 20 | 14 | 1.152084125 | 1.562663000 | 0.410578875 | 0.000010125 | 0.938772042 | 0.938761917 |
| Poseidon2-W12 | 20 | 14 | 7.579723375 | 6.770860250 | -0.808863125 | 0.000009958 | 1.459212750 | 1.459202792 |

Both commits hash `N` leaves and `N - 1` pairs. With `t` distinct touched chunks, streaming openings hash `t × C` leaves and `t × (C - 1)` pairs, where `t ≤ min(q, N/C)`. At depth 20 the batch regenerated 26,624 leaves with `k = 10` and 425,984 with `k = 14`. For 26 L2 queries the latter bound is 0.634765625% of depth 26 or 0.3173828125% of depth 27. These fractions describe hashing work. Generating actual L2 rows also requires coset evaluation.

### Packed Goldilocks and Poseidon2

The example uses four independent lanes in safe Rust arrays. Each packed Poseidon2 word holds the same state position from four permutations. Input transposition and the comparison of every result against scalar output happen outside the timers. No particular SIMD instruction set is assumed.

| Operation | Elements or permutations | Scalar seconds | Four-lane seconds | Scalar / four-lane |
|---|---:|---:|---:|---:|
| Goldilocks multiply and add | 1,048,576 | 0.001604875 | 0.001712541 | 0.937 |
| Poseidon2-W12 permutation | 16,384 | 0.026917917 | 0.028171041 | 0.956 |

Both packed runs took longer. The packed code stays in the example. All Merkle measurements use the existing hash implementations.

## Parity and opening semantics

`commit` and `open_many` take a deterministic row generator. `open` returns one bottom-up path. The batch groups requests by physical chunk, restores input order including repeats, and checks each regenerated chunk root before returning paths. Empty or out-of-range batches are rejected before generating any leaves.

`multiproof` returns one unsalted tree payload. It emits unique rows in increasing leaf order, then missing siblings in increasing index order at each height, starting at the leaves. It shares the [K384 encoder](../crates/stark-core/src/multiproof.rs) and uses the selected hasher's digest encoding. Poseidon2-W12 follows that same ordering with six big-endian field limbs per digest. Only K384 has a complete STARK multiproof wire codec here. [Parity tests](../crates/stark-core/tests/merkle_stream.rs) compare both hashers with full paths and an independent payload construction at depths 4, 8, 12 and 16. A separate K384 test compares the full-tree encoder and decodes the streamed bytes.

## Integration path for the blinded L2 prover

This was the plan when the component landed. The [quorum integration](../quorum/docs/streaming-merkle-zk.md) follows it with one chunk per coset and FRI chunks of at most 4,096 leaves.

1. Follow [prove_wrap](../quorum/crates/quorum-air/src/fp4/wrap.rs) through `prove_blinded_ext` to [prove_slot_ext](../quorum/crates/quorum-zk/src/stark.rs). The quartic L2 AIR has no fixed or auxiliary columns. Replace the main and joint quotient tree allocations there. Preserve the final mask column of `joint`, the existing oracle-specific leaf keys and the transcript absorption order.
2. In [coset.rs](../quorum/crates/quorum-zk/src/coset.rs), supply `StreamingMerkleTree::<K384>::commit_from_hashes(n * b, 14, leaf)`. For physical position `j`, evaluate coset `j / n` at shift `W * root(n * b)^(j / n)`, read row `j % n` and append column limbs in the existing order. Reuse the current coset routine including its high coefficients. Cache one evaluated coset across successive chunks. Return the existing `LeafKey::hash::<K384>(j as u32, &row)` digest for that oracle. Preserve the same blinded coefficients and key for replay.
3. After grinding and `key.draws`, map every draw `i` to `position(i, n, b) = (i % b) * n + i / b`. Call `open_hashes` once per tree with the whole mapped batch and the same leaf computation. Its increasing traversal lets one coset evaluation serve both 16,384-leaf halves. Save queried rows during replay or retain the existing Horner row calculation. Assemble openings in draw order with the returned paths and `key.blinding(j as u32)` for the corresponding leaf key.
4. For [FRI layers](../quorum/crates/quorum-zk/src/fold.rs), use `round.count()` leaves, `min(14, log2(count))` chunk bits, `round.row(&data, j)` and the existing per-round leaf key. Map draws by `i % count`. Keep the round data needed for replay. Preserve the root absorption before each fold challenge.
5. Keep [quorum's multiproof encoder](../quorum/crates/quorum-zk/src/multiproof.rs) to write salts before rows. The core unsalted payload omits these bytes. With identical blinding inputs, compare roots, per-draw openings and full wire bytes against the original prover, then decode and verify through the existing blinded roundtrip.
