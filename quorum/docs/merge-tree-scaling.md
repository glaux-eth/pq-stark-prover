# A four-way recursive STARK merge tree

**The first deployment limit is transaction size.** At C16384 the compact model retains 131.382590 classical Johnson bits. It needs the same 159,906-byte maximum execute wire as C128. That already exceeds the 131,072-byte transaction target before ABI and transaction overhead. The model puts a full SLH-DSA tree at 10.77 hours on 64 independent workers. A single worker would take about 28 days.

The [prototype](../crates/quorum-merge) proves a merge of ordered signer records. Its recursive levels verify actual child STARKs inside the AIR. The base consumes externally authenticated records. Signature validity, roster inclusion and policy authorization remain the caller's responsibility. The records in the benchmark are synthetic. This transparent prototype gives no signer privacy. It cannot authorize a transaction through the existing contracts.

## What was measured

Release builds used Rust 1.100.1 on Darwin arm64 with the local threaded `stark-core` backend. Timings include witness construction in prove, exclude fixed preprocessing, and measure native verification of the resulting node. Bytes are `Proof::to_bytes()` without the public statement or key. Each table entry reports the median per node in one run, with separate medians for prove and verify. Machine load varied between runs. The geometry benchmark and test suite overlapped parts of the longer tree run.

| Field and profile | Depth | Nodes | Rows per node | Prove, s | Verify, ms | Proof, B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Fp3 smoke | 1 | 4 | 128 | 0.0670 | 1.540 | 32,200 |
| Fp3 smoke | 2 | 1 | 16,384 | 5.1663 | 2.027 | 44,584 |
| Fp4 smoke | 1 | 16 | 128 | 0.0739 | 1.747 | 36,264 |
| Fp4 smoke | 2 | 4 | 16,384 | 6.5419 | 2.299 | 49,288 |
| Fp4 smoke | 3 | 1 | 16,384 | 7.2729 | 2.291 | 49,288 |
| Fp4 compact | 1 | 4 | 128 | 0.1211 | 18.314 | 480,456 |
| Fp4 compact | 2 | 1 | 131,072 | 105.3486 | 33.102 | 872,792 |
| Fp4 compact, 64 records | 1 | 16 | 128 | 0.1278 | 18.402 | 480,456 |
| Fp4 compact, 64 records | 2 | 4 | 131,072 | 94.9160 | 31.525 | 872,792 |
| Fp4 compact, 64 records | 3 | 1 | 131,072 | 87.6786 | 31.971 | 872,792 |
| Fp4 research | 1 | 4 | 128 | 0.2509 | 22.689 | 573,768 |
| Fp4 research | 2 | 1 | 131,072 | 102.4041 | 45.767 | 1,044,440 |

**The 64-record compact tree verified all three levels.** Sixteen base proofs fed four parents and one final root. The root occupied 872,792 bytes, exactly the size of each parent. Prove and verify times summed to 487.14 s for all 21 proofs, excluding key setup. Process peak RSS was 2,009,169,920 B (1.871 GiB). The merge-only union for this graph is 142.013682 bits. This is the largest tree proved in this benchmark.

A second standalone compact depth-2 run took 114.0583 s to prove and 31.849 ms to verify. The process peaked at 1,444,331,520 B (1.345 GiB) according to `getrusage(RUSAGE_CHILDREN).ru_maxrss` for the standalone executable, including setup and four base proofs. This spread exceeds the difference between the two profiles' first prove times.

Both fields have 278 main, 71 fixed and 5 auxiliary columns, 51 shifted openings, 102 public words, 412 out-of-domain (OOD) openings and maximum degree 8. The evaluator emits 480 constraints for Fp4 and 476 for Fp3. All profiles use arity 8, no grinding and independent draws with replacement. Base and recursive final polynomial lengths are 16 and 32. Smoke uses blowup 8 and four queries. Its Fp4 three-level union is only **0.927983 bits**. Use it for functional tests only. Compact and research use blowup 16 with 80 and 96 queries respectively.

The crate passed all 14 tests in release mode. A native root and a proof root can be compared using the same ordered leaf records. In a verifier, pin the profile, plan and expected statement outside the proof.

```rust
let plan = TreePlan::new(leaves.len())?;
let expected = plan.root(&leaves)?;
let (_, proof) = plan.prove::<Fp4>(Profile::Compact, &leaves)?;
let verifier = plan.verifier::<Fp4>(Profile::Compact)?;
verifier.verify(&expected, &proof)?;
```

The [geometry benchmark](../crates/quorum-merge/examples/geometry.rs) also exercised all six capacities with distinct IDs. Native time includes all hash chains and ordered folds. The final two columns give cumulative setup time for real Fp4 verifier keys through the required depth. These runs generated no signature proofs.

| C | Binary roster depth | Merge depth | Merge nodes by level | Total | Native root, ms | Compact setup, s | Research setup, s |
| ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| 128 | 7 | 4 | 64, 16, 4, 1 | 85 | 28.07 | 11.26 | 6.98 |
| 256 | 8 | 4 | 64, 16, 4, 1 | 85 | 20.93 | 11.26 | 6.98 |
| 512 | 9 | 5 | 256, 64, 16, 4, 1 | 341 | 44.46 | 14.14 | 9.31 |
| 1024 | 10 | 5 | 256, 64, 16, 4, 1 | 341 | 42.22 | 14.14 | 9.31 |
| 4096 | 12 | 6 | 1024, 256, 64, 16, 4, 1 | 1365 | 169.00 | 16.44 | 11.79 |
| 16384 | 14 | 7 | 4096, 1024, 256, 64, 16, 4, 1 | 5461 | 926.16 | 18.74 | 14.05 |

## What a root proves

- The [summary](../crates/quorum-merge/src/summary.rs) carries a scheme ID, six-field roster root, action digest and policy word, two full 48-byte key IDs, a u32 count, a u64 weight and an incremented depth. The ordered range operation is associative on compatible, nonempty inputs. The hash and depth commit to the chosen tree shape.
- The 102-word encoding starts with the existing 18 statement words, then scheme, count, weight, depth and two zeros. Twelve six-word blocks hold paired minimum and maximum u32 limbs from least to most significant, each with four zeros. The final six words hold the subtree chain. A leaf has a zero chain. Each parent starts at zero and hashes the prior six-word chain followed by the next child's 102 words using Poseidon2-W12 with capacity tag `0x514d0401`. The AIR domain is `glaux.quorum.merge4.transparent.v1`.
- The [relation](../crates/quorum-merge/src/relation.rs) compares every adjacent pair by subtracting the previous maximum and one from the next minimum. Boolean borrows, 32-bit limbs and differences, and a zero final borrow establish strict order. The first minimum must exceed zero. Singleton endpoints agree at the base. Induction carries these bounds up the tree. Each active weight lies in 1 through 2³²−1, so at depth seven the sum is below 2⁴⁶ and cannot wrap in Goldilocks.
- `TreePlan` accepts powers of two up to 16,384. For odd binary depths it uses two active leaves and two canonical zero slots in each base. Every higher node verifies four nonempty proofs. This explains the matching node counts for C128/C256 and C512/C1024. The native `MembershipPath` uses u32 indices and the existing binary roster hash functions. Key ordering uses the full digest, independent of the index.
- Each recursive slot replays the child transcript from a trusted key prefix. The same public words feed the hash, symbolic child identity and transcript through the slot-local lookup bus. The [compiler](../crates/quorum-merge/src/program.rs) checks the quotient identity, DEEP batching, FRI selections, folds and final evaluation. The [schedule](../crates/quorum-merge/src/schedule.rs) authenticates the main, periodic fixed, auxiliary, quotient and FRI Merkle paths. The trace requires first-try OOD and index samples and a zero nonce. A rare redraw fails closed.
- The same AIR runs at each height. Trusted specialization fixes depth, child key, child table root and geometry bottom up. No key is supplied as private witness. Setup succeeded through depth seven. The largest of the two arithmetic lanes occupied 18,228 slots for compact and 21,204 for research out of 32,768 per child. A verifier should reuse a trusted key and check an independently expected root. Reconstructing the key chain on every call adds depth-dependent setup.

The [negative tests](../crates/quorum-merge/src/tests.rs) bypass the native fold and recompute matching hashes and totals for malformed records. They exercise strict order, duplicates, context equality, count, depth, weight and chain binding. Further tests substitute a different child summary or corrupt a child path, FRI leaf, OOD opening or coefficient and check the parent constraints. A full-size native test duplicates the boundary signer between two halves of each roster.

## Conditional scaling model

These are prototype Stage-A scenarios defined in [scaling.rs](../crates/quorum-merge/src/scaling.rs). They require a signature-verifying base adapter and a new transparent L2 wrapper. The existing [blinded quartic wire](fp4-wire.md) has different salts, quotient geometry, context and query windows. Its 180,305-byte bound does not apply to this tree.

### Finite Johnson budget

The calculator calls [the repository estimator](../../crates/stark-core/src/security.rs) once on the weighted list of all layers. With `d = ceil(log4 C)`, multiplicities are C at L0, `4^(d-i)` at each merge height i from 1 through d, and one L2. The lookup numerator reserves `rows × constraints` per L0 and `64 × rows` per merge, including the first adapter. This is a planning allowance for lookup degrees and poles. The actual adapters would have to justify it. The transparent model includes no masking term. The estimates exclude hash attacks, signature forgery and Fiat–Shamir reduction losses. They are classical interactive estimates, with no quantum security claim.

| Layer | Rows | Constraints | OOD words | Final length | Compact B / q / g | Research B / q / g |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| SLH-DSA-SHA2-128s L0 | 262144 | 282 | 400 | 128 | 16 / 80 / 0 | 16 / 96 / 0 |
| leanSPHINCS-160 L0 | 32768 | 5729 | 5362 | 128 | 16 / 80 / 0 | 16 / 96 / 0 |
| ML-DSA-65 L0 estimate | 16384 | 6564 | 6564 | 128 | 16 / 80 / 0 | 16 / 96 / 0 |
| Falcon-512 L0 proxy | 16384 | 6564 | 6564 | 128 | 16 / 80 / 0 | 16 / 96 / 0 |
| First merge with L0 replay, SLH / others | 131072 / 524288 | 1024 | 412 | 32 / 128 | 16 / 80 / 0 | 16 / 96 / 0 |
| Each higher merge | 131072 | 480 | 412 | 32 | 16 / 80 / 0 | 16 / 96 / 0 |
| Transparent L2 | 65536 | 123 | 118 | 128 | 512 / 24 / 29 | 2048 / 26 / 32 |

B is blowup, q is query count and g is grinding bits. All layers assume degree 8 and arity 8. L0 inputs use the [signature comparison](../../docs/ml-dsa-65-benchmark.md) and [lean geometry](leansphincs-stark-quorum.md). The ML-DSA OOD allowance equals its constraint budget. No Falcon trace is available here, so the Falcon column answers only what would happen with the same resource envelope as ML-DSA. There is no measured Falcon speed or soundness result.

| C | Compact bits, all schemes | Research bits, SLH | Research bits, lean | Research bits, ML and Falcon proxy | Compact gas/sig | Research gas/sig |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 128 | 132.895229 | 164.741550 | 164.740142 | 164.740198 | 66,841 | 73,553 |
| 256 | 132.879494 | 164.650503 | 164.649437 | 164.649542 | 33,421 | 36,777 |
| 512 | 132.818216 | 164.335017 | 164.330772 | 164.330940 | 16,711 | 18,389 |
| 1024 | 132.759435 | 164.076095 | 164.073234 | 164.073515 | 8,356 | 9,195 |
| 4096 | 132.359554 | 162.865861 | 162.860917 | 162.861403 | 2,089 | 2,299 |
| 16384 | 131.382590 | 161.156038 | 161.149995 | 161.150589 | 523 | 575 |

Values are rounded to six decimals. Only the compact estimates agree across all four scenarios at this precision. For the implemented Fp4 merge-only graph, `merge_bits` replaces L0 and its adapter with the real 128-row base and omits L2. At depth seven that gives **133.991050 compact** and **163.271845 research**.

### Proposed fixed L2 envelope and gas

A wrapper would bind the root statement, replay its OOD identity and authenticate the openings. The proposed 65,536 rows allow 32,768 two-row permutation slots. Reserving 256 slots per root query requires 20,480 or 24,576 slots. These are geometry allowances. No wrapper or contract implementing this layout was built.

| Component | Compact | Research |
| --- | ---: | ---: |
| Execute prefix and ABI preimage, plus 161 bytes for scheme, endpoints, count, weight, depth and chain | 722 B | 722 B |
| Root context with seven digests, 412 OOD words, 32 coefficients and nonce | 14,552 B | 14,552 B |
| L2 header with five digests, 118 OOD words, 128 coefficients and nonce | 8,120 B | 8,120 B |
| Distinct opened leaves, maximum | 40,128 B | 43,472 B |
| K384 siblings, maximum | 2008 × 48 B | 2422 × 48 B |
| **Maximum execute wire** | **159,906 B** | **183,122 B** |
| Controller calldata | 160,324 B | 183,524 B |
| Modeled signed Type 2 transaction | 160,440 B | 183,640 B |
| Verifier gas proxy | 5,855,528 | 6,343,489 |
| Total transaction gas proxy | 8,555,611 | 9,414,772 |
| Recurring merge RAM allowance | 1.512 GiB | 1.512 GiB |
| Largest single worker allowance, L2 | 8.110 GiB | 32.110 GiB |

The [transparent multiproof](../../crates/stark-core/src/multiproof.rs) opens widths 85, 28, 32, 32 and 32 at depths D, D, D−3, D−6 and D−9 where D is 25 or 27. At depth h from the root, at most `U(h) = min(q, 2^h)` vertices are occupied. Sum `2 U(h) − U(h+1)` over edges to count missing siblings. The test constructs distinct positions attaining all five maxima simultaneously. `wire_size` computes the exact smaller size for specific draws. A fixed envelope can pad to the maximum with checked zero bytes. The unpadded form varies with draws within the same capacity-independent bound.

The gas proxy scales the [3,110,749-gas cubic fixture](../README.md) by `(q/17) × (4/3)`, rounded up. It adds 113,899 controller gas and uses the [all-nonzero calldata model](soundness-128bit-under-128kib.md) with `A = 388 + ceil32(wire)` and `21,000 + max(verifier + 113,899 + 16A, 40A)`. Gas/sig rounds up at full occupancy. This heuristic does not price the new root identity or Poseidon2 transcript individually. Absolute execution gas is unvalidated. O(1) assumes one preselected key, one fixed-size statement, one wrapper and no signer list or per-member bridge data.

### Wall time and memory

Hours below assume independent workers with a barrier between levels. Each layer costs `ceil(proofs/workers) × seconds per proof`. The [reference C128 timings](../../docs/evidence-v3.md) supply 114.97 s for SLH L0 and 33.14 s for a 32,768-row, blowup-512 wrap. Scale L0 by witness cells `rows × (main + 4 aux)` using main/aux widths 216/12, 3618/9 and 3690/64 for SLH, lean and the two lattice scenarios. Scale wrap time by LDE size. Merge time uses the first standalone depth-2 prove plus verify rounded up to 10 ms, 105.39 or 102.45 s, scaled by rows for the first adapter. The research run happened to finish faster. The difference is within observed run variation. Grinding variance, worker contention, key setup, transport and proof storage are excluded.

| Scheme | C | Compact 1 | Compact 8 | Compact 64 | Research 1 | Research 8 | Research 64 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SLH-DSA | 128 | 6.59 | 0.88 | 0.20 | 6.58 | 0.93 | 0.25 |
| SLH-DSA | 256 | 10.68 | 1.39 | 0.26 | 10.67 | 1.44 | 0.32 |
| SLH-DSA | 512 | 26.35 | 3.35 | 0.51 | 26.13 | 3.37 | 0.56 |
| SLH-DSA | 1024 | 42.70 | 5.39 | 0.76 | 42.48 | 5.41 | 0.81 |
| SLH-DSA | 4096 | 170.79 | 21.41 | 2.76 | 169.73 | 21.32 | 2.80 |
| SLH-DSA | 16384 | 683.13 | 85.45 | 10.77 | 678.73 | 84.94 | 10.75 |
| leanSPHINCS-160 | 128 | 15.20 | 1.96 | 0.33 | 15.03 | 1.98 | 0.38 |
| leanSPHINCS-160 | 256 | 22.27 | 2.84 | 0.44 | 22.10 | 2.87 | 0.49 |
| leanSPHINCS-160 | 512 | 60.77 | 7.65 | 1.05 | 59.92 | 7.59 | 1.08 |
| leanSPHINCS-160 | 1024 | 89.06 | 11.19 | 1.49 | 88.21 | 11.13 | 1.53 |
| leanSPHINCS-160 | 4096 | 356.23 | 44.58 | 5.66 | 352.66 | 44.19 | 5.66 |
| leanSPHINCS-160 | 16384 | 1424.89 | 178.17 | 22.36 | 1410.45 | 176.41 | 22.19 |
| ML-DSA-65 | 128 | 11.95 | 1.55 | 0.28 | 11.78 | 1.58 | 0.33 |
| ML-DSA-65 | 256 | 15.77 | 2.03 | 0.34 | 15.59 | 2.05 | 0.39 |
| ML-DSA-65 | 512 | 47.76 | 6.03 | 0.84 | 46.91 | 5.97 | 0.88 |
| ML-DSA-65 | 1024 | 63.03 | 7.94 | 1.08 | 62.18 | 7.88 | 1.12 |
| ML-DSA-65 | 4096 | 252.11 | 31.57 | 4.04 | 248.54 | 31.17 | 4.03 |
| ML-DSA-65 | 16384 | 1008.42 | 126.11 | 15.85 | 993.99 | 124.35 | 15.68 |
| Falcon-512 proxy | 128 | 11.95 | 1.55 | 0.28 | 11.78 | 1.58 | 0.33 |
| Falcon-512 proxy | 256 | 15.77 | 2.03 | 0.34 | 15.59 | 2.05 | 0.39 |
| Falcon-512 proxy | 512 | 47.76 | 6.03 | 0.84 | 46.91 | 5.97 | 0.88 |
| Falcon-512 proxy | 1024 | 63.03 | 7.94 | 1.08 | 62.18 | 7.88 | 1.12 |
| Falcon-512 proxy | 4096 | 252.11 | 31.57 | 4.04 | 248.54 | 31.17 | 4.03 |
| Falcon-512 proxy | 16384 | 1008.42 | 126.11 | 15.85 | 993.99 | 124.35 | 15.68 |

The worker model reserves two working matrices, resident binary trees with 48-byte digests and 64 bytes per LDE point for FRI data and scratch. At n rows it budgets `n × [16 × (main + 4 aux + 28) + B × (96 × trees + 64)]` bytes, with four trees for inner proofs and two at L2. This estimates a streaming prover, with no allocator or OS guarantee. The recurring merge allowance is 1,623,195,648 bytes. The 524,288-row first adapter assumed for the lean, ML and Falcon scenarios gets four times that, or 6.047 GiB. The SLH adapter keeps the recurring 131,072 rows and allowance. L0 allowances are 2.891 GiB for SLH, 2.017 GiB for lean and 1.080 GiB for the ML and Falcon scenarios. Taking the maximum over stages gives the L2 figures above. A worker handles one node at a time. The coordinator's frontier storage and total cluster memory still grow.

## Practical ceiling

1. **Existing deployments cannot consume these roots.** The current [policy](../crates/quorum-air/src/encoding.rs) pins roster depth seven and a one-byte capacity. C256 needs a versioned policy, wider capacity encoding and corresponding bridge and verifier changes. This prototype treats the 32-byte policy as opaque. Threshold checks belong at the authenticated boundary.
2. **Transaction size binds at every modeled capacity.** Controller Type 2 bounds exceed 128 KiB by 29,368 compact or 52,568 research bytes. An enlarged transaction limit or a smaller wire and compatible wrapper would be required. Publishing individual IDs, paths or signatures would also lose constant calldata.
3. **Latency binds before the seven-level limit for short deadlines.** With 64 workers and a one-hour deadline, the largest tabulated compact cases are C1024 for SLH and C256 for lean. The ML and Falcon proxy reaches C512. At C16384 even SLH needs almost eleven hours. Actual service times need measurements of each signature adapter and the new wrap.
4. **The union still has margin at depth seven.** Extending only the spreadsheet assumptions, the first power of two below 160 research bits is C32768 (159.900219 for SLH). Compact crosses below 128 at C262144 (127.944424). These extrapolations exceed the implemented tree limit and would require new keys.

## Reproduction

Run from the repository root. The isolated workspace has a local lockfile and only repository path dependencies. The benchmark accepts profile, depth and extension field. The compact depth-three run builds 21 STARKs and may take several minutes.

```sh
manifest=quorum/crates/quorum-merge/Cargo.toml
cargo fmt --manifest-path "$manifest" --all -- --check
cargo clippy --manifest-path "$manifest" --all-targets --offline --locked -- -D warnings
cargo test --manifest-path "$manifest" --release --offline --locked
cargo run --manifest-path "$manifest" --release --offline --locked --example geometry
cargo run --manifest-path "$manifest" --release --offline --locked --example scaling
cargo run --manifest-path "$manifest" --release --offline --locked --example bench -- smoke 2 fp3
cargo run --manifest-path "$manifest" --release --offline --locked --example bench -- smoke 3 fp4
cargo run --manifest-path "$manifest" --release --offline --locked --example bench -- compact 2 fp4
cargo run --manifest-path "$manifest" --release --offline --locked --example bench -- research 2 fp4
cargo run --manifest-path "$manifest" --release --offline --locked --example bench -- compact 3 fp4
```
