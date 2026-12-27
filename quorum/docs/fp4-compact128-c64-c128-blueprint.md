# Fp4Compact128 at C64 and C128 · implementation blueprint

> **Historical status.** This pre-implementation blueprint was written against `b0ce4b5` for `pq-stark-prover v1.0.0`.
> `Fp4Compact128 V2` has since been implemented and measured on `main` in [#114](https://github.com/glaux-eth/pq-stark-prover/pull/114), [#117](https://github.com/glaux-eth/pq-stark-prover/pull/117), and [#119](https://github.com/glaux-eth/pq-stark-prover/pull/119).
> See the [quorum README](../README.md) and the [ERC-8569 example](../examples/fp4-erc8569/README.md) for the live V2 contracts and measured Prague == Osaka results.

The design selected K320 with outer folds `(8,8,4)`, kept the existing verifier available for already signed actions, and required fresh approvals for the new profile. The analysis below preserves the wire bounds and finite Johnson checks from the source baseline, along with solver projections for candidate gas costs and capacity deltas. The C16 path was the measured baseline for those projections.

References are relative to `quorum/`. In source tables, **Air**, **Zk**, **Prover**, **Sol** and **Example** mean `crates/quorum-air/src/`, `crates/quorum-zk/src/`, `crates/quorum-prover/src/`, `contracts/src/` and `examples/fp4-erc8569/` respectively. Paths beginning with `../` refer to shared repository files.

| Outer profile | B / q / g | Folds | Execute wire bound B | Adapter signed B, solver | Direct tx C64 / C128, projected | C128 union bits |
|---|---|---|---:|---:|---:|---:|
| Shipped K320 | 1024 / 22 / 24 | 16 × 16 | 128,225 | — | 17.10M / 17.27M | 130.138150 |
| **K320** | **2048 / 19 / 28** | **8 × 8 × 4** | **123,033** | **123,322** | **16.41M / 16.58M** | **129.164766** |
| K256 | 1024 / 22 / 22 | 8 × 8 × 4 | 118,369 | 118,682 | 16.39M / 16.56M | 128.138150 |
| K384 | 4096 / 17 / 32 | 8 × 8 × 4 | 129,865 | 130,170 | 16.43M / 16.61M | 131.015843 |

Require **each capacity** to pass the 131,072-byte signed adapter envelope, ≥128 classical Johnson bits and ≤16,770,000 direct transaction gas. The last target leaves 7,216 gas below the [Osaka gas-limit cap](https://eips.ethereum.org/EIPS/eip-7825). Test actual gas limits separately. K320 has about 190k projected direct margin at C128. Treat adapter inclusion and Safe inclusion as independent results.

## 1. Verified premises

### Rust and the outer key

| Source | What is fixed and what varies |
|---|---|
| `../crates/stark-core/src/security.rs:53-65` · Zk `params.rs:15-75` | `FP4_COMPACT128_L2: JohnsonLayer` fixes 32,768 rows, B=1,024, q=22, g=24, degree 8, 123 constraints, 119 openings, final length 129 and arity 16. Layer tag 7. Both compact and single-statement select `[16,16]` explicitly. Single-statement inherits fields including B and arity from this constant. |
| Zk `params.rs:103-124,132-184,195-214,225-239` | `params_ext::<Fp4>` uses the quartic schedule, distinct draws, **first** arity and derived final length. `degree_ext` rounds `2q+22` up to the fold product. Both products equal 256, giving mask dimension 256, exclusive K=33,024 and 129 coefficients. `Degree::final_len` checks each division. The 16n quotient FFT is independent of FRI. |
| Air `fp4/wrap.rs:11-28,34-48,78-102,307-317,387-389,437-449,561-603` | `L1Transcript<M>` replays the inner proof. `QuorumWrapAir<M>` uses domain `glaux.quorum.wrap.l2.v2.fp4`, 85 main, zero fixed/auxiliary, 26 next columns (0–11, 71–84), 12 public elements. `compact_key()` sets n=period=32,768, root absent. `prove_compact` calls `prove_with<M,K320>`. The file-level `HEADER_BYTES` belongs to ordinary K384 Fp4. |
| Zk `stark.rs:27-57,79-109,154-214` · `fold.rs:4-29,53-59,96-144,147-176` | `profile` matches n and full Params. `Key<H>`, `Opening<H>`, `Query<H>` and `Proof<H,E>` carry typed roots, rows, paths, OOD, FRI vectors, coefficients and nonce. `rounds`, `commit` and `verify` iterate the schedule. The 16-element buffer uses only its first k entries. |
| Zk `multiproof.rs:16-30,77-120,130-199,238-277` · Prover `wire/fp4.rs:51-98,107-167` | Proof decoding derives the round count from the key, reconstructs projected rows in draw order and rejects residue. The wire helper instead takes fold count, salt and widths from `H::LAYER`. K320 maps to legacy compact, K384 to salted L2. A second K320 schedule needs explicit layer selection here. |

Inner keys stay fixed. For C=16/64/128, M=C/4=4/16/32. L1b has 49 draws and folds `(8,8,8)`, `(8,8,8,4)`, `(8,8,8,8)` respectively. Its periodic windows use 215/244/253 of 256 slots (Air `wrap/schedule.rs:573-589`, Zk `params.rs:45-54,272-284`). Preserve L0 and L1a too. The outer change is independent of these inner folds. The independent budget inputs in `scripts/test_compact128.py:33-42` are as follows.

| Layer | n | B / q / g | Folds | Constraints / OOD |
|---|---:|---|---|---:|
| L0 | 262,144 | 16 / 80 / 24 | 8 × 8 × 8 × 4 | 282 / 401 |
| L1a | 131,072 | 64 / 51 / 24 | 8 × 8 × 8 × 2 | 314 / 310 |
| L1b | 16,384 × M | 64 / 49 / 24 | capacity-dependent as above | 296 / 307 |
| L2 | 32,768 | selected profile | selected profile | 123 / 119 |

Zk `polynomial.rs:6` and `stark.rs:60-69` give eight quotient chunks and `85+8+26=119` outer openings. The independent FRI mask is the ninth quartic in the joint row.

### Signing, transcript and wire

* Prover `wire/compact128.rs:6-43,53-73`, `wire.rs:178-190,218-259` and Sol `QuorumCompact128Wire.sol:6-44,47-72` agree on `PROGRAM_ID = keccak256("glaux.quorum.stark.zk.v1.fp4.compact128")` = `0x3ea2414156bed8fda3921e958bbc78c8493ea0879974963407feee703ef31949`. It occupies zero-based ABI word 3 and prefixes the 112-byte statement in the statement hash. The statement packs root48, action digest32 and policy32. Discriminants 0x90/91/92 select execute/cancel/rotate preimages of 448/288/416 bytes. Their word 0 hashes `glaux.quorum.action.v1`, `glaux.quorum.cancel.v1` or `glaux.quorum.rotate.v1`.
* The 14,296-byte context is 1,786 big-endian field limbs plus a u64 nonce. OOD starts at 336 and final coefficients at 10,160. C16 zeros limbs 36–41. Execute L2 starts at 14,857. The shipped header is two 40-byte roots, 119 packed quartics, two 40-byte FRI roots, 129 quartics and the nonce. Boundaries are 0, 80, 3,888, 3,968, 8,096, 8,104. See Air `fp4/wrap.rs:15-18,48-61`, Sol `QuorumCompact128TranscriptAndFri.sol:14-44` and `docs/wire-pack-l2-compact128.md:53-65`.
* Zk `stark.rs:261-312,323-351` initializes with the profile label and absorbs the AIR domain, then big-endian u64 values for layer tag, r, chunks, n, period, B, q, dedup, g, first arity, final length, AIR dimensions, degree, constraint/public/next counts and next indices. The shipped prefix binds later arities through the pinned layer mapping. It does **not** serialize the full fold vector. Sol `QuorumCompact128TranscriptAndFri.sol:16-19,50-93` embeds a literal 48-byte prefix, 25 query bits, two beta draws, g=24 and q=22.
* `../crates/pq-hash/src/k384.rs:10-42,128-166,181-211` and Sol `QuorumFp4TranscriptAndFri.sol:15-48` define branches 0x80/81 and tags leaf 01, inner 02, init 03, bytes 04, squeeze 05, query 06, work 07, Fp slice 0b, Fp4 slice 0e and quartic squeeze 0f followed by four accepted 05 draws. K320 truncates Merkle digests to 32+8 bytes. The transcript keeps 48 bytes and absorbs 40 per root.
* Zk `leaf.rs:60-89,161-175,285-304` and Sol `QuorumCompact128Fri.sol:193-225,237-250,258-365` hash unsalted payloads with u32 tag, u32 projected index, u64 limb count and canonical big-endian u64 limbs. Shipped tags are `0x52070100`, `0x52070300`, `0x52070400`, `0x52070401`. Internal nodes hash two 40-byte children with the two-byte branch/tag prefix.

### Runtime baseline

The [Compact128 wire documentation](wire-pack-l2-compact128.md#runtime-and-reproduction) and [ERC-8569 example](../examples/fp4-erc8569/README.md) record identical Prague and Osaka runtimes. The WindowEval row uses the [`v1.2.0` runtime](fp4-v120-gas-cut.md#release-measurements). Headroom is [24,576 bytes](https://eips.ethereum.org/EIPS/eip-170) minus runtime. The verifier template has zeroed immutable slots. No local build was used to refresh these numbers.

| Contract | Bytes | Spare bytes |
|---|---:|---:|
| QuorumCompact128RecursiveVerifier | 6,559 | 18,017 |
| QuorumCompact128TranscriptAndFri | 15,142 | 9,434 |
| QuorumFp4WrapBinding | 10,396 | 14,180 |
| QuorumFp4WrapAirEval | 9,830 | 14,746 |
| QuorumFp4RecAirEval | 15,108 | 9,468 |
| QuorumFp4FoldEval | 4,786 | 19,790 |
| QuorumFp4WindowEval | 22,464 | 2,112 |
| QuorumCompact128Fri and QuorumCompact128Wire, each stub | 31 | 24,545 |
| Fp4Compact128Erc8569Adapter | 2,316 | 22,260 |
| SafeFp4Compact128Signer | 3,277 | 21,299 |

FRI is inlined into the transcript helper. Budget its change against **9,434 B**. Sol `QuorumCompact128RecursiveVerifier.sol:19-51,59-76` checks six code hashes at construction and during verification. The compact transcript hash is literal. The other five come from `generated/QuorumFp4Runtime.sol:7-12`, whose transcript entry belongs to ordinary Fp4.

## 2. Changes for the three-round profile

### Rust AIR, prover and codec

1. **Version the profile.** Proposed K320 names are `Layer::Fp4Compact128V2`, tag 11, `--fp4-compact128-v2`, wire base `0xb0` and label `glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320`. Derive the new program ID from that exact ASCII label. Reserve 0xb0/0xb1/0xb2 for its actions. Single-statement already uses 0xa0 (Prover `wire/single_l2.rs:23`). Keep old IDs, tags, keys and vectors routable only by their original verifiers. Give any alternate digest its own label, tags and binary profile.
2. **Add a separate JohnsonLayer** beside `../crates/stark-core/src/security.rs:55-65` with B=2,048, q=19, g=28, fri_arity=8 and the remaining compact fields unchanged. Extend Zk `params.rs:15-75,99-184` in `tag`, `folds`, `quartic_schedule`, exhaustive matches, dimensions and dedup. Set folds to `&[8,8,4]`. In `stark.rs:27-57,79-101,261-312` match exact production Params and n, require quartic K320 support, select the new label and append the fold count and all three arities as separate big-endian u64 absorptions to the new key prefix only. Check equality of the resulting state for M=4/16/32. The statement and inner transcript still bind capacity.
3. **Keep blinding intact.** Extend Zk `leaf.rs:48-78,161-175,285-304` and `stark.rs:168-184` for the new quartic-only layer, no auxiliary tree and absent outer salts. Generate leaf tags `0x520b0100`, `0x520b0300`, `0x520b0400`, `0x520b0401`, `0x520b0402`. Preserve layer-separated randomness (`random.rs:69-92`), trace, quotient and FRI masks (`stark.rs:430-464`) and inner salted commitments. Extend `leaf.rs:308-323` so round 2 remains invalid for legacy and succeeds for V2, with round 3 rejected. No new privacy claim follows from this retune (`docs/wire-pack-l2-compact128.md:140-160`).
4. **Reuse the AIR.** Add `compact_v2_key` and `prove_compact_v2` beside Air `fp4/wrap.rs:561-603`. Pass the new key to `prove_with`. Leave `L1Transcript::replay`, `outer_air`, `witness`, `cache` and `eval_bound` unchanged (`fp4/wrap.rs:48,153,336,388,456`). Add `budget_compact128_v2<M>` via `budget_projected`, classify it under the 128-bit minimum and retain legacy regression values (Air `security.rs:94-106,134-175,378-397`).
5. **Make wire geometry key-dependent.** Expose a checked quartic layer accessor on `Key<H>` using Zk `stark.rs:27-57,79-101`. In Prover `wire/fp4.rs:68-75,107-165` replace every `H::LAYER` use with the resolved layer and reject inconsistent header lengths before slicing. Keep digest reads typed. Zk `stark.rs:238-253` and `multiproof.rs:130-199,238-277` already handle vectors. Add Prover `wire/compact128_v2.rs` with the API of `wire/compact128.rs:12-73`, deriving header size from five roots. Export via `wire.rs:1-4` and `lib.rs:8`. Route mutually exclusive flags, input-only signing, statement hashing, wrapping and security reporting together (`command.rs:50-56,121-125,183-209,303-308`, `main.rs:15-20,40-57`). Reject stale approvals and cross-profile inputs.
6. **Generate fresh capacity vectors.** Generalize `crates/quorum-prover/tests/fp4.rs:337-409,426-500` from the fixed four-child parent to `fixture_inner<M>` with M references and `verify_l1b::<M>`. Use the V2 program, policy and actual production L2 key. Add the V2 cases to the streaming parity checks in Zk `coset.rs:244-247`, `fold.rs:341-344` and the memory accounting in `stark.rs:625-666`. Save distinct C64/C128 files, hashes, prefix states, challenges, draws and tree cursors. Keep deterministic repeated inactive witnesses confined to fixtures. Include a separate fresh production-randomness run with 17 distinct valid SLH approvals at each capacity.

### Exact wire and envelope arithmetic

For digest width w, use header `5w + 32(119+129) + 8`. Offsets below are L2-relative, half-open. All nonce fields are big-endian u64. The first two roots occupy [0,2w).

| Profile | OOD | Three FRI roots | Final polynomial | Nonce | Tree depths | Sibling bounds in tree order |
|---|---|---|---|---|---|---|
| K320 | [80,3888) | [3888,4008) | [4008,8136) | [8136,8144) | 26,26,23,20,18 | 412,412,355,298,260 |
| K256 | [64,3872) | [3872,3968) | [3968,8096) | [8096,8104) | 25,25,22,19,17 | 450,450,384,318,274 |
| K384 | [96,3904) | [3904,4048) | [4048,8176) | [8176,8184) | 27,27,24,21,19 | 389,389,338,287,253 |

Main, joint and FRI rows take 680, 288, 256, 256 and 128 bytes. Project main/joint as `(i % B) * 32768 + floor(i/B)` and FRI as `i % folded_length`. Sort and deduplicate **after** projection. At depth d set `U(h)=min(q,2^(d-h))`. The bound sums `2U(h+1)−U(h)` over h=0…d−1. Every row costs more than one digest, so maximizing occupied leaves also bounds combined bytes (Prover `wire/fp4.rs:123-167`). For K320 this gives `14857 + 8144 + 19×1608 + 1737×40 = 123033`. Cancel and rotate subtract 160 and 32 bytes before ABI padding.

| Profile | Direct calldata | Adapter calldata | Repository signed adapter | Solver signed adapter | Solver spare | Modeled Safe signed |
|---|---:|---:|---:|---:|---:|---:|
| K320 | 123,172 | 123,204 | 123,320 | 123,322 | 7,750 | 123,704 |
| K256 | 118,532 | 118,564 | 118,680 | 118,682 | 12,390 | 119,032 |
| K384 | 130,020 | 130,052 | 130,168 | 130,170 | 902 | 130,520 |

Add 132 or 164 to the 32-byte-rounded proof for the direct or adapter ABI. `scripts/calc_128bit_envelope.py:351-361` adds 107 fixed field bytes, two four-byte prefixes and a type byte. The solver totals imply **118** bytes of overhead versus the repository's **116**. The extra two bytes are unallocated in the supplied context. Use the larger figures for planning and check the serialized Type 2 transaction with its actual fields. Safe uses `536 + ceil32(wire+113)` under `docs/wire-pack-l2-compact128.md:96-101`. Recompute for changed target data, signatures or access lists.

### Solidity and code generation

Use new `QuorumCompact128V2*` siblings of the four compact sources under Sol. Compile one fixed profile per verifier. Never select a weaker schedule from proof bytes.

* **Generated inputs.** Prover `codegen_fp4.rs:298-355,485-519` emits ordinary `L2_PREFIX`, inner prefixes and roots including ROOT_3, ROOT_25 and ROOT_26. Its 6,136-byte assertion is for ordinary Fp4. The submodule `codegen_fp4/falcon.rs:30-39,68-82` handles Falcon. Add a dedicated V2 constants source from the Rust key with prefix, program ID, offsets, q, g, bits and roots. Add ROOT_27 only for K384. Extend `codegen.rs:1177-1250` scratch inputs and inspection to compile the V2 transcript with its imports and emit its deployed code hash separately. Preserve the ordinary transcript pin. Compare generated files byte-for-byte, including the compact prefix, on regeneration.
* **Wire and transcript.** Port Sol `QuorumCompact128Wire.sol:6-72` with the new action range, program and header. Retain `QuorumFp4Wire.sol:90-104` policy checks. In `QuorumCompact128TranscriptAndFri.sol:21-46,50-93` keep the L1b replay, canonical slices and unused slot rule. Initialize the new prefix, absorb statement hash, twelve L1b words, main → alpha, joint → z, OOD → rho, linear, eta. Reject zero high z limb or zero eta. Absorb each of three roots immediately before its beta, then the final slice. Check 28 leading zero bits **before** absorbing the nonce. Sample 19 distinct 26-bit natural draws, retrying duplicates. `QuorumFp4SaltedFri.sol:9-18` already has `uint256[3] beta`.
* **Authentication.** Replace the four-level arrays, 8,104 cursor, four-iteration loop, uniform shift by four and 512-byte rows in Sol `QuorumCompact128Fri.sol:15-30,146-164,183-190`. Use five levels starting at 8,144, shifts 3/3/2 and the widths above. Share main IDs with joint. Read roots at 0,40,3888,3928,3968. Update `leafHeader` and keep canonical leaves, sorted sibling walk, full digest comparison and exact consumption (`QuorumCompact128Fri.sol:193-250,258-365`). Keep `Common.positions/index/deep` (`QuorumFp4SaltedFri.sol:25-73,179-198`). Its salted offsets and 65-coefficient tail in lines 283–308 are incompatible.
* **Folding.** Replace the even/odd stride-two radix-16 construction and sixteenth powers (`QuorumCompact128Fri.sol:32-69,85-103,153-179`). Keep DEEP at OOD offset 80 with 93 current and 26 shifted entries, and `hz=z·ROOT_15`. Start `x=7·ROOT_26^id` and `inv=1/x`. For k in 8,8,4 let s be that level's leaf count, `lane=floor(id/s) % k`, `at=start+index·32k`. Require the selected quartic to equal the running value. Evaluate the k-point inverse DFT polynomial at `beta[j]·inv·omega_k^lane`. Use powers of ROOT_3, doubling the exponent for k=4. Raise x and inv to k each round. Compare with `F.polynomial(p,4008,129,x)` at the final point.
* **Kernel and stack.** Call contiguous `Common.fold` twice with absolute calldata pointers (`QuorumFp4SaltedFri.sol:200-276`). For four values y, compute `a[j]=Σ y[l]·omega4^(−jl)/4` and Horner-evaluate from j=3 to 0 with `omega4=ROOT_3²`. Use field operations in `QuorumFp4Field.sol:55-119,236,308`. Check the 128-byte row boundary and pointer convention. Keep cursor, point, inverse and value in a memory struct. Separate authentication, DEEP initialization and a single round with short local scopes. If legacy solc reports stack depth, split index/load from interpolation and inspect inlining. Measure removal of the radix-16 kernel against the extra round and fold4. Require compilation and runtime parity under `foundry.toml:1-13,23-26` (0.8.30, 10,000 runs, no metadata, `via_ir=false`).
* **Pins and dispatch.** Keep the six-call interface of Sol `QuorumCompact128RecursiveVerifier.sol:26-76` with a new transcript pin and matching wire. Register V2 contracts, libraries and six-target dispatch in `scripts/check_runtime.py:17-49,1309-1336,1399-1417`. Reject unexpected calls, forbidden opcodes, fork differences and oversize runtimes. Deploy helpers first and test constructor and live code-hash enforcement.

K256 and K384 require separate **unsalted** outer hash implementations. K256 takes the first tagged Keccak branch only. K384 uses both branches with 32+16 bytes. Preserve the 48-byte transcript and implement typed root absorption and Fp4 challenges (`../crates/stark-core/src/extension.rs:60-65`). The existing Keccak chain and salted K384 leaf implementation use different conventions (`../crates/pq-hash/src/hasher.rs:79-100`, Zk `leaf.rs:264-281`). Update digest reads, siblings, hash branch count, child offsets, stride, internal input lengths 66/98 and root comparisons throughout the assembly walk. Verify g=32 at the nonce boundary (`../contracts/src/lib/K384.sol:246-248`). Neither alternative is a width-only config change.

### Gas, WindowEval and ERC-8569

The checked-in C16 vector is 125,985 bytes. Sol test `contracts/test/QuorumCompact128Verifier.t.sol:30-57` measures execution before counting ABI bytes. `docs/wire-pack-l2-compact128.md:21-41` reports 14,138,612 execution and 16,165,848 direct total. Example `README.md:22-39,56-57` reports 16,227,012 via adapter, 16,284,430 via signer and **16,869,529** cold Safe 1.5.0. The supplied +884k/+1,058k window deltas and ~477k fold saving are component estimates. The fold sum drops from 32 to 20, but an extra root, tree, challenge and lookup plus different q and B change the full cost. Reconcile by measuring each component and the transaction independently.

* **Profile before optimizing.** Sol `QuorumFp4WindowEval.sol:80-106,248-268,279-298,841-857` runs 49 inner draws regardless of outer q. Depth grows logarithmically (22/24/25), padded interpolation counts are 216/248/256 and tree counts 7/8/8. Trace `interpolate/expand` (340,417), `deep/fold` (612,679), `path` (869), `combine/collect/fri` (1197,1464,1792) and `mergePairs` (2070). Count memory expansion and the 50,176-byte return consumed by `QuorumFp4WrapBinding.sol:8-35`.
* **Try one change at a time.** Beta powers and the basis are already prepared outside the draw loop (`QuorumFp4WindowEval.sol:268-296`). Benchmark a four-slot tail to skip the four C64 padding norms, wider batches of path accumulations with explicit limb bounds, and writing paired totals directly in the order consumed by the binder (`QuorumFp4WindowEval.sol:139-176`, `QuorumFp4WrapBinding.sol:51-75`). Preserve the result of C64 padding cancellation and the fixed-tree depth 20. Compare every window word and all 86 binding values with the reference at each M (Air `fp4/wrap/tests.rs:101-116,214-267`). Recheck the WindowEval EIP-170 margin (2,112 bytes in `v1.2.0`) on each iteration. Isolate any changed helper and pin from legacy deployments. Target ≥1.6M net savings for Safe. This is a hypothesis pending capped execution.
* **Adapter.** Add a V2 sibling to Example `Fp4Compact128Erc8569Adapter.sol:19-44,51-96`. Import V2 Wire and reuse `Fp4VerifierCall`. Preserve ERC-165, the `verifyQuorum` ABI, SELF guard, deployment program probe, code-hash recheck, canonical true-only staticcall, root hash, policy and independently computed action digest. Pin the deployed verifier with actual immutables. Add V2 signer handling per `SafeFp4Compact128Signer.sol:14-18,52-68,90-105,117-149`. Use C64/C128 policies, execute-only tag, same 16-byte validity envelope and a real Safe hash. The 9-of-12 preset is C16. The existing benchmark maps a fixture digest (`Fp4Compact128Safe.t.sol:606-638`). Require a proof signed for the actual signer address, chain, window, policy and Safe transaction for the new integration test.
* **Charge and inclusion.** For empty-access-list calls count `T=zeros+4×nonzeros` on actual ABI bytes and apply [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) as `21000+max(execution+4T,10T)`. Record all-nonzero sensitivity separately. Also replay cold top-level transactions in a local Osaka EVM at gasLimit 16,777,216, lowering the limit to identify the minimum successful value. Require true return data or the actual Safe target effect. [EIP-150](https://eips.ethereum.org/EIPS/eip-150) reduces forwarded gas at every nesting level. A passing direct measurement cannot establish adapter or Safe inclusion. Publish failures as well as successes.
* **Break-even.** Under `scripts/bench_quorum_comparison.py:70-75,94-108,124-152`, raw SLH costs 7,856 bytes and 856,821 execution gas per signer. With its all-nonzero assumption the strict gas crossover is `floor((total−21000)/982517)+1`. Recheck `15,741,272 ≤ total < 16,723,789` for exactly **t*=17**. The C16 measured and all six candidate direct projections meet this interval. 17 exceeds 16 and is below 64 and 128. Recompute per measured path, including any optimized variant. At 17 the raw SLH payload alone exceeds 128 KiB. Keep solver comparisons Falcon 19–20 and ML-DSA/leanXMSS 3 labeled as modeled crossovers, separate from SLH proof support and policy thresholds.

## 3. Mathematical verification and tests

Use the blinded finite Johnson equations from Air `security.rs:27-64,143-175`. For each layer let `p=2^64−2^32+1`, `S=p^4`, `D=nB`, `K=n+ceil_multiple(2q+22,product(folds))`, `R=K/D`, `A=max(constraints,openings)`, `L=4/(R−8/D)` and `G=(9/2)^7 D²/(R√R S)`. Sum the following six errors before taking any logarithm.

```text
query        (9√R/8)^q / 2^g
composition  (constraints−1)/S
proximity    (A+1)G/3
DEEP         AL/S + (9K+2)L²/(S−p³−2D−K)
masking      G/3 + L²/(S−1)
FRI          G/6 + 9(D+1)sum(folds)/(√R S)
```

Weight L0 by C, L1a by M, L1b and L2 by one. Add `[C(276×262144+60×32768+36)+M(60×16384+18)]/S`. Use the 192-fractional-bit integer square-root bracket from `scripts/test_compact128.py:12-42`, upper endpoint for the query numerator and lower endpoint for denominators. Only query error receives grinding credit. Check the rational **upper** error against 2⁻¹²⁸, including each layer. The following baseline check reconstructs the byte bounds and replaces just the old L2 contribution, leaving all inner terms and lookup multiplicities intact. Run from repository root.

```sh
python3 -B - <<'PY'
import math, sys
sys.path.insert(0, "quorum/scripts")
from test_compact128 import layer, union
from calc_128bit_envelope import rlp_tx_bytes
old = layer(32768, 1024, 22, (16,16), 123, 119, 24)
for w,b,q,g,expected in [(40,2048,19,28,123322), (32,1024,22,22,118682), (48,4096,17,32,130170)]:
    d = (32768*b).bit_length() - 1
    def siblings(depth):
        u = [min(q, 1 << (depth-h)) for h in range(depth+1)]
        return sum(2*y-x for x,y in zip(u,u[1:]))
    count = sum(map(siblings, (d,d,d-3,d-6,d-8)))
    wire = 14857 + 5*w + 32*(119+129) + 8 + q*1608 + count*w
    abi = 164 + ((wire+31)//32)*32
    assert rlp_tx_bytes(abi) == abi+116
    assert abi+118 == expected <= 131072
    print(w, count, wire, abi, rlp_tx_bytes(abi), expected)
    for m in (16,32):
        inner = union(m,24) - old
        for work in (g,0):
            outer = layer(32768,b,q,(8,8,4),123,119,work)
            error = inner + outer
            assert ((error.numerator << 128) <= error.denominator) == (work == g)
            print(b,4*m,work,format(-math.log2(error), ".12f"))
PY
```

| Profile | C64 union bits | C128 union bits | With outer g=0, both | Ideal classical / quantum collision exponents |
|---|---:|---:|---:|---:|
| K320 | 129.164766045832 | 129.164766045738 | 101.164766 | 160 / 106.67 |
| K256 | 128.138150158497 | 128.138150158451 | 106.138150 | 128 / 85.33 |
| K384 | 131.015843303278 | 131.015843302939 | 99.015843 | 192 / 128 |

These are conditional classical algebraic bounds. The ideal digest comparison uses b/2 and b/3 for b-bit digests under the generic birthday and BHT models (`docs/wire-pack-l2-compact128.md:67-73,132-138`, `docs/soundness-128bit-under-128kib.md:117,197-198`). K384 is the option for a 128-bit ideal quantum collision target. K320 balances size and work. K256 has only 0.138 bits of classical Johnson margin. No end-to-end quantum bound, Fiat–Shamir reduction loss allowance or independent audit is implied.

### Grinding and resource estimates

Zk `stark.rs:459-464,339-351` grinds after the final polynomial. K320 delegates to the first Keccak branch over 58 bytes, `0x8007 || state48 || nonce_be64` (`../crates/pq-hash/src/k384.rs:128-136,210-211`). The std grind uses up to 16 strided workers and returns the smallest valid nonce (`../crates/pq-hash/src/hasher.rs:41-74`). At g=28 expect 268,435,456 trials, 16× g=24. For aggregate rate H, mean time is `2^28/H` and p95 is approximately `2.996×mean`.

| Illustrative host scenario | Assumed aggregate trials/s | Mean | p95 |
|---|---:|---:|---:|
| arm64 | 8 million | 33.6 s | 100.5 s |
| x86_64 | 16 million | 16.8 s | 50.3 s |

These rates are planning assumptions, with no measured architecture ranking. Benchmark both hosts in release mode using the same fixed public states and fixed trial counts, one worker and normal parallelism. Record CPU, features, workers, attempts, elapsed time and repeat variance. Time production grinds separately from full proofs. K256 needs 1/64 of K320's expected trials and K384 needs 16×. The K320 Fp4 input alone is 2 GiB at 2²⁶ points. Measure peak RSS and time for retained layers, FFTs and streaming openings (`fold.rs:105-144` under Zk).

### Required test matrix

This matrix records the acceptance criteria proposed before the V2 implementation.

| Area | Positive control | Negative or ablation and expected result |
|---|---|---|
| Identity and policy | All three actions, both capacities, old C16 regression | Wrong program, old tag, swapped capacity, bad epoch, policy, preimage or unused C16 root must fail. Cross-verify old/new, single and ordinary Fp4 in both directions. |
| Transcript | Compare Rust/EVM state after each absorption, three betas, nonce and draw list | Reorder or omit a root, use 25-bit draws, change prefix, set eta or high z limb to zero, or supply a nonce passing 24 but failing 28 bits. Reject at the relevant check. |
| Trees and codec | Actual length equals draw-based size, projected collisions merge, maximum occupancy stays bounded | Reject duplicate/out-of-range supplied natural IDs in sizing, wrong widths, illegal salts, swapped siblings, malformed limbs ≥p, truncation at each boundary and trailing bytes. Retry duplicate transcript draws. |
| Arithmetic | Differential fold8/fold4 on every lane, zero, unit vectors, p−1 and randomized quartics | In kernel tests change twiddle, lane, stride, normalization or point update. Require mismatch. Corrupt DEEP mask, beta or last coefficient and require proof rejection. |
| Budget and performance | Rational pass at both M, parity with Rust, production keys | Remove outer PoW credit and require failure. Compare legacy, folds-only at old B/q/g, full retune and WindowEval-only delta on matching workloads. Measure extra tree and calldata separately. |
| Deployment and calls | Six pinned helpers, direct, adapter, signer, Safe with real target | Reject wrong code hashes, delegation, malformed return words, reverts, bad root, expired window and replay. Assert Safe nonce and target change exactly once. |

## 4. Original three-PR implementation and acceptance plan

The commands below preserve the proposed acceptance checks from the repository root. The plan called for checking that required vectors and tests were present and recording tool versions, fixture hashes, and results for each capacity and fork.

### PR 1 · Rust AIR, wire, prover and vectors

Implement the isolated profile, CLI, budget, fixture and fresh approval tests. Add an ignored `compact128_v2_grind` benchmark for the two hosts. Extend the rational Python suite without changing the shipped reference function. Require the exact bounds above and legacy compatibility before generating Solidity.

```sh
set -eu
cargo test --release --manifest-path quorum/Cargo.toml --locked --offline -p quorum-zk -p quorum-air
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline -- security --all-capacities --fp4-compact128
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline -- security --all-capacities --fp4-compact128-v2
cargo test --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline --features fixtures --test fp4 compact128_v2_fixture -- --ignored --nocapture --test-threads=1
cargo test --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline --test fp4
cargo test --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline --test fp4 compact128_v2_fresh -- --ignored --nocapture --test-threads=1
cargo test --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline --test fp4 compact128_v2_grind -- --ignored --nocapture
python3 -B -m unittest discover -s quorum/scripts -p 'test_compact128*.py'
```

### PR 2 · Codegen, verifier and direct gas

Add the generated constants and pins, V2 Solidity, runtime checks, differential tests and `QuorumCompact128V2VerifierTest`. Add a local-only `replay_compact128_v2.py` harness that executes top-level transactions against deployed test runtimes, resets cold state per trial and records the minimum passing gas limit. Measure the legacy, folds-only, fully retuned and separately optimized cases before accepting gas claims. Use `contracts/test/QuorumCompact128Verifier.t.sol:14-57,60-85` as a starting point, replacing fixed C16 policy, q=22 mutations and literal offsets with the V2 fixture geometry.

```sh
set -eu
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline -- codegen --fp4 --out-dir quorum/target/generated
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline -- codegen --fp4 --check
cargo test --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline --lib codegen_fp4
export FOUNDRY_CONFIG=quorum/foundry.toml
FOUNDRY_PROFILE=default forge build --offline --force --build-info --ast --sizes
FOUNDRY_PROFILE=osaka forge build --offline --force --build-info --ast --sizes
python3 -B quorum/scripts/check_runtime.py
for fork in default osaka
do
  FOUNDRY_PROFILE="$fork" forge test --offline --isolate --match-contract 'QuorumCompact128(V2)?VerifierTest' -vv
done
python3 -B quorum/scripts/replay_compact128_v2.py --fork osaka --capacities 64 128 --path direct --gas-limit 16777216
```

Require zero stack errors, no fork drift, all runtimes ≤24,576 bytes, reproducible pins, correct AIR identities and successful direct replay. Report wire size, zero/nonzero counts, token count, execution, floor, charged gas and minimum passing limit. Test multiple independent draws including high sibling counts. A finite set of passing vectors establishes measured feasibility only. A universal gas guarantee needs a conservative execution bound covering maximum paths and calldata.

### PR 3 · ERC-8569, Safe and documentation

Register both new example runtimes in `EXAMPLES["fp4-erc8569"]` (`scripts/check_example_runtime.py:38-41`). Add `"fp4-erc8569"` to `HARDENED_CALLS` (`scripts/check_example_runtime.py:83-123`) with entries for the legacy and V2 adapters and signers. Each entry pins the single `STATICCALL` in `Fp4VerifierCall.checkWord` (`examples/fp4-erc8569/Fp4Compact128Erc8569Adapter.sol:19-40`). The example dispatch (`scripts/check_example_runtime.py:278-326`) applies `check_hardened_runtime` (`165-195`) to both fork builds and reserves `check_falcon_calls` (`198-221`) for `falcon512-stark-l2` (`20`). Update the synthetic fixture (`scripts/test_check_example_runtime.py:220-232`) with fork-specific compiler metadata and source maps for the pinned call in each required runtime. Extend the local harness with adapter, signer and Safe paths, serializing the actual envelopes and distinguishing failed inclusion from successful execution. Keep the existing cold fixture comparison. Publish the new gas tables, envelope fields, break-even calculation and signing migration in the wire and example docs.

```sh
set -eu
export FOUNDRY_CONFIG=quorum/foundry.toml
export FOUNDRY_TEST=quorum/examples/fp4-erc8569
forge fmt --check quorum/examples/fp4-erc8569/
FOUNDRY_PROFILE=default forge test --offline --isolate --out quorum/target/fp4-erc8569-out \
  --cache-path quorum/target/fp4-erc8569-cache --match-path 'quorum/examples/fp4-erc8569/*.t.sol' -vv
FOUNDRY_PROFILE=osaka forge test --offline --isolate --out quorum/target/fp4-erc8569-out-osaka \
  --cache-path quorum/target/fp4-erc8569-cache-osaka --match-path 'quorum/examples/fp4-erc8569/*.t.sol' -vv
python3 -B quorum/scripts/check_example_runtime.py fp4-erc8569
python3 -B quorum/scripts/replay_compact128_v2.py --fork osaka --capacities 64 128 --path adapter signer safe --gas-limit 16777216
python3 -B -m unittest discover -s quorum/scripts -p 'test_*.py'
git diff --exit-code b0ce4b5 -- contracts/src quorum/foundry.toml
```

Gate the adapter claim on correct binding, ≤131,072 signed bytes and successful capped adapter replay at both capacities. Report signer and Safe results independently. Claim Safe feasibility only after a cold capped `execTransaction` succeeds end to end with the actual signed action. Otherwise keep Safe marked unproven or over budget and publish the measured deficit.
