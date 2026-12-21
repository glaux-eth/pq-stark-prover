# Zero-DKG STARK Quorum ZK Blinding Specification

## Claim boundary

**Unaudited research candidate for public signer-subset anonymity.** An independent audit of the recursive Fiat–Shamir simulator is still pending. There is **zero coordinator privacy**. A coordinator receiving raw SLH-DSA approvals or L0 proofs with keys knows who signed. There is **no receipt-freeness or coercion resistance**.

The L1b context publicly determines all 28 query indices. These refer to masked LDE codewords with salted witness leaves. Fixed preprocessing stays public. A uniquely qualifying subset (for example unanimity or dominant weights) has no anonymity set. Network timing, sender choice and target behavior can still reveal participants.

Fix the same 128-leaf roster, public policy, action, cancellation or rotation, controller state and submission conditions.
Let an efficient classical observer choose two valid sets of approvals from different subsets of `t`
occupied leaves, with the roster and weights known. Publish a fresh proof for one set chosen by a fair coin.
Require negligible advantage `|Pr[correct] − 1/2|` across repeated, adaptively chosen statements.
The view includes the complete wire, L1b context, L2 proof, calldata, derived challenges, gas and events.
Require an efficient simulator of this joint view given only public inputs and public execution context.
It must also cover different valid counts and weights at fixed public capacity.
The policy tests a minimum count or weight. It does not assert exactly `t` signatures.

`rosterRoot`, `policyWord`, `actionDigest` and `PROGRAM_ID` remain public, as do the ABI preimage,
capacity, mode, threshold, epoch, nonce and validity fields. A uniquely qualifying subset has no anonymity set.
`Executed(nonce,target,digest)`, `NonceCancelled(nonce,digest)` and the quorum-proven
`RosterRotated(rotationNonce,oldRosterRootHi,newRosterRootHi,oldRosterRootLo,newRosterRootLo,newPolicyWord)`
must remain free of signer records. Target behavior, sender choice,
network timing, selective publication and deliberate disclosure by a malicious prover can identify signers.

## Historical transparent baseline leakage inventory

The table below records the earlier transparent geometry for comparison. See the [current profile](../PROFILE.md) for the blinded wire. Columns are main,
fixed and cubic auxiliary. NEXT counts shifted columns. OOD counts cubic values at both points combined.
`B/q/g` denotes LDE blowup, initial FRI draws and grinding bits. Slash-separated capacities follow 16/64/128.

| Layer | Rows n | Columns | NEXT | OOD | Residuals | B/q/g | Fold arities | Final length |
|---|---:|---|---:|---:|---:|---|---|---:|
| L0 SlhAir | 262,144 | 216/66/12 | 99 | 400 | 282 | 16/48/24 | 8·8·8·4 | 128 |
| L1a QuorumFoldAir | 65,536 | 183/62/7 | 36 | 295 | 304 | 64/30/24 | 8·8·8·2 | 64 |
| L1b QuorumL1bAir | 32,768/131,072/262,144 | 183/59/7 | 36 | 292 | 286 | 64/28/24 | 8·8·8 then stop/4/8 | 64 |
| L2 QuorumWrapAir | 32,768 | 69/0/0 | 44 | 120 | 114 | 512/17/29 | 8·8·8 | 64 |

All four baseline layers used degree eight and seven quotient chunks. L0 through L1b sampled with replacement.
L2 drew distinct 24-bit indices, then sorted and deduplicated per tree after projection.
The following exposures distinguish private inputs to a parent from bytes available on chain.

* **L0 → L1a.** The 12 authenticated words encoded the public key and digest. SHA-2 state, signature
  paths, chain indices and lookup accumulators depended on the approval. Publishing the pair defeated privacy.
* **L1a → L1b.** Four 16,384-row slots verified physical children. Ports `[130,136)` carried witness words,
  including data for key hashing and depth-seven membership. Directions and siblings identified roster paths.
  Columns 177, 178 and 179–182 carried `count + 256·closed`, weight and the last ID. The 30 child inputs
  exposed 18 statement words, count, weight, minimum and maximum IDs (four words each), then two zeros.
* **L1b → L2.** Each 8,192-row period consumed a summary. The same six carry columns, comparison
  bytes, threshold slack, memory and range buses and Horner accumulator depended on group boundaries.
  Only the 18 statement words were public inputs to L1b. The published context exposed further evaluations.
* **Ordering and padding.** Baseline assembly sorted by encoded ID, filled an active prefix,
  inserted a pinned dummy L0 and reused one all-dummy L1a across empty groups. Endpoints, partial
  groups and repeated subproofs gave recognizable structure wherever exposed. The current
  [assembly](../crates/quorum-prover/src/prove.rs) reproves every dummy slot and empty group.
* **All layers.** [Composition and DEEP](../../crates/stark-core/src/algebra.rs) revealed current columns
  and quotient chunks at `z`, plus NEXT at `h·z` for trace generator `h`. Queries authenticated unsalted
  LDE rows, sibling digests and complete FRI groups. Public fixed tables could be reconstructed.
  Main/fixed/auxiliary/quotient leaf widths in base words were `216/66/36/21`, `183/62/21/21`,
  `183/59/21/21` and `69/0/0/21`. A fold of arity `a` opened `3a` words. The final coefficients,
  roots, nonce and query-dependent lengths were also observable to the corresponding verifier.
* **Published L2.** [Wrap witness](../crates/quorum-air/src/wrap/witness.rs) embedded L1b rows, path
  siblings, direction bits, sponge states and DEEP/FRI registers. L2 exposed evaluations of this trace.
  Inner query leaves were absent from calldata as standalone records. An LDE evaluation mixes rows.
  Witness dependence alone establishes neither efficient signer recovery nor a hiding guarantee.

### Public wire at the baseline

The transparent baseline wire used half-open byte ranges. Bytes `[0,96)` were
`rosterRoot || actionDigest || policyWord` with a 32-byte roster root. The statement hash was Keccak-256
of the baseline `PROGRAM_ID` followed by those bytes. Byte 96 selected execute (0) or cancel (1). The ABI
preimage started at 97 and spanned 416 or 256 bytes. Context started at 513 or 353, L2 at 9,401 or 9,241.

The live `v0.5.0` [QuorumWire](../contracts/src/QuorumWire.sol) and [profile](../PROFILE.md) differ.
The statement spans `[0,112)` and contains the 48-byte `[Fp; 6]` roster root, the action digest and the policy word.
Byte 112 holds discriminant `0`, `1` or `2` (`EXECUTE`, `CANCEL`, `ROTATE`). The 448-, 288- or 416-byte
ABI preimage starts at 113. The blinded L1b context is 9,032 bytes, and Part 2 gives the blinded L2 layout.

The baseline sections were serialized as follows. Each table row resets its origin.

| Section | Relative ranges in serialization order |
|---|---|
| L1b, 8,888 B | `[0,144)` main/auxiliary/quotient roots, `[144,336)` FRI roots, `[336,7344)` OOD, `[7344,8880)` final, `[8880,8888)` nonce |
| L2 | `[0,96)` main/quotient roots, `[96,2976)` OOD, `[2976,3120)` FRI roots, `[3120,4656)` final, `[4656,4664)` nonce, then five multiproofs |

At capacity 16 the fourth baseline L1b FRI root `[288,336)` had to be zero and was skipped during
absorption. The 28 L1b draws were publicly derivable from this context and indexed the LDE codeword.
Hiding them would have required moving transcript replay behind a different proof boundary. Roster
indices and the L0 and L1a query lists were internal inputs to recursive verification. As the claim
boundary states, the `v0.5.0` L1b context still determines all 28 draws publicly.

## Part 1 · Rust protocol candidate

### Randomizer rows and degree accounting

Keep the execution subgroup `H = <h>` of size `n` and disjoint coset of size `D = nB` unchanged.
For each witness column `T`, sample an independent uniform polynomial `R` of degree below `r` and use
`T' = T + (X^n − 1)R`. This is equivalent to assigning `r` independent random rows at distinct points
outside H. They consume coefficient space without appending execution rows or disabling constraints.
Sample over Fp for main and Fp3 for auxiliary columns. Keep fixed columns and public selectors pinned.

Require `r >= queries + ood_points + safety_margin` per column. Charge two cubic points as six base
conditions, even on unshifted columns. Reserve another `q` for shifted values needed to simulate quotient
openings at query points, plus 16 spare conditions. The working minimum is `2q + 6 + 16`.
The spare conditions are engineering slack with no assigned security bits. Round up to a multiple
of the product of fold arities so every round divides the new exclusive degree bound `K = n + r` exactly.

| Layer | Minimum | Chosen r | K | New final coefficient count |
|---|---:|---:|---:|---:|
| L0 | 118 | 2,048 | 264,192 | 129 |
| L1a | 82 | 1,024 | 66,560 | 65 |
| L1b | 78 | 512/2,048/4,096 | 33,280/133,120/266,240 | 65 |
| L2 | 56 | 512 | 33,280 | 65 |

Keep all FFT domains and FRI group sizes powers of two. The [baseline FRI](../../crates/stark-core/src/fri.rs)
derived round sizes from a power-of-two final length. In `v0.5.0`, [`quorum-zk`](../crates/quorum-zk/src/fold.rs)
uses [pinned fold arities](../crates/quorum-zk/src/params.rs) and tracks the degree bound separately
from the domain size. Preserve cyclic END, carry,
lookup and public boundary equations on H. Recheck symbolic degrees for every selector and transition.

### Quotient, FRI and commitment hiding

1. Commit masked main before lookup challenges. Build auxiliary values from the original H rows,
   mask and commit them before composition challenge `α`. Keep `MAX_DEGREE <= 8` and require
   `deg C < 8K` for the combined residual. Compute `Q = C/(X^n − 1)` on a 16n-point coset disjoint from H.
   Reject a nonzero remainder or high coefficients. The baseline 8n transform could alias the masked result.
2. Since `deg Q < 7n + 8r < 8n`, split Q into **eight** stride-n chunks `Q_i` of degree below n.
   For independent uniform polynomials `S_0…S_6` over Fp3 of degree below r, set `S_−1 = S_7 = 0` and
   `U_i = Q_i + X^n S_i − S_(i−1)`. Each has degree below K. Adjacent terms cancel exactly in
   `Σ X^(i·n) U_i`. Check `C(z) = (z^n − 1) Σ z^(i·n) U_i(z)`. Decouple chunk count from AIR degree.
3. Commit a fresh uniform polynomial `M` over Fp3 of degree below K in the same leaf as the eight U values
   before drawing z. Absorb the OOD vector including U, then draw DEEP weights, linear challenge and
   an independent nonzero cubic `η`. Fold `M(X) + η·Deep(X)`. At each draw authenticate M and recompute
   this equality before the first fold. M has no OOD claim. Its purpose is to hide the entire fold
   cascade, including unqueried lanes in opened groups and the final polynomial. Absorb each FRI root
   before its fold challenge and the final coefficients before grinding. Bind the nonce before sampling.
4. Prove that the committed mask cannot cancel an invalid DEEP word adaptively. Prove joint simulation
   by extending the query set with shifted points and Frobenius conjugates, interpolating masked values,
   distributing U subject to recombination, then conditioning M on opened values. Account for repeated
   points and all linear dependencies. The [FRI masking analysis](https://eprint.iacr.org/2024/1037)
   motivates these checks. Its interactive result does not certify this recursive Fiat–Shamir variant.

Use fresh OS-seeded cryptographic randomness per proof attempt. Separate streams by protocol, layer,
physical slot, oracle, column and purpose. Rejection-sample field elements. Fail closed on entropy loss.
Reprove dummy slots and empty groups independently. Never derive blinding from public inputs, cache
masked witnesses, or expose seeds, retry counts or intermediate proofs. Preserve first-try child
sampling checks and specify a witness-independent restart rule including lookup poles and grinding.

Salt every main, auxiliary, quotient and FRI leaf independently. Use a new leaf domain per version,
layer, tree and round. Bind the projected index and fixed payload width. For Poseidon2-W12 use a
six-word prefix of index, width and four uniform Fp salt words, then the payload and standard padding.
For K384 use a typed, fixed-width index and width followed by 32 random bytes and the canonical payload.
Derive metadata locally. Serialize one salt per unique opened leaf, before its payload. Keep 48-byte
digests and existing internal compression. Fixed preprocessing stays deterministic. Salts protect unopened
leaves against guessing. Opened values require the polynomial masks above.

### Recursive verification

L1a verifies blinded L0, and L1b verifies blinded L1a, with Poseidon2-W12 transcripts and commitments.
Constrain child challenges, projected path bits, salt absorption, OOD identities, masked DEEP equality,
folds and final evaluation. Retain all ordering, membership, padding and threshold checks. Child public
tuples, salts and openings stay in the parent's masked witness. Regenerate fixed roots and verifier keys.
The verifier ports end at 11,702 and 7,002 exclusive, leaving 586 and 166 rows before quorum work. The L1a schedule reuses spare absorption capacity in the last blocks. Both ALU lanes fit their periods.

L1b uses Poseidon2-W12 commitments and a K384 transcript. L2 authenticates salted openings and checks every FRI round for the 28 public draws. At capacity 16 the three FRI trees make six salted trees including main, auxiliary and quotient. At capacities 64 and 128 four FRI trees bring the total to seven. Fixed leaves have no salt. The resulting usage is 206/235/243 slots per 256-slot query. The projection column starts at the prefixed index and debits each unrotated path bit times its positional weight. The last quotient block supplies M for the cross-multiplied masked DEEP equality. Only L2 opening salts are public.

## Part 2 · Solidity verification and deployment

The program ID is `keccak256("glaux.quorum.stark.zk.v1")`. Bind the new keys, mask schedule, encodings
and degree limits. Require fresh signatures for the new program. Reject mixed versions and trailing bytes.
Keep the [controller](../contracts/src/ZeroDkgQuorumController.sol) nonce, target and codehash checks.

* `QuorumTranscriptAndFri` replays L1b, checks grinding and feeds the twelve big-endian uint32 words
  of its post-nonce, pre-draw state to L2 after the statement hash. Verify K384 salted multiproofs,
  canonical field words, mask linkage, three folds and exact consumption. Treat K384 salts as raw bytes.
  For draw i, project main and quotient to `(i mod 512)·32768 + floor(i/512)`, and FRI to i modulo
  each tree size. Authenticate once per unique position and restore draw order before checking folds.
* `QuorumRecAirEval` and `QuorumFoldEval` jointly check the L1b identity. `QuorumWrapBinding` rebuilds
  selectors and challenges. `QuorumWrapAirEval` checks the L2 identity. Regenerate all offsets, scratch
  bounds and helper pins in [the dispatcher](../contracts/src/QuorumRecursiveVerifier.sol).

L1b carries 297 cubic OOD values starting at 336, 65 final coefficients at 7,464 and a nonce at 9,024, for 9,032 bytes. L2 uses 70 main and 45 shifted openings. Its 123 cubic OOD values start at 96, three FRI roots at 3,048, 65 final coefficients at 3,192, nonce at 4,752 and salted multiproofs at 4,760. `QuorumSaltedFri` treats each K384 salt as 32 opaque bytes. The leaf hash binds the K384 leaf tag, domain tag, projected index, width, salt and field payload.

### Soundness and resource gates

| Capacity | L0 | L1a | L1b | L2 | Composed |
|---:|---:|---:|---:|---:|---:|
| 16 | 111.569186 | 108.562954 | 102.928932 | 102.413398 | 101.578338 |
| 64 | 111.569186 | 108.562954 | 102.928659 | 102.413398 | 101.386772 |
| 128 | 111.569186 | 108.562954 | 102.927786 | 102.413398 | 101.165310 |

These classical interactive estimates use the blinded rate `(n + r)/(n B)`. The masking allowance adds one proximity term and a collision term for a fresh nonzero cubic challenge. The union includes lookup errors, every physical L0 slot and each L1a group. This accounting excludes signature forgery, hash attacks and Fiat–Shamir reduction losses. It gives no privacy or QROM bound.

[Quorum accounting](../crates/quorum-air/src/security.rs) sums `4m·ε0 + m·ε1a + ε1b + ε2 + εlookup` for `m = capacity/4`. The masking allowance is `gap / 3 + list² / (p³ − 1)` using the same proximity gap and list bound as the batch estimate. The affine challenge is sampled after the joint quotient and mask commitment. This is a candidate estimate subject to independent review. Grinding affects only the query term.

With 17 distinct draws and no sibling sharing, the execute wire is at most
`561 + 9032 + 4760 + 17 × (592 + 248 + 3 × 224 + 48 × (24 + 24 + 21 + 18 + 15)) = 123,289` bytes.
For the fixture action, the selector, nine ABI head words, two lengths, one target-data word and padded proof give at most **123,684 bytes** of calldata, below 131,072. Larger target data adds its own padded length. The transaction envelope is separate.

The [runtime checker](../scripts/check_runtime.py) compares the Prague and Osaka artifacts. The [end-to-end suite](../contracts/test/QuorumFullE2E.t.sol) measures execution and calldata costs with the [committed proof](../vectors/quorum/controller-execute.json).

## Exit criteria before any public anonymity claim

1. Publish independent cryptographic review of the joint simulator and Fiat–Shamir compilation, including
   oracle programming, salted authentication paths, recursive composition, aborts, grinding and repeated
   proofs. Require explicit advantage bounds and resolution of every privacy or soundness finding.
2. Pre-register balanced, blinded trials across capacities, modes and all three actions. Match public inputs,
   swap adjacent and distant leaves, vary partial groups and weights, and repeat identical witnesses.
   Split by roster and action. Test all wire regions, length, gas, event and cross-proof correlations.
   Require positive controls with injected leakage, no significant held-out distinguisher after multiplicity
   correction and a simultaneous 99% upper confidence bound below 51% balanced accuracy for each test.
   Power the sample size in advance. Passing empirical tests cannot establish negligible advantage.
3. Require Rust/Solidity parity on fresh proofs and rejection of altered salts, paths, OOD values, masks,
   folds, nonces, malformed encodings and version mismatches. Test entropy failure, reuse and restart paths.
4. Publish degree and schedule checks, revised finite bounds, maximum transaction sizes and gas distributions.
   Rebuild both forks, run [runtime checks](../scripts/check_runtime.py), verify all pins and rerun controller
   execution, cancellation, rollback and replay tests. Block release on any missing evidence.
