# Zero-DKG STARK Quorum ZK Blinding Specification

## Claim boundary

**Research proposal. The transparent profile in v0.4.0 provides no signer anonymity guarantee.**
The experimental [Rust primitives](../crates/quorum-zk/) leave the proof format unchanged.
A future release will need to integrate blinding into the prover and recursive checks.
On-chain enforcement in Solidity is planned. The v0.4.0 verifier checks only transparent proofs.
The goal is **public signer-subset anonymity** for an honest prover with fresh private randomness.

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
`RosterRotated(rotationNonce,oldRosterRoot,newRosterRoot,newPolicyWord)` must remain free of signer records. Target behavior, sender choice,
network timing, selective publication and deliberate disclosure by a malicious prover can identify signers.

**Zero coordinator privacy.** A collector of raw SLH-DSA approvals knows who signed. Even an L0 proof
handed over with its public key identifies the signer. Raw signatures are transferable receipts.
There is **no receipt-freeness and no coercion resistance**. Blind collection, MPC or TEE aggregation
and decentralized relayers require separate trust and metadata analyses and are outside this specification.

## Transparent baseline leakage inventory

The [profile](../PROFILE.md), [SLH parameters](../../crates/slh-air/src/lib.rs) and
[wrap geometry](../crates/quorum-air/src/wrap.rs) give the following baseline. Columns are main,
fixed and cubic auxiliary. NEXT counts shifted columns. OOD counts cubic values at both points combined.
`B/q/g` denotes LDE blowup, initial FRI draws and grinding bits. Slash-separated capacities follow 16/64/128.

| Layer | Rows n | Columns | NEXT | OOD | Residuals | B/q/g | Fold arities | Final length |
|---|---:|---|---:|---:|---:|---|---|---:|
| L0 SlhAir | 262,144 | 216/66/12 | 99 | 400 | 282 | 16/48/24 | 8·8·8·4 | 128 |
| L1a QuorumFoldAir | 65,536 | 183/62/7 | 36 | 295 | 304 | 64/30/24 | 8·8·8·2 | 64 |
| L1b QuorumL1bAir | 32,768/131,072/262,144 | 183/59/7 | 36 | 292 | 286 | 64/28/24 | 8·8·8 then stop/4/8 | 64 |
| L2 QuorumWrapAir | 32,768 | 69/0/0 | 44 | 120 | 114 | 512/17/29 | 8·8·8 | 64 |

All four use degree eight and seven quotient chunks. L0 through L1b sample with replacement.
L2 draws distinct 24-bit indices, then sorts and deduplicates per tree after projection.
The following exposures distinguish private inputs to a parent from bytes available on chain.

* **L0 → L1a.** The 12 authenticated words encode the public key and digest. SHA-2 state, signature
  paths, chain indices and lookup accumulators depend on the approval. Publishing the pair defeats privacy.
* **L1a → L1b.** Four 16,384-row slots verify physical children. Ports `[130,136)` carry witness words,
  including data for key hashing and depth-seven membership. Directions and siblings identify roster paths.
  Columns 177, 178 and 179–182 carry `count + 256·closed`, weight and the last ID. The 30 child inputs
  expose 18 statement words, count, weight, minimum and maximum IDs (four words each), then two zeros.
* **L1b → L2.** Each 8,192-row period consumes a summary. The same six carry columns, comparison
  bytes, threshold slack, memory and range buses and Horner accumulator depend on group boundaries.
  Only the 18 statement words are public inputs to L1b. The published context exposes further evaluations.
* **Ordering and padding.** [Assembly](../crates/quorum-prover/src/prove.rs) sorts by encoded ID,
  fills an active prefix, inserts a pinned dummy L0 and reuses one all-dummy L1a across empty groups.
  Endpoints, partial groups and repeated subproofs give recognizable structure wherever exposed.
* **All layers.** [Composition and DEEP](../../crates/stark-core/src/algebra.rs) reveal current columns
  and quotient chunks at `z`, plus NEXT at `h·z` for trace generator `h`. Queries authenticate unsalted
  LDE rows, sibling digests and complete FRI groups. Public fixed tables can be reconstructed.
  Main/fixed/auxiliary/quotient leaf widths in base words are `216/66/36/21`, `183/62/21/21`,
  `183/59/21/21` and `69/0/0/21`. A fold of arity `a` opens `3a` words. The final coefficients,
  roots, nonce and query-dependent lengths are also observable to the corresponding verifier.
* **Published L2.** [Wrap witness](../crates/quorum-air/src/wrap/witness.rs) embeds L1b rows, path
  siblings, direction bits, sponge states and DEEP/FRI registers. L2 exposes evaluations of this trace.
  Inner query leaves are absent from calldata as standalone records. An LDE evaluation mixes rows.
  Witness dependence alone establishes neither efficient signer recovery nor a hiding guarantee.

### Public wire at the baseline

[QuorumWire](../contracts/src/QuorumWire.sol) uses half-open byte ranges. Bytes `[0,96)` are
`rosterRoot || actionDigest || policyWord`. The statement hash is Keccak-256 of `PROGRAM_ID` followed
by those bytes. Byte 96 selects execute (0) or cancel (1). The ABI preimage starts at 97 and spans
416 or 256 bytes. Context starts at 513 or 353, L2 at 9,401 or 9,241. Each table row resets its origin.

| Section | Relative ranges in serialization order |
|---|---|
| L1b, 8,888 B | `[0,144)` main/auxiliary/quotient roots, `[144,336)` FRI roots, `[336,7344)` OOD, `[7344,8880)` final, `[8880,8888)` nonce |
| L2 | `[0,96)` main/quotient roots, `[96,2976)` OOD, `[2976,3120)` FRI roots, `[3120,4656)` final, `[4656,4664)` nonce, then five multiproofs |

At capacity 16 the fourth L1b FRI root `[288,336)` must be zero and is skipped during absorption.
The 28 L1b draws are publicly derivable from this context. They index the LDE codeword.
Hiding these draws would require moving transcript replay behind a different proof boundary.
Roster indices and the L0 and L1a query lists are internal inputs to recursive verification.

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

Keep all FFT domains and FRI group sizes powers of two. Separate the degree counter from the domain
size in [FRI](../../crates/stark-core/src/fri.rs). Pin the arity list and enforce the exact final bound
on the existing final domain. Current `Params::check` requires a power-of-two final length and
`rounds` derives sizes from it. Both need a versioned replacement. Preserve cyclic END, carry,
lookup and public boundary equations on H. Recheck symbolic degrees for every selector and transition.

### Quotient, FRI and commitment hiding

1. Commit masked main before lookup challenges. Build auxiliary values from the original H rows,
   mask and commit them before composition challenge `α`. Keep `MAX_DEGREE <= 8` and require
   `deg C < 8K` for the combined residual. Compute `Q = C/(X^n − 1)` on a 16n-point coset disjoint from H.
   Reject a nonzero remainder or high coefficients. The current 8n transform can alias the masked result.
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
Check both arithmetic lanes and port schedules. Verifier ports currently end at 11,316 and 6,755
exclusive, leaving 972 and 413 rows before quorum work at 12,288 and 7,168. Budget 48·8 and 30·8
additional permutations respectively for seven salted trees and one wider quotient per draw.

L1b uses Poseidon2-W12 commitments and a K384 transcript. L2 privately authenticates its salted
openings and checks every FRI round for each of the 28 public draws. Preserve 256 permutation
slots per query. Baseline usage is 199/227/235. The six-word prefixes add 6/7/7 slots and the
quotient payload grows from 21 to 27 words, adding one more. Show that mask arithmetic and routing
fit the remaining 50/21/13 slots or redesign and rebudget. Only L2 opening salts are public.

## Part 2 · Solidity verification and deployment

Assign a distinct public program ID and transcript domains. Bind the new keys, mask schedule, encodings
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

With unchanged trace widths, the extra quotient OOD and final coefficient add 48 B to each header.
L1b now has 293 OOD values, final at 7,368, nonce at 8,928 and length 8,936. L2 has 121 OOD values,
FRI roots at 3,000, final at 3,144, nonce at 4,704 and multiproofs at 4,712. These are proposed offsets.

### Soundness and resource gates

[Quorum accounting](../crates/quorum-air/src/security.rs) sums `4m·ε0 + m·ε1a + ε1b + ε2 + εlookup`
for `m = capacity/4`, including padding. [Baseline tests](../crates/quorum-air/tests/security_budget.rs)
give **101.820608/101.637535/101.424597 classical Johnson bits** over Fp3. These are interactive
estimates excluding hash attacks, signature forgery and reduction losses. They give no privacy or QROM bound.

At rate `ρ = K/D`, the finite query term `2^(−g)·(9√ρ/8)^q` loses `q·log2(K/n)/2` bits relative
to baseline, about 0.27/0.34/0.31/0.19 by layer. Re-derive composition, proximity, DEEP, masking,
fold and lookup errors before accepting ≥100 bits per layer and >101 composed at every capacity.
Grinding affects only the query term. [Security reduction §3.2](../../docs/security-reduction.md)
explains the cubic non-query ceiling for the related three-layer system. A future ≥128-bit classical
target needs a separate Fp4 analysis, retuned draws and grinding, wider arithmetic and new wire budgets.

The [committed execute fixture](../vectors/quorum/controller-execute.json) has two approvals at capacity 16.
Use **100,177 B** (90,776 B L2) over the older 98,929 B profile figure. Raw headroom to 128 KiB is
30,895 B. With the same paths, allow 96 B of headers, `17·48` B of extra quotient and mask values and
at most `5·17·32` B of salts, giving 103,809 B. New roots change paths. A conservative execute bound
without sibling sharing is `513 + 8936 + 4712 + 17·(584 + 248 + 3·224 + 48·(24+24+21+18+15))`
= **122,961 B**. Check the full signed transaction against 131,072 B including ABI padding, target
data and envelope. The proof bound alone leaves 8,111 B for those costs.

Deployed bytes from matching Prague and Osaka artifacts under [Foundry settings](../foundry.toml)
use solc 0.8.30, 10,000 optimizer runs, no via-IR or CBOR. [EIP-170](https://eips.ethereum.org/EIPS/eip-170)
allows 24,576 B per contract. The controller is separate from the six-contract verifier.

| Runtime | Baseline B | Free B |
|---|---:|---:|
| QuorumRecursiveVerifier | 5,153 | 19,423 |
| QuorumTranscriptAndFri | 19,907 | 4,669 |
| QuorumWrapBinding | 12,997 | 11,579 |
| QuorumWrapAirEval | 11,942 | 12,634 |
| QuorumRecAirEval | 21,522 | 3,054 |
| QuorumFoldEval | 4,148 | 20,428 |

[End-to-end measurements](../contracts/test/QuorumFullE2E.t.sol) on both forks give **2,966,675**
verifier execution gas and **4,692,557** transaction gas. Execute uses 3,095,101 gas including verification,
plus 1,617,356 intrinsic less 19,900 refund. The [calldata floor](https://eips.ethereum.org/EIPS/eip-7623)
is 4,011,890 for 1,077 zero and 99,503 nonzero bytes. The 103,809 B scenario adds 3,648 padded bytes,
costing up to 58,368 intrinsic gas or 145,920 on the floor branch for those bytes. Reprice the entire
byte mix and measure extra hashing, copying, interpolation and field operations. Blinded on-chain gas remains unmeasured.

## Exit criteria before any public anonymity claim

1. Publish independent cryptographic review of the joint simulator and Fiat–Shamir compilation, including
   oracle programming, salted authentication paths, recursive composition, aborts, grinding and repeated
   proofs. Require explicit advantage bounds and resolution of every privacy or soundness finding.
2. Pre-register balanced, blinded trials across capacities, modes and both actions. Match public inputs,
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
