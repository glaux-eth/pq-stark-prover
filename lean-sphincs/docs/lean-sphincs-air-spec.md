# lean-sphincs-air engineering specification

Prove one successful `lean-sphincs-core` verification for `SCHEME_ID = 2`.
The reference is [ethereum/lean-sphincs at d06a1ad1](https://github.com/ethereum/lean-sphincs/tree/d06a1ad1)
as implemented in [core](../crates/lean-sphincs-core/src/lib.rs).
The experimental profile fixes `N = 20`. The 40-byte key and 40-byte message
are public. The 6,772-byte signature is a witness without a zero-knowledge guarantee.

## Trace geometry

Use one cyclic trace with `n = period = 32,768 = 2^15`. All ranges are zero-based
and half-open. Slot `p` occupies rows `24p + r` for `r = 0..24`, one Keccak-f[1600]
round per row. A call starts at block zero and occupies consecutive slots.

| Operation | Call indices | Permutation slots | Unpadded bytes per call |
|---|---:|---:|---:|
| H_msg | 0 | 0 | 120 |
| FORS leaves and parents | 1..188 | 1..188 | 62 or 82 |
| FORS_ROOTS | 188 | 188..191 | 382 |
| Layer 0 | 189..421 | 191..429 | see below |
| Layer 1 | 421..653 | 429..667 | see below |
| Layer 2 | 653..900 | 667..920 | see below |

For each layer take its first call `c`, first slot `s` and height `h = LAYERS[l]`.

| Operation | Calls relative to c | Slots relative to s | Bytes |
|---|---:|---:|---:|
| Encoding | 0 | 0 | 66 |
| WOTS+C chains | 1..226 | 1..226 | 62 |
| WOTS_PK | 226 | 226..233 | 842 |
| Hypertree | 227..227+h | 233..233+h | 82 |

Thus `1 + 187 + 1 + 3(1 + 225 + 1) + 30 = 900` calls take
`900 + (3 − 1) + 3(7 − 1) = 920` slots. The raw ceiling is 1,365 slots
plus eight rows. The 10,688 rows after round processing have two uses.

| Rows | Work |
|---|---|
| 0..22080 | 920 permutations in core trace order |
| 22080..22269 | H_msg, then 17 groups of one leaf and ten parents, then FORS_ROOTS |
| 22269..22916 | Layer 0 semantic checks |
| 22916..23563 | Layer 1 semantic checks |
| 23563..24225 | Layer 2 semantic checks |
| 24225..32768 | 8,543 padding rows with no bus traffic |

The prover zero-fills the padding rows' main witness cells. The AIR leaves
these cells unconstrained. All lookup multiplicities and semantic selectors
are zero, `active = 0` disables local round checks, and `carry = 0` discards
the padding state even on the cyclic edge to row zero. The LogUp accumulator
recurrence still applies throughout padding.

Each layer uses `1 + 40·(15 + 1) + 1 + h` semantic rows for encoding, candidate
steps and tips, compression and parents. Skips and tips consume no slots.
Pin the cursor to 0 at H_msg, to 191, 429 and 667 at the encodings and to
919 on the last parent. Its last dispatch completes slot count 920 locally.

## Column contract

[KeccakAir](../crates/keccak-air/src/columns.rs) at the baseline has 3,584 main,
119 fixed, zero auxiliary, 1,652 next and 50 public words, 4,004 constraints
and degree five. Its fixed I/O and final public state describe a public batch.
The proposed combined AIR uses section-local offsets unless marked absolute.

* `MAIN_COLS = 3618`. On round rows retain `INPUT[0..1600]`, parity `1600..1920`,
  theta/rho/pi `1920..3520` and pre-iota lane zero `3520..3584`. Append 34 I/O
  words at `3584..3618`. Use all 34 at round zero and the first eight at the
  last round of a call. Fill unused witness cells with zero.
* `PREP_COLS = 90`. Keep active, round zero, round 23 and chained at offsets
  0 through 3. Replace FINAL at 4 with call-end on the last block's round 23.
  Keep 64 round-constant bits at `5..69`. Column 69 holds the slot index.
  Chained is set only at round zero of a continuation block.
* Fixed `70..79` are one-hot semantic operations in order H_msg, FORS leaf,
  FORS parent, FORS_ROOTS, encoding, candidate, tip, WOTS_PK and hypertree parent.
  Use `79..82` for one-hot layer flags including layer zero for FORS.
  Columns 82 and 83 give tree or chain number and height or step respectively.
  Columns 84 through 86 flag step zero, the last parent of each FORS tree
  and the last parent of each layer. Columns 87 and 88 hold the two bytes of the
  FORS tree offset at this height. Column 89 holds the suffix on semantic rows.
  Zero all inapplicable fields. Generate these 90 columns from the profile alone.
* `AUX_COLS = 9` over `Fp3`, eight grouped fractions then one accumulator.
  `NEXT_COLS` in order are absolute main indices `0..1600`, `3584..3618`,
  fixed offsets `0,1,3` shifted by 3,618 and absolute accumulator index 3,716.
  This gives 1,638 next openings and `3717 + 7 + 1638 = 5362` cubic OOD words.

Reuse the round columns on semantic rows. A prime denotes the next row.

| Main offsets | Semantic value |
|---|---|
| 0, 1..41 | Slot cursor and 40 key bytes |
| 41..211, 211..241 | FORS bit queue and 30 position bits |
| 241..261, 261..301 | Path index bits and 40-digit queue |
| 301, 302..322, 322 | Skip counter q, current node X in bytes, active step a |
| 323..579, 579..739 | 256 digest bits and 160 private input bits |
| 739..1379 | 640 public input bits on H_msg |
| 1379..2179 | Up to 40 ordered 20-byte compression inputs |
| 2179..2417 | Seven consecutive 34-word padded rate blocks |

Constrain digest and private bits to be boolean on semantic rows and public
bits on H_msg. Form bytes with bit zero least significant. Bind the key
register to the decoded key on H_msg and copy it through the last semantic row.
Gate transfers by current fixed flags. At step zero load X locally from private
bits. The last semantic row has no outgoing register transfers into padding.

## Keccak boundary and framing

Gate the [round identities](../crates/keccak-air/src/constraints.rs) through
the lane-zero chi check by active. Keep lane `x + 5y`, little-endian lanes,
the parity cubic, rho/pi wiring and iota constants. Let O denote the resulting
1,600 output bits. Gate the 50 transition equations by `active'` so the cyclic
edge from padding initializes slot zero and the last slot releases the registers.

For each 32-bit limb require `packLE(INPUT' XOR (carry · O)) = round0' · IO'`,
with bitwise `xor(x,y) = x + y − 2xy`, `carry = active − round23 + chained'`
and a literal zero RHS for limbs 34 through 49. This carries all 25 lanes
within a permutation and between chained blocks. Fresh calls reset to zero.
At call-end constrain eight I/O words to the first eight packed output limbs.
Drop the standalone claimed-output equations. Never pack a whole lane into Fp.

On each dispatched semantic call constrain its block words to the LE32 packing
of the specified byte string. Split at 136 bytes, append the suffix to the tail,
zero-fill and OR `0x80` into byte 135. A full tail requires a new block.
Suffix offsets in the final block are 120 for H_msg, 62 for leaves and chains,
82 for parents, 110 for FORS_ROOTS, 66 for encoding and 26 for WOTS_PK.
Use the first 32 digest bytes for H_msg and truncate every tweakable hash to 20.

## Semantic verifier

1. **Digest.** Hash `sig[0..20] || pk || 0x00 || 0x12 || "leanSPHINCS:160-v1" || msg`.
   Load `K·A = 17·10 = 170` bits of digest D in byte order, most significant bit first.
   Index `s_j` is the big-endian value of bits `10j..10j+10`. Skip the remaining
   six bits of byte 21. Use `tree_idx = BE32(D[22..26]) & 0x01ffffff` and
   `leaf_idx = D[26] & 31`. The 30-bit position is `(tree_idx << 5) | leaf_idx`.
   Store it low bit first. For heights `[5,5,20]` take the low h bits as leaf,
   the rest as tree. Shift the position right by h at each layer exit, filling
   with zeros. Otherwise hold it fixed. The top tree is zero.
2. **Tweak.** Every other input is `pk[0..20] || ADRSc || payload`. Construct
   all 22 address bytes as `u8(layer) || BE64(tree) || u8(type) || BE32(keypair)
   || BE32(word2) || BE32(word3)`. Use leaf for keypair except on hypertree
   parents, where it is zero. Form address bytes from the constrained bits and
   fixed fields, including leading zeros. Use zero for both unspecified words.
3. **FORS.** Opening j starts at `20 + 220j`. Hash its first 20 private bytes
   with type 3, words `(0, j·1024 + s_j)` at slot `1 + 11j`. Load the path
   register low bit first with zero-extended `s_j` and drop ten queue bits, otherwise
   copying it between leaves. Follow with ten type-3 parents at heights t from
   1 through 10, words `(t, j·2^(10−t) + (s_j >> t))`. The offset and shifted
   index occupy disjoint bits. Supply the last digest as root j. Hash the 17
   ordered roots under type 4 at layer zero to obtain the 20-byte FORS key.
4. **Paths.** For either kind of parent, take private sibling S in path order.
   For low path bit b use `X + b(S−X)` then `S + b(X−S)` bytewise. Shift the
   path register right once with zero fill and address the parent by the
   shifted index including any FORS offset. Require zero local index at the top.
   Transfer each leaf or nonterminal parent digest to the next parent as X.
5. **WOTS+C.** Layer signatures begin at 3,760, 4,664 and 5,568. Feed the FORS
   key or preceding layer root as X to type 7 with the next four raw counter
   bytes appended. Split its 20-byte result high nibble first into `V = 40`
   digits in `0..16`. Load the digit queue and require its sum to equal `T = 375`
   separately per layer. Shift one digit at each tip and hold during candidates.
6. **Chains.** Chain j loads the 20 bytes at layer start plus `4 + 20j` and
   sets `q = digit[0]` at step zero. For steps t from 0 through 14 require
   `a(a−1) = 0`, `a·q = 0` and `q' = q − (1−a)`. Require q zero on the tip.
   This forces exactly the first d steps to skip for digit d. When active,
   dispatch type 0 with words `(j,t)` and payload X. Set `X' = X + a(hash20−X)`.
   The tip supplies X unchanged for d = 15. With `W = 16`, exactly
   `40·15 − 375 = 225` slots fire in chain order. Hash all tips in order under
   type 1, transfer the result to X and load the path register from leaf.
7. **Hypertree.** Read h siblings starting at layer offset 804. Use type 2
   with words `(t, leaf >> t)` at heights 1 through h. Transfer the resulting
   root to the next encoding or enforce all 20 bytes equal `pk[20..40]` at
   the last parent. Every private field occurs once in this signature layout.

## LogUp contract

After committing main, draw `[gamma,beta]` in `Fp3` as in
[slh-air](../../crates/slh-air/src/logup.rs). For tuple `(tag,key,v...)` use
`D = gamma + beta·tag + beta²·key + Σ beta^(3+i)·v[i]`. Keep each component
affine by referencing the committed block words, bit packs and registers directly.
Use these 52 ports in order, with positive supplies and negative reads.

| Ports | Tag and key | Value and signed multiplicity |
|---|---|---|
| 0 | 1, fixed slot | 34 I/O words, +round zero |
| 1 | 2, fixed slot | first eight I/O words, +call-end |
| 2..9 | 1, cursor + block number | 34 semantic words, −1 per dispatched block |
| 9 | 2, cursor + 2·FORS_ROOTS + 6·WOTS_PK | eight digest LE32 packs, −1 per dispatched call |
| 10 | 3, j | first 20 digest bytes, +final FORS parent |
| 11 | 3, 17 + 40·l + j | X bytes, +tip |
| 12..52 | 3, base + i | compression node i, −1 for each used node |

Use `l = layer1 + 2·layer2` and `base = 17·WOTS_PK + 40·l` from fixed flags.
Unused ports have multiplicity zero. Dispatch is the sum of mandatory call
flags plus `candidate·a`. Blocks 1 and 2 use both compression flags, 3 through
6 only WOTS_PK. Advance the cursor by `dispatch + 2·FORS_ROOTS + 6·WOTS_PK`.
Balance 920 block pairs, 900 digest pairs and 137 node pairs. Individual byte
components inherit range from their producers without a separate range table.

Group consecutive ports by sevens, ending with three. For each group enforce
`fraction · Π D_i = Σ m_i Π_{j≠i} D_j`. Batch-invert in the witness and reject
a zero denominator. Anchor ACC at zero on H_msg and enforce `ACC' − ACC = Σ fraction`
cyclically on every row. Denominators have degree one and multiplicities at most
two. Both sides have degree at most eight. Gated absorb reaches six, local round
checks at most four. Set `MAX_DEGREE = 8` and test count and degree symbolically.

## Statement and recursion

Pack pk then msg independently as six big-endian 48-bit limbs and one 32-bit
tail each. Enforce all 14 equalities on H_msg. `PUBLIC_INPUTS_LEN = 14` versus
12 for SLH-DSA's two 32-byte strings. Bind scheme 2 through the program ID and
dedicated AIR domains, starting with `glaux.lean_sphincs.scheme2.l0.v1`.
Keep the tag outside the limbs. Pin the fixed root and key prefix per profile.

* For initial L0 tests use Poseidon2W12 and the Keccak parameters, blowup 8,
  72 queries without deduplication, grinding 0, arity 8 and final length 16.
  Opening widths and depths are `(3618,18) (90,18) (27,18) (21,18) (24,15)
  (24,12) (24,9) (12,7)` in proof order. Reassess parameters before deployment.
* L1a verifies four L0 children (56 words). L1b verifies M L1a children
  (56M words) in order. Specialize symbolic evaluation, replay both lookup
  challenges and route shifted fixed columns through `q.fixed` in `horner_next`.
  Handle zero grinding when verifying L0.
* Both 14 and 56 leave two words after full six-word blocks. Extend the public
  links and Horner check by exactly two words, then pad the transcript block at
  offset two. L2 replays L1b on the reconstructed pairs, binding the header
  hash via `public_inputs_hash` and the 12-word post-nonce state as public limbs.
  Scheme 2 is reserved in the bridge pending its own codec.
* Expect **8× fewer rows** than `slh-air` (262,144 to 32,768) for row-linear
  work. Main width rises from 216 to 3,618. Measure time, peak memory and
  recursion separately to establish any wall-clock speedup.

### L1a and L1b sizing

With `MAIN_COLS = 3618`, `NEXT_COLS.len() = 1638` and `ood_len = 5362`, the
[query loop](../../crates/recursion/src/program.rs#L281-L323) costs about
1,947 ALU operations per L0 query. Across 72 queries that is about 140,000
operations, averaging 70,000 per lane. The query loop alone exceeds
`2^16 = 65,536` per lane before accounting for `at_z`, `at_h` and over 4,000
constraints. The next power of two gives `L1a::PERIOD >= 131,072 = 2^17`.
Four children require `L1a::ROWS = 4 * L1a::PERIOD >= 524,288 = 2^19`.

Both L1a and L1b **must** derive `b = (S::ROWS * S::PARAMS.blowup).ilog2()`
from the child parameters and use `b` to set the `DRAW` limb widths.
L1a queries L0 over `2^15 · 8 = 2^18` points. L1b queries L1a over at least
`2^19 · 64 = 2^25` points with the [recursive parameters](../../crates/recursion/src/lib.rs#L44-L51).
Replace the [engine's 22-bit assertion](../../crates/recursion/src/engine.rs#L43)
and use `b` for the [schedule](../../crates/recursion/src/schedule.rs) bit
array, domain generator, transcript draw and index reconstruction. Match the
[witness](../../crates/recursion/src/witness.rs) draw width, masks and shifts.

The [LogUp range checks](../../crates/recursion/src/logup.rs#L26-L29) split
the low 32 bits into `13 + 9 + 10`. The first two limbs encode the index and
the third holds the remaining bits. At L1a, `b = 18` leaves 14 bits for
`c[172]`, which admits only 10. At L1b, `b >= 25` requires at least 12 bits
in `c[171]`, which admits only nine. Enforce exactly `b` index bits and
`32 − b` remainder bits, splitting any limb wider than the 13-bit range table.

At `2^19` L1a rows, arity 8 and `L1_PARAMS.final_len = 64` give
`2^19 / 64 = 2^13`, requiring **five FRI rounds** with arities `8, 8, 8, 8, 2`.
The [schedule](../../crates/recursion/src/schedule.rs#L193) and both
[witness shape checks](../../crates/recursion/src/witness.rs#L17-L24) assume
four. Choose one of two changes for L1b verification.

1. Keep 64 coefficients and derive the round count from the child's
   [FRI folds](../../crates/stark-core/src/fri.rs#L10-L25) throughout recursion.
   Schedule the fifth root, challenge and opening. Validate the derived count
   for the proof and each query.
2. Raise `final_len` only for L1a to `2^19 / 8^4 = 128`. Keep four radix-eight
   rounds and absorb and evaluate the longer final polynomial in L1b.

Both options fit `L1b::PERIOD = 8,192` at this size. With
[30 L1a queries](../../crates/recursion/src/slh/mod.rs#L8-L11), opening checks
use 250 or 236 rows per query respectively, leaving 692 or 1,112 rows for
the transcript and other steps. L1b keeps its own proof parameters, so the
[L2 layout](../../crates/wrap/src/schedule.rs#L24-L34) still fits the budget
of 256 slots per query, peaking at [234 for `M = 32`](../../crates/wrap/src/slh.rs#L134-L136).
Check both compiled lanes and the full schedule at each level. If L1a grows,
recompute the bit widths, folds and budgets. Regenerate all keys once the
parameters are fixed.

## Upstream change checklist

- [ ] For a suffix-only [issue #118](https://github.com/ethereum/lean-sphincs/issues/118)
  switch, change only the `DomainPad` byte from Keccak-256 (`0x01`) to
  SHAKE256 (`0x1F`). Rate, final bit, rounds, block counts, columns and degree stay
  fixed. No extra rows or selectors are needed. Refresh vectors, fixed root,
  VK digests and dependent keys. Reject cross-profile proofs.
- [ ] For K or A changes recompute digest slices, openings, global offsets,
  root ports and compression length. For V, W or T revisit encoding, digit
  ranges, candidate rows, tips, `V(W−1)−T` and WOTS_PK blocks.
- [ ] For LAYERS changes recompute index masks, shifts, paths and layer starts.
  After any parameter change rederive signature length, schedule, column and
  degree budgets, openings and recursion pins. Recheck the power-of-two bound.
- [ ] Compare every dispatched block and state against `verify_with_trace`.
  Replay the 10 valid and 27 invalid fixtures. Test altered public limbs,
  suffixes, chain flags, sibling order, bypasses, missing tips and final roots
  directly against constraints, including malformed traces rejected by core.
