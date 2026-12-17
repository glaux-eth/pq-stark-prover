# pq-stark-prover v0.4.0 · Goldilocks⁴ and K384

**Proposed profile.** Target at least 128 classical Johnson bits per padded batch.
Use `Fp4 = Goldilocks^4` for challenges and openings throughout L0 → L1a → L1b → L2.
Keep Goldilocks traces and 48-byte commitments. The proposed schedules clear
the soundness target but exceed the transaction budget in the examples below.

## Why the challenge field must grow

[Fp3](../crates/pq-field/src/fp3.rs) uses `u³ = 2` over the Goldilocks prime
`p = 2^64 - 2^32 + 1`. Its order is nearly `2^192`. At 128 signatures the
current three-layer profile gives 101.03 bits and the four-layer SLH profile
gives 101.424695 bits. These are bounds at the configured query counts.

The [estimator](../crates/stark-core/src/security.rs) uses BCIKS20 Theorem 1.5
with list parameter 4. Write `S = p^e` for extension order, `n` for trace rows,
`B` for blowup and `K = max(constraints, OOD openings)`. Each layer contributes
the following error under the finite Johnson bound.

```text
gap      = 4.5^7 n² B^3.5 / S
prox     = (K + 1) gap / 3
before   = composition + prox + DEEP + FRI
error    = before + 2^(-g) (9 / (8 sqrt(B)))^q
```

Only the last term benefits from queries `q` or grinding bits `g`. At L2,
`n = 32768`, `B = 512`, `K = 120`. With cubic challenges the FRI term alone
costs about `2^-117.90` (including `gap / 6`), and `before ≈ 2^-109.97`.
Even unlimited queries cannot certify 128 or 160 bits here. Substituting
`S = 2^192` as in `GF(2^192)` leaves essentially the same loss at this geometry.
A binary field would require a different evaluation domain.

With `S = p^4 ≈ 2^256`, the L2 non-query ceiling rises to 173.97 bits.
[Security reduction §3.2](security-reduction.md) gives the following
**three-layer** reference results for 32 children of four signatures each.
Every schedule entry is `(B, q, g)`. Bits are `-log2` of the summed error.

| Reference | L0 | L1 | L2 | Johnson bits |
| --- | --- | --- | --- | ---: |
| Fp3 | (16,46,23) | (64,28,24) | (512,17,29) | 101.03 |
| Fp4 A | (16,61,24) | (64,38,24) | (512,24,29) | 129.84 |
| Fp4 B | (16,61,24) | (256,28,24) | (512,24,29) | 129.74 |

## Field and encoding contract

Add `Fp4([Fp; 4])` to [pq-field](../crates/pq-field/src/lib.rs) in coefficient
order `a + b u + c u² + d u³`, with `u⁴ = W = 7`. Reuse `Fp2` via `v = u²`,
`v² = 7`. The following Python checks establish the required nonsquare.

```python
p = 2**64 - 2**32 + 1
i = pow(7, (p - 1) // 4, p)
assert p % 4 == 1 and i == 2**48
assert i*i % p == pow(7, (p - 1) // 2, p) == p - 1
```

Thus `v² - 7` is irreducible. The norm of `v` to the base field is `-7`,
a nonsquare since `-1` is square. A square in `Fp2` would have square norm.
Hence `u² - v` is irreducible over `Fp2`, proving degree four for `u⁴ - 7`.

Add, subtract, negate and scale coefficientwise. Embed `a` as `(a,0,0,0)`.
Write `x = A + u B` with `A = a + c v`, `B = b + d v`, and `y = C + u D`.
In `Fp2` compute `v(r + s v) = 7s + r v`.

```text
P = AC, Q = BD
xy     = (P + v Q) + u ((A + B)(C + D) - P - Q)
x²     = (A² + v B²) + u (2AB)
N      = A² - v B² = r + s v
N⁻¹    = (r - s v) / (r² - 7s²)
x⁻¹    = (A - u B) N⁻¹
x^p    = (a, i b, -c, -i d)
x^(p²) = (a, -b, c, -d)
```

Inversion uses one base inversion and returns `None` on zero. Reduce products
before adding in Rust because two full limb products can overflow `u128`.
Frobenius follows from `u^p = i u`. Four applications give the identity.

**One Fp4 element fits exactly in one EVM word.** Encode four canonical
big-endian 64-bit limbs in order, with no gaps. In pure Solidity the packed
`uint256` is `(a << 192) | (b << 128) | (c << 64) | d` after widening.
A single calldata load reads an element and the next starts 32 bytes later.
Check length and reject limbs ≥ `p`. Unpack, reduce per limb and repack
to prevent whole-word carries from changing adjacent coefficients.

## Commitments and transcript

[K384](../crates/pq-hash/src/k384.rs) concatenates Keccak-256 of
`0x80 || tag || message` with the first 16 bytes of Keccak-256 of
`0x81 || tag || message`. Preserve leaf and internal tags 1 and 2.
**No Merkle digest widening is required.** The 384-bit output occupies
48 B, exceeding the 40 B floor for 160-bit classical birthday resistance.
Ideal independent branches give 192 classical collision bits versus 128
for 32 B. The ideal quantum collision estimate for K384 is 128 bits.

Keep Poseidon2-W12 commitments through L1b. L0 and L1a use its transcript,
L1b uses K384 with those commitments, and L2 uses K384 throughout.
Version the protocol domain, verification keys and program ID together.
Reserve new typed tags for quartic scalar and slice absorption in both
transcripts and a separate quartic squeeze tag in Poseidon2-W12. Take its
first four output lanes. K384 must perform four successive `squeeze_fp`
calls with the existing rejection of noncanonical limbs.

For out-of-domain (OOD) points require `d != 0`, excluding the quadratic
subfield and leaving `p^4 - p^3` choices. Replay the entire draw on rejection.
Static child circuits accept first-try OOD and query draws only. Preserve
that restriction or constrain every retry. Absorb final coefficients before
grinding and the eight-byte nonce before drawing queries.

## Four-layer SLH budget

[SLH batches](slh-recursion.md) repeat the last pair to `N = 4M` slots for
`M = 4, 16, 32`. At full capacity the current AIRs have maximum degree eight
and use radix-eight FRI with a shorter last fold where required.

| Layer | Work per proof | Proofs | Rows | Constraints / OOD | Final coefficients | Current (B,q,g) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| L0 | One SLH signature | 128 | 262,144 | 282 / 400 | 128 | (16,48,24) |
| L1a | Four L0 proofs | 32 | 65,536 | 247 / 277 | 64 | (64,30,24) |
| L1b | M L1a proofs | 1 | 262,144 | 247 / 276 | 64 | (64,28,24) |
| L2 | L1b openings and folds | 1 | 32,768 | 114 / 120 | 64 | (512,17,29) |

The native and Solidity verifiers replay L1b and check its OOD identity.
Bind the header hash followed by the full post-nonce L1b state in L2.
Keep `stateToFp12` as twelve big-endian 32-bit chunks lifted to base elements.

Add `ChallengeField::Quartic` and replace hardcoded cubic denominators in both
union functions. [slh_union_bits](../crates/recursion/src/slh/mod.rs) includes
cleared denominators, lookup poles and public Horner checks.

```text
total  = 4M error(L0) + M error(L1a) + error(L1b) + error(L2) + lookup
lookup = (4M × 276 × 262144 + 4M × (48 × 16384 + 48) + M × (48 × 8192 + 48)) / S
```

These **Fp4 projections** use the estimator above at `M = 32`, holding
the current rows, degrees, openings and lookup numerator fixed. Recount
them after widening the memory tuples, trace columns and fold constraints.

| Target | L0 | L1a | L1b | L2 | Johnson bits |
| --- | --- | --- | --- | --- | ---: |
| Width change only | (16,48,24) | (64,30,24) | (64,28,24) | (512,17,29) | 101.43 |
| 128 | (16,63,24) | (64,40,24) | (64,38,24) | (512,24,29) | 130.16 |
| 128, deeper trees | (16,63,24) | (64,40,24) | (256,28,24) | (512,24,29) | 130.04 |
| 128, more grinding | (16,63,24) | (64,40,24) | (256,28,24) | (512,23,31) | 129.41 |
| 160, exploratory | (16,80,24) | (64,51,24) | (64,49,24) | (512,31,29) | 161.13 |

L1a and L1b currently use 11,316 of 16,384 and 6,692 of 8,192 rows per
child respectively. Rebuild both schedules. At L2, 38 windows of 256
slots exceed the 8,192 available. With 28 windows, raising L1b blowup
from 64 to 256 adds two levels to eight trees, taking 234 slots to 250.
At six limbs per padded absorption, the two 21-limb leaves grow to 28
and four 24-limb leaves grow to 32. That adds six slots, reaching exactly
256 before any additional arithmetic. [The schedule](../crates/wrap/src/schedule.rs)
must handle quartic values crossing rate boundaries and recheck all folds.

## Proof size and transaction limits

Only the bridge, L1b context and L2 proof travel on chain. Under the
[current layout](wire-format-v2.md) each extension value grows from 24 B
to 32 B. The context becomes `336 + 340 × 32 + 8 = 11,224 B` (was 8,504).
The outer prefix becomes `240 + 184 × 32 + 8 = 6,136 B` (was 4,664).
Keep the zero fourth context root for 16 slots and reject trailing bytes.

For `q` distinct L2 draws let `f` count distinct FRI leaves summed over the
three trees after mapping and `s` count all transmitted sibling digests.
Main leaves stay 552 B. Quotient leaves grow from 168 to 224 B and FRI
leaves from 192 to 256 B. For unchanged column counts the exact sizing is

```text
wire4 = 17360 + (552 + 224) q + 256 f + 48 s
delta = 8 (524 + 7 q + 8 f)                  at identical positions
tx    = 536 + 32 ceil((bridge + wire4) / 32)
room  = 131072 - tx
```

The [Type 2 fixture](evidence-v3.md) adds 420 ABI and 116 envelope bytes.
Apply [Geth's 128 KiB pool limit](https://github.com/ethereum/go-ethereum/blob/master/core/txpool/legacypool/legacypool.go)
to the entire transaction for devp2p propagation. This leaves 130,528 B
for the payload. Re-encode if the envelope changes.

Replay [n128.bin](../vectors/slh/n128.bin) with its 8,672 B bridge and continue
the cubic transcript's distinct draws for larger examples. Here `f = 3q`.
Only the first row is measured. A new transcript can change path sharing.

| Encoding | q | s | Wire B | Transaction B | Room B |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fp3 fixture | 17 | 1,315 | 98,320 | 107,544 | 23,528 |
| Fp4 | 17 | 1,315 | 106,728 | 115,960 | 15,112 |
| Fp4 | 23 | 1,736 | 136,200 | 145,432 | −14,360 |
| Fp4 | 24 | 1,811 | 141,344 | 150,552 | −19,480 |
| Fp4 | 31 | 2,266 | 173,992 | 183,224 | −52,152 |

**Zero-DKG STARK Quorum.** Actual headroom requires a quorum encoder and
fixture, both absent here. With this envelope and proof geometry the public
data budget `130528 - wire4` is 23,800 B at 17 draws and −10,816 B at 24.
As a proxy, a two-key SLH record plus header costs `352 + 33 + 64 = 449 B`.
After padding, transaction headroom is 23,336 B and −11,288 B respectively.

## EVM acceptance and scheme compatibility

Keep Solidity 0.8.28, 10,000 optimizer runs, `via_ir = false` and metadata
disabled. [EIP-170](https://eips.ethereum.org/EIPS/eip-170) allows 24,576 B
per deployed runtime. The [measured](evidence-v3.md) verifier, wrap evaluator
and recursion evaluator occupy 24,153, 24,173 and 21,416 B, leaving only
423, 403 and 3,160 B respectively. Regenerate evaluator code hashes and
retain per-call checks. Measure quartic runtime deltas on Prague and Osaka.

At 128 signatures verification has `3,500,000 - 3,110,856 = 389,144` gas free.
Submission has 59,971 gas free under five million, but only 51,971 under
`128 × 39,000`. At 17 draws the extra 8,408 bytes alone cost 134,528 gas
if all nonzero at standard pricing. Measure execution and calldata together
and apply the [EIP-7623 floor](https://eips.ethereum.org/EIPS/eip-7623).

Keep the signature scheme independent of the proof profile. Preserve the
header ABI and bind each scheme to its own statement, verifier and aggregator.

- `SCHEME_ID = 1` keeps Pure SLH-DSA-SHA2-128s, 32-byte keys and 7,856-byte signatures.
- `SCHEME_ID = 2` remains reserved for leanSPHINCS-160. Specify the AIR and
  bridge for 20-byte seeds and roots before enabling it.
- Future SLH-DSA-SHA2-192s needs a new ID, 48-byte keys, 16,224-byte signatures
  and a dedicated SHA-256/SHA-512 AIR. Recompute the entire budget.

## Milestones and open questions

1. Cross-check Rust and Solidity against polynomial multiplication, inversion,
   Frobenius, maximal limbs, invalid encodings and transcript rejection vectors.
2. Generate all three capacities. Recompute degrees, lookup errors and union
   bounds. Reject mixed profiles and mutated headers, roots, nonces and folds.
3. Reduce proof size and benchmark both uses. Each L2 query adds 4.33 bits
   to the query term. Raising grinding from 29 to 31 quadruples expected
   nonce work. The current cap is 32. Gate release on measured size and gas.
4. Keep 160 bits exploratory. Poseidon2-W12 targets 128 bits with its current
   rounds. [Section 2.4](security-reduction.md) leaves tight round-by-round
   constants, grinding and recursive QROM composition open. Quadratic loss
   suggests roughly 65 quantum query bits for 130 classical bits under
   heuristic assumptions. No end-to-end quantum guarantee follows.
