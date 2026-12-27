# Quartic Goldilocks (`Fp4`) and K384 Profile Specification

**Profile and design projections.** Target at least 128 classical Johnson bits per padded batch.
Use `Fp4 = Goldilocks^4` for challenges and openings throughout L0 → L1a → L1b → L2.
Keep Goldilocks traces and 48-byte commitments. The 128-bit candidates clear
the projected soundness target. They require a new L2 schedule and exceed
the transaction budget in the examples below.

## v0.6.0 Rust integration

The default `Air`, `Proof<H>`, `prove` and `verify` APIs retain cubic challenges.
For a quartic AIR, implement `Air<Fp4>`, preprocess with
`PreprocessedCommit::<H>::new_ext::<A, Fp4>` and use `prove_ext` and
`verify_ext` with `Proof<H, Fp4>`. The quartic transcript domains are
`glaux.stark.v2.fp4` and `glaux.quorum.stark.zk.v1.fp4`.
The blinded protocol uses `Layer::params_ext::<Fp4>()`,
`prove_blinded_ext` and `verify_blinded_ext`. See the [quartic quorum wire format](../quorum/docs/fp4-wire.md)
for the recursive AIRs, profile selection, sizes and transaction limits.

At 128 slots, [the transparent estimator](../crates/stark-core/src/security.rs)
and [the blinded estimator](../quorum/crates/quorum-air/src/security.rs)
give the following finite Johnson projections. Each row includes its proof
multiplicity. Both unions include lookup errors.

| Layer | (B, q, g) | Proofs | Transparent bits | Blinded bits |
| --- | --- | ---: | ---: | ---: |
| L0 | (16, 80, 24) | 128 | 163.4059 | 162.9568 |
| L1a | (64, 51, 24) | 32 | 163.3336 | 163.0469 |
| L1b | (64, 49, 24) | 1 | 162.6736 | 162.3984 |
| L2 Squeeze | (2048, 26, 32) | 1 | 166.7312 | 166.8211 |
| **Union** | | | **161.4752** | **161.1574** |

`v060_union_bits()` uses the standalone reference geometry with a projected
L2 cap of 132 batched terms. The original 120 terms give 166.8572 L2 bits.
`budget_fp4::<32>()` uses the quartic AIRs (119 L2 openings, 123 constraints),
rate `(n+r)/(nB)` and the extra masking error `gap/3 + list²/(P⁴−1)`.
The earlier 160.9599-bit projection used the cubic recursive dimensions.
The projections exclude hash security and reduction losses.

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

[pq-field](../crates/pq-field/src/lib.rs) exposes `Fp4([Fp; 4])` in coefficient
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
When decoding, check the length and reject any limb ≥ `p` without reducing it.
For arithmetic, unpack the limbs, reduce each result modulo `p` and repack
to prevent carries from changing adjacent coefficients.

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

The v0.6.0 workspace uses these tags for quartic operations.

| Operation | Poseidon2-W12 capacity tag | K384 tag |
|---|---:|---:|
| `absorb_fp4` | 13 | `0x0d` |
| `absorb_fp4_slice` | 14 | `0x0e` |
| `squeeze_fp4` | 15 | `0x0f` |

Absorb coefficients in basis order, using field elements for Poseidon2
and packed EVM words for K384. A slice takes one transition even when empty.
Poseidon2 returns the first four lanes and retains all six chaining lanes.
K384 first replaces the state with `K384(0x0f, state)`, then performs four
successive `squeeze_fp` calls under `0x05`, retrying each noncanonical limb.

> **Warning (v0.5.0 benchmark incompatibility):** The standalone `fp4/` crate
> and `quorum/examples/fp4-bench/GoldilocksExt4.sol` (`k384SqueezeFp4`,
> `k384SqueezeOod`, `k384SqueezeOodFirstTry`) omit the leading `0x0f` transition
> and start directly with four `0x05` draws. Do not copy those functions
> verbatim into a v0.6.0 prover or verifier: a one-sided omission rejects honest
> proofs, and omitting `0x0f` on both sides collapses the first three limbs onto
> a cubic `squeeze_fp3` challenge drawn from the same state.

Test vector for the v0.6.0 `0x0f` transition (from
[`crates/pq-hash/src/k384.rs`](../crates/pq-hash/src/k384.rs)):

```text
state_in:  d75717e4dc80edf89198cb1fa5a2065aac2517cf6b69106d63562d89126a41d0aa568e2452c92bf70c9161a36e750ad2
limbs:     [0x290b0dd859b1e61f, 0x3e7dab8e8d9e4e9e, 0xba2143250fb277a9, 0x8683442af2a2a689]
state_out: 8683442af2a2a6893f27afcef02d340bf8bcd3c89d989c8b907098cc2a69ffbac20298c6a079428976f5ac64f6164377
```

For reference, the v0.5.0 four-draw benchmark without `0x0f` produces
`[0x5f157be3b9ba537f, 0x6c4cdc3ad09e2a5d, 0x9c607b20f6432be8, 0x3fdfc33afd4aa2b9]`
and post-state `3fdfc33afd4aa2b91c3575a68a9f6ffa5fd19de572b40da751d3029a093df4fdbc1a4ce790528a735a0e19f256711848`
from the same `state_in`.

For out-of-domain (OOD) points require `d != 0`. This excludes the entire
three-dimensional hyperplane `{d = 0}`, which contains the quadratic subfield
`Fp2 = {b = d = 0}`. The [estimator](../crates/stark-core/src/security.rs)
therefore counts `p^4 - p^3` choices. On a `d = 0` rejection, replay the entire
`squeeze_fp4` draw—repeating the leading `0x0f` transition followed by four
`0x05` limb draws (matching a loop over `squeeze_fp4`). By contrast, a
noncanonical limb (`>= p`) within a draw retries only `0x05` for that limb
without repeating `0x0f`.
Static child circuits require the OOD point to pass on the first try unless
they constrain every retry. For valid inputs, K384's `squeeze_bits` and
`draw_query_index` draw once without rejection. Absorb final coefficients
before grinding and the eight-byte nonce before drawing queries.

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

Both union functions use the challenge field of the corresponding lookup
layer. For `ChallengeField::Quartic`, the denominator is `S = p^4`.
[slh_union_bits](../crates/recursion/src/slh/mod.rs) includes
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
| Field change only | (16,48,24) | (64,30,24) | (64,28,24) | (512,17,29) | 101.430301 |
| 128, 38 L1b queries | (16,63,24) | (256,30,24) | (64,38,24) | (512,24,29) | 130.423028 |
| 128, deeper L1b trees | (16,63,24) | (256,30,24) | (256,28,24) | (512,24,29) | 130.276821 |
| 128, more grinding | (16,63,24) | (256,30,24) | (256,28,24) | (512,23,31) | 129.559585 |
| 160, exploratory | (16,80,24) | (64,51,24) | (64,49,24) | (512,31,29) | 161.130546 |

### Recursive rows per child

The [recursive schedule](../crates/recursion/src/schedule.rs) currently uses
11,316 of 16,384 rows in L1a and 6,692 of 8,192 in L1b. At the same trace
widths, the 128-bit candidates use 15,216 rows in L1a for 63 L0 queries.

In L1b each [L1a tree](../crates/recursion/src/slh/mod.rs#L12) costs
`floor(leaf limbs / 6) + depth + 1` Poseidon2 rows per query. At blowup 64,
the auxiliary and quotient leaves grow from 21 to 28 limbs and the first
three FRI leaves from 24 to 32. Each costs one extra row. The last FRI
leaf grows from 6 to 8 limbs at no extra cost. This raises the total from
211 to 216 rows. **40 queries overflow the 8,192-row period** even before
transcript work (`40 × 216 = 8,640`). The full count is 9,098 rows in Fp4
and 8,842 even with the cubic layout.

All three 128-bit candidates use **L1a = (256,30,24)**. Two more levels on
each of eight trees bring the cost to `216 + 2 × 8 = 232` rows per query.
The 294 rows through the nonce include `floor(277 × 4 / 6) + 2 = 186` for
OOD and `floor(64 × 4 / 6) + 2 = 44` for the final polynomial.
With 60 draw rows and a 64-row range-check tail, L1b uses
**`294 + 60 + 30 × 232 + 64 = 7,378` rows per child**, leaving 814.

L1b must extend L1a query indices **from 22 to 24 bits** because
`65,536 × 256 = 2^24`. L0 indices remain 22 bits.
Parameterize the [engine assertion](../crates/recursion/src/engine.rs#L43)
`S::ROWS * S::PARAMS.blowup == 1 << 22`, the bit array,
[domain size](../crates/recursion/src/schedule.rs#L244),
[draw width](../crates/recursion/src/schedule.rs#L396),
[index decomposition](../crates/recursion/src/schedule.rs#L430)
and [witness masks](../crates/recursion/src/witness.rs#L182).

### L2 query windows

The [WrapAir schedule](../crates/wrap/src/schedule.rs) has 8,192 slots.
The 38-query L1b profile needs `38 × 256 = 9,728` and cannot fit. For the
28-query profiles, raising L1b blowup from 64 to 256 adds two levels to
eight trees, taking each window from 234 to 250 slots. Two 21-limb leaves
grow to 28 limbs and four 24-limb leaves to 32. At six limbs per padded
absorption, hashing alone now uses **256 / 256 slots** at unchanged widths.

Doubling the [L1b period](../crates/recursion/src/lib.rs#L44) from 8,192
to 16,384 would quadruple the `n_1b²` factor in the proximity error. One
extra level on the seven non-fixed trees alone would require at least
`256 + 7 = 263` slots.

Even at the current period, directly widening the four extension registers
in each of the [two arithmetic lanes](../crates/recursion/src/witness.rs#L236)
raises `RecSlhAggAir` from `MAIN_WIDTH = 177` to 185. Its main leaf needs
one more absorption, taking the window to **257 slots**. Both 28-query
profiles therefore require a change to the `WrapAir` packing, schedule or
window size. Recheck folds and quartic values that cross six-limb blocks.

The same widening in L1a adds one main-leaf row per query and seven OOD
rows in L1b (277 to 287 openings). With all other columns fixed, L1b still
fits at `7,378 + 30 + 7 = 7,415` rows per child.

## Proof size and transaction limits

Only the bridge, L1b context and L2 proof travel on chain. The following
baseline holds trace widths and OOD counts fixed. Under the
[current layout](wire-format-v2.md) each extension value grows from 24 B
to 32 B. The context becomes `336 + 340 × 32 + 8 = 11,224 B` (was 8,504).
The outer prefix becomes `240 + 184 × 32 + 8 = 6,136 B` (was 4,664).
Keep the zero fourth context root for 16 slots and reject trailing bytes.

For `q` distinct L2 draws let `f` count distinct FRI leaves summed over the
three trees after mapping and `s` count all transmitted sibling digests.
At fixed widths main leaves stay at 552 B. Quotient leaves grow from 168 to
224 B and FRI leaves from 192 to 256 B. Compute the baseline sizes in bytes.

```text
wire4 = 17360 + (552 + 224) q + 256 f + 48 s
delta = 8 (524 + 7 q + 8 f)                  at identical positions
tx    = 536 + 32 ceil((bridge + wire4) / 32)
room  = 131072 - tx
```

**Direct register widening increases `wire4`.** The six extension registers
in [WrapAir](../crates/wrap/src/lib.rs#L32) grow from 18 to 24 columns.
This raises `WIDTH` from 69 to 75 and the main leaf from 552 B to 600 B.
Keeping the same shifted registers raises the shifted count from 44 to 50
and [OOD openings](../crates/stark-core/src/lib.rs#L88) from 120 to
`75 + 50 + 7 = 132`. L1b adds eight current columns and two shifted
accumulator columns, raising its OOD count from 276 to 286. At identical
positions these changes add `48 q + 32 (12 + 10) = 48 q + 704` bytes to
the baseline below. Recompute sizes after rescheduling.

The [Type 2 fixture](evidence-v3.md) adds 420 ABI and 116 envelope bytes.
Apply [Geth's 128 KiB pool limit](https://github.com/ethereum/go-ethereum/blob/master/core/txpool/legacypool/legacypool.go)
to the entire transaction for devp2p propagation. This leaves 130,528 B
for the payload. Re-encode if the envelope changes.

Replay [n128.bin](../vectors/slh/n128.bin) with its 8,672 B bridge and continue
the cubic transcript's distinct draws for larger examples. Here `f = 3q`.
Only the first row is measured. Fp4 rows use the fixed-width baseline.
A new transcript can change path sharing.

| Encoding | q | s | Wire B | Transaction B | Room B |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fp3 fixture | 17 | 1,315 | 98,320 | 107,544 | 23,528 |
| Fp4 | 17 | 1,315 | 106,728 | 115,960 | 15,112 |
| Fp4 | 23 | 1,736 | 136,200 | 145,432 | −14,360 |
| Fp4 | 24 | 1,811 | 141,344 | 150,552 | −19,480 |
| Fp4 | 31 | 2,266 | 173,992 | 183,224 | −52,152 |

**Zero-DKG STARK Quorum.** The committed [quorum encoder and fixture](../quorum/README.md#offline-reproduction)
use `Fp3`. In `v0.5.1`, the blinded `Fp3` quorum fixture uses `103,993 B` wire (`104,388 B` execute
calldata, `104,504 B` signed RLP) and up to `123,289 B` wire / `123,684 B` calldata with zero sibling
sharing, leaving ~`7.4 KB` of headroom under `131,072 B`. The v0.6.0 blinded `Fp4` encoder
([quartic quorum wire](../quorum/docs/fp4-wire.md)) bounds the execute wire at `180,305 B`
(`180,824 B` Controller, `180,984 B` Safe signed transaction). That exceeds `131,072 B`, so it
must cut proof size before it can fit below 128 KiB. No measured production `Fp4` fixture is committed.

## Quartic quorum Solidity implementation

The quorum build uses solc 0.8.30, 10,000 optimizer runs, no IR pipeline
and no CBOR metadata. The Prague and Osaka runtime artifacts are identical.
All six helpers are pure. The 6,559-byte verifier pins each helper by
runtime Keccak-256 both during construction and before dispatch. Its own
hash depends on the six immutable addresses. The table follows constructor
order. See the [wire and build instructions](../quorum/docs/fp4-wire.md#solidity-verifier).

| Constructor argument | Helper | Runtime B | Keccak-256 of runtime |
| --- | --- | ---: | --- |
| 1 | QuorumFp4TranscriptAndFri | 15,031 | `0x0aa5bce1b93205faf1e0c28e8fd7305916b2931b451769a46f329e10eb2793bc` |
| 2 | QuorumFp4WrapBinding | 10,396 | `0xde0244f09769679a8922a7d6b738e8c6bded4c33e018756966ddcce860416f03` |
| 3 | QuorumFp4WrapAirEval | 9,830 | `0x83dd42f7acc13bed99a1233618bae492a48da923a2019b25bba80f2490308c06` |
| 4 | QuorumFp4RecAirEval | 15,108 | `0x8eed1838aba79520edb9233fa451df1a10d9c063548fb6bf6606ef383865cd6e` |
| 5 | QuorumFp4FoldEval | 4,786 | `0xe411046ea2638954ca2e6b11f71886d054ebe44e7398ba7757bab2854a380911` |
| 6 | QuorumFp4WindowEval | 22,464 | `0x8f5a11fb7a78fe5706204200ce3715ebc59c7057d70f068ae912c451f0599024` |

The seven internal libraries each emit a 31-byte stub. The Solidity
programs check the L1b composition in two parts and the wrap composition
in one part. They use 307 and 119 packed OOD elements respectively.
The transcript derives the wrap inputs from the post-grind L1b state,
preserving that state while drawing the 49 L1b queries. The outer key
prefix absorbs the 32-byte public inputs hash before the 12 state words.

The table below preserves the Pass 2 and Pass 3 (`v0.6.0`) per-helper baselines on the
[112,769-byte C16 test wire](../quorum/docs/fp4-wire.md#isolated-gas), followed by the
`v1.2.0` `QuorumFp4WindowEval` totals (`22,464 B`, `2,112 B` EIP-170 headroom,
Prague == Osaka). The test key uses `glaux.test.fp4.wrap`, blowup 2 and zero
L2 grinding. It pins the 15,031-byte test transcript helper to
`0x835bf36bca0871802a18432033f320ac921928cda765a06a6b89cf8996538de6`.
The other five helpers use the production hashes above.

| C16 test domain | Pass 2 Prague | Pass 3 Prague | Pass 3 Osaka |
| --- | ---: | ---: | ---: |
| TranscriptAndFri | 2,840,891 | 2,840,891 | 2,840,891 |
| RecAirEval | 1,540,860 | 1,540,860 | 1,540,860 |
| FoldEval | 141,823 | 141,823 | 141,823 |
| WindowEval | — | 7,156,138 | 7,156,138 |
| WrapBinding | 10,977,683 | 1,217,965 | 1,217,965 |
| WrapAirEval | 878,528 | 878,528 | 878,528 |
| Verifier overhead | 95,961 | 151,060 | 151,060 |
| **`verifyQuorumProof`** | **16,475,746** | **13,927,265** | **13,927,265** |
| Intrinsic gas including calldata | 1,815,936 | 1,815,936 | 1,815,936 |
| **Estimated direct transaction** | **18,291,682** | **15,743,201** | **15,743,201** |
| **Margin under 16,777,216** | **−1,514,466** | **1,034,015** | **1,034,015** |

The fixture verifier exposes `keccak256("glaux.test.fp4.wrap")` as
its program ID while replaying the committed Fp4 statement. Pass 3 pins
`WindowEval` as the sixth constructor argument. It runs before
`WrapBinding` and passes its result through the verifier. Their combined
cost is **8,374,103 gas**, down 2,603,580 from Pass 2. Including the
extra dispatch and ABI copies, execution drops by 2,548,481 gas.

After the [`v1.2.0` `QuorumFp4WindowEval` rewrite](../quorum/docs/fp4-v120-gas-cut.md)
(cold `--isolate`, Prague == Osaka), total `verifyQuorumProof` execution drops to
**13,561,234 gas** (`−323,611` vs `v1.1.0`'s `13,884,845`; `−366,031` vs Pass 3's
`13,927,265`). With the same `1,815,936` intrinsic charge, the estimated direct
EIP-7623 transaction drops to **15,377,170 gas**, leaving **1,400,046 gas** under
Osaka's `16,777,216` EIP-7825 cap. Production-key gas remains unmeasured for this
6-helper profile. The estimate excludes controller and adapter calls.

The existing controller and ERC-8569 adapter construct cubic statement
hashes and cannot accept this domain through a verifier swap alone.

## EVM acceptance and scheme compatibility

For the root verifier, keep Solidity 0.8.28, 10,000 optimizer runs, `via_ir = false` and metadata
disabled. [EIP-170](https://eips.ethereum.org/EIPS/eip-170) allows 24,576 B
per deployed runtime. The [measured](evidence-v3.md) verifier, wrap evaluator
and recursion evaluator occupy 24,153, 24,173 and 21,416 B, leaving only
423, 403 and 3,160 B respectively. Regenerate evaluator code hashes and
retain per-call checks. Measure quartic runtime deltas on Prague and Osaka.

At 128 signatures verification has `3,500,000 - 3,110,856 = 389,144` gas free.
On [n128.bin](evidence-v3.md#isolated-gas), `submitBatch` uses 4,940,029 gas.
That leaves 59,971 under 5,000,000 and 51,971 under `128 × 39,000 = 4,992,000`.
**The calldata increase alone exceeds both release gates at `q = 17`**
if the extra 8,408 B are nonzero. Holding execution and other bytes fixed,
the standard total rises by 134,528 to 5,074,557 gas. The
[EIP-7623 floor](https://eips.ethereum.org/EIPS/eip-7623) rises separately
by 336,320 from 4,290,160 to 4,626,480 gas. Charge the higher total.

At `q = 24` the baseline transaction has `150,552 - 116 = 150,436` calldata
bytes. Even pricing every byte as nonzero and holding execution at 3,211,365
gas gives `max(5,639,341, 6,038,440) = 6,038,440` gas, comfortably within
the [EIP-7825 cap](https://eips.ethereum.org/EIPS/eip-7825) of 16,777,216.
Measure the final quartic execution and encoded calldata together.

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
