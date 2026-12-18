# Quartic Goldilocks v0.4.0

I keep this MIT-licensed, dependency-free `no_std` crate standalone until
v0.4.0 workspace integration. Its own `[workspace]` lets me test the
[proposed profile](../docs/fp4-profile-spec.md) in isolation while the
workspace prover and verifiers still use cubic challenges. Integration
requires coordinated changes to the protocol domain, verification keys,
program ID, proof layout, and recursive schedules. The minimum Rust version
for this crate is 1.85.

## Field and wire format

`Fp` holds canonical residues modulo `p = 2^64 - 2^32 + 1`. I reduce each
product before accumulation using `2^64 ≡ 2^32 - 1` and `2^96 ≡ -1` modulo
`p`. The reduction uses a fixed sequence of word operations and masked
carry and borrow corrections.

`Fp4([a, b, c, d])` represents `a + b w + c w² + d w³` with `w⁴ = 7`.
Inversion uses three Frobenius conjugates and one base-field inversion.
`to_be_bytes` writes four canonical **big-endian** 64-bit limbs in basis
order. A single Solidity `calldataload` reads the 32-byte word
`(a << 192) | (b << 128) | (c << 64) | d` after widening each limb.
`from_be_bytes_checked` takes exactly 32 bytes and rejects any limb ≥ `p`.

## K384 transcript

`K384::hash` takes a `K384Tag`. I preserve tags `0x01` through `0x0c` and
reserve `0x0d` for `absorb_fp4` and `0x0e` for `absorb_fp4_slice`. A slice
absorbs all its concatenated wire words in one transition. Each quartic
challenge uses four successive `squeeze_fp` calls, retrying noncanonical
words. For an out-of-domain point I redraw the entire value if `d = 0`.

1. Absorb the final coefficients with `absorb_fp4_slice`.
2. Call `grind(g)` to find the least nonce whose first Keccak branch under
   tag `0x07` has at least `g` leading zero bits. The limit is 32 bits.
   The search leaves the transcript unchanged.
3. Call `absorb_nonce(nonce, g)` to validate and absorb the eight big-endian
   bytes under tag `0x04`. Stop on `None`.
4. Call `draw_query_index(domain_size)` for each power-of-two domain draw.
   Tag `0x06` binds the bit width. Each call draws once with replacement.
   For static child circuits, use `squeeze_ood_first_try` for the earlier
   OOD point and accept only first-try query draws unless every retry is
   constrained.

## Soundness and deployment limits

`soundness_bits_johnson(&V040_LAYERS, V040_LOOKUP_NUMERATOR)` projects
**130.423028 classical Johnson bits** for 128 padded signatures at the
assumed trace widths and opening counts. I round the error upward across
composition, proximity, DEEP, FRI, query, and lookup terms. An empty
budget, a zero multiplicity, or invalid layer geometry returns zero bits.
A positive lookup numerator alone gives a lookup-only estimate.

- **Grinding** discounts only the query error by `2^-g`. For the pure
  interactive IOP model, set every layer's `grinding` to zero. The
  projection excludes Fiat-Shamir reduction losses, Merkle binding and
  collision terms, and recursive composition losses. See the
  [security reduction](../docs/security-reduction.md#24-recursive-knowledge-extraction-in-the-classical-rom-vs-fiat-shamir-qrom-caveats).
- **L1b at q = 38** needs `38 × 256 = 9,728` slots in the L2 `WrapAir`
  schedule. The current window has 8,192 slots.
- **L2 at q = 24** projects a 150,552-byte transaction at fixed widths,
  19,480 bytes over the 128 KiB transaction pool limit. The
  [size estimate](../docs/fp4-profile-spec.md#proof-size-and-transaction-limits)
  includes the bridge and envelope. Widening registers and changing query
  paths can change the total.

## Tests

From the crate directory I run `cargo test`.

| Area | Coverage |
| --- | --- |
| Base field | Wide remainder reference, boundary values, 10,000 deterministic random pairs, inverses |
| Quartic field | Basis products, field axioms, 128 deterministic inverses, Euler's criterion |
| Frobenius and norm | Exponentiation by the prime, four-step cycle, conjugate products |
| Encoding | Big-endian golden word, round trips, noncanonical limbs in every position |
| K384 | Solidity digests, rate boundaries, typed absorptions, rejection, nonce and query vectors |
| Soundness | Target and alternate schedules, lookup-only bound, non-query ceiling, invalid budgets |
