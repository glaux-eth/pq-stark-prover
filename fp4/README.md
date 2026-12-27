# Quartic Goldilocks

**Unaudited research prototype.** `fp4-goldilocks` is a standalone,
dependency-free `no_std` crate for Rust 1.85 or later (MIT). It implements
quartic arithmetic, the K384 transcript and a classical soundness estimator.

In `v0.6.0`, the repository ships a standalone quartic (`Fp4`, `u⁴ = 7`)
blinded quorum prover and 6-helper Solidity verifier
([`quorum/docs/fp4-wire.md`](../quorum/docs/fp4-wire.md)) using
`crates/pq-hash/src/k384.rs` (with the leading `0x0f` transition). The
default quorum path (`ZeroDkgQuorumController` and the ERC-8569 adapter)
remains on cubic (`Fp3`) challenges under the `v0.5.1` program ID. The
standalone `fp4-goldilocks` crate here remains the `v0.5.0` benchmark and
soundness estimator without the `0x0f` transition. For the separate
four-layer core batch [profile proposal](../docs/fp4-profile-spec.md),
the L2 `WrapAir` schedule (9,728 vs 8,192 slots) and transaction size
(150,552 B vs 128 KiB) remain open. On the `v0.6.0` six-helper quartic
quorum profile (`QuorumFp4RecursiveVerifier`), the execute upper bound is
180,305 B and production-key gas remains unmeasured. With the `v1.2.0`
[`QuorumFp4WindowEval` rewrite](../quorum/docs/fp4-v120-gas-cut.md), cold
`--isolate` tests of the reduced C16 domain measure 13,561,234 verification
gas and 15,377,170 direct EIP-7623 tx gas. Verification uses 323,611 less gas
than the `v1.1.0` baseline of 13,884,845.
For measurements of the other quartic profiles through `v1.2.0`, see
[`Fp4Compact128`](../quorum/docs/wire-pack-l2-compact128.md) (≤ 128,225 B
execute bound; C16 production-key fixture is 125,985 B wire, 14,138,612
isolated verification gas, and 16,165,848 direct EIP-7623 tx gas),
[`Fp4Compact128 V2`](../quorum/examples/fp4-erc8569/README.md#measured-gas-and-wire-sizes)
(`v1.0.0`, live on Ethereum Sepolia `< 128 KiB`: 123,033 B execute bound;
C64 `16,232,380` gas / `121,113 B` RLP and C128 `16,381,483` gas / `120,729 B`
RLP; repeated inactive groups, see
[live receipts](../quorum/reports/v1-testnet/README.md#live-ethereum-sepolia-fp4compact128v2-under-128-kib)),
and
[`SingleStatementL2`](../quorum/docs/single-statement-l2.md) (175,585 B
execute bound; C16/C64/C128 production-key fixtures measure
5,600,830–5,622,626 isolated verification gas and 8,351,185–8,380,454 direct
EIP-7623 tx gas).

## Field and wire format

`Fp` holds canonical residues modulo `p = 2^64 - 2^32 + 1`. It reduces each
product before accumulation using `2^64 ≡ 2^32 - 1` and `2^96 ≡ -1` modulo
`p`. The reduction uses a fixed sequence of word operations and masked
carry and borrow corrections. Use this crate only for public values.
Inversion branches on zero and exponentiation time depends on the exponent.

`Fp4([a, b, c, d])` represents `a + b w + c w² + d w³` with `w⁴ = 7`.
Inversion uses three Frobenius conjugates and one base-field inversion.
`to_be_bytes` writes four canonical **big-endian** 64-bit limbs in basis
order. A single Solidity `calldataload` reads the 32-byte word
`(a << 192) | (b << 128) | (c << 64) | d` after widening each limb.
`from_be_bytes_checked` takes exactly 32 bytes and rejects any limb ≥ `p`.

## K384 transcript

`K384::hash` takes a `K384Tag`. K384 preserves tags `0x01` through `0x0c` and
uses `0x0d` for `absorb_fp4` and `0x0e` for `absorb_fp4_slice`. A slice
absorbs all its concatenated wire words in one transition. Each quartic
challenge uses four successive `squeeze_fp` calls, retrying noncanonical
words. For an out-of-domain (OOD) point, `squeeze_ood` redraws the entire
value if `d = 0`.

> **Warning (v0.5.0 benchmark only):** This standalone crate omits the v0.6.0
> leading `0x0f` (`SqueezeFp4`) domain-separation transition before the four
> `0x05` draws. A v0.6.0 prover or verifier must prepend `0x0f` (and repeat
> `0x0f` plus four `0x05` draws on a `d = 0` OOD retry) as specified in
> [`docs/fp4-profile-spec.md`](../docs/fp4-profile-spec.md#commitments-and-transcript)
> and implemented in `crates/pq-hash/src/k384.rs`; omitting `0x0f` loses
> separation from cubic `Fp3` challenges or rejects honest v0.6.0 proofs.

In a static child circuit, only the OOD draw can reject a sample.
`squeeze_ood_first_try` returns `None` without advancing the transcript
if any limb is noncanonical or `d = 0`. For valid widths and domains,
`squeeze_bits` and `draw_query_index` always draw once and never reject.

1. Absorb the final coefficients with `absorb_fp4_slice`.
2. Call `grind(g)` to find the least nonce whose first Keccak branch under
   tag `0x07` has at least `g` leading zero bits. The limit is 32 bits.
   The search leaves the transcript unchanged.
3. Call `absorb_nonce(nonce, g)` to validate and absorb the eight big-endian
   bytes under tag `0x04`. Stop on `None`.
4. Call `draw_query_index(domain_size)` for each power-of-two domain draw.
   Tag `0x06` binds the bit width. Each call draws once with replacement.

## Soundness and deployment limits

`soundness_bits_johnson(&V040_LAYERS, V040_LOOKUP_NUMERATOR)` projects
**130.423028 classical Johnson bits** for 128 padded signatures at the
assumed trace widths and opening counts. The [estimator](src/soundness.rs)
uses [BCIKS20 Theorem 1.5](../docs/fp4-profile-spec.md#why-the-challenge-field-must-grow)
with list parameter 4. It rounds the error upward across composition,
proximity, DEEP, FRI, query and lookup terms. An empty
budget, a zero multiplicity, or invalid layer geometry returns zero bits.
A positive lookup numerator alone gives a lookup-only estimate.

- **Grinding** discounts only the query error by `2^-g`. For the pure
  interactive IOP model, set every layer's `grinding` to zero. The
  projection excludes Fiat-Shamir reduction losses, Merkle binding and
  collision terms, and recursive composition losses. See the
  [security reduction](../docs/security-reduction.md#24-recursive-knowledge-extraction-in-the-classical-rom-vs-fiat-shamir-qrom-caveats).
- **L1b at q = 38** needs `38 × 256 = 9,728` slots in the L2 `WrapAir`
  schedule. The current window has 8,192 slots.
- **L2 at q = 17** already exceeds the [5,000,000 gas release limit](../docs/fp4-profile-spec.md#evm-acceptance-and-scheme-compatibility)
  if all 8,408 extra calldata bytes are nonzero. Holding execution fixed,
  the projected submission costs 5,074,557 gas.
- **L2 at q = 24** projects a 150,552-byte transaction at fixed widths,
  19,480 bytes over the 128 KiB transaction pool limit. The
  [size estimate](../docs/fp4-profile-spec.md#proof-size-and-transaction-limits)
  includes the bridge and envelope. Widening registers and changing query
  paths can change the total.

## Tests

Run `cargo test --offline` from this directory.

| Area | Coverage |
| --- | --- |
| Base field | Wide remainder reference, boundary values, 10,000 deterministic random pairs, inverses |
| Quartic field | Basis products, field axioms, 128 deterministic inverses, Euler's criterion |
| Frobenius and norm | Exponentiation by the prime, four-step cycle, conjugate products |
| Encoding | Big-endian golden word, round trips, noncanonical limbs in every position |
| K384 | Solidity digests, rate boundaries, typed absorptions, rejection, nonce and query vectors |
| Soundness | Target and alternate schedules, lookup-only bound, non-query ceiling, invalid budgets |
