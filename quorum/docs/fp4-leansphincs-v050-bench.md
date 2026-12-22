# Quartic Goldilocks bench and leanSPHINCS mapping

**Unaudited research note.** This bench isolates the on-chain cost of `Fp4` arithmetic before any verifier
adopts it. It changes no verifier, generated contract, wire format, program ID or verification key. The
code lives in [`quorum/examples/fp4-bench`](../examples/fp4-bench/README.md). The reference is the
[`fp4-goldilocks`](../../fp4/README.md) crate, and the profile is in
[`docs/fp4-profile-spec.md`](../../docs/fp4-profile-spec.md).

## Field and encoding

- `Fp = Z / pZ` with `p = 0xffffffff00000001`. `Fp4 = Fp[w] / (w⁴ - 7)` with `NONRESIDUE = 7` and
  `FROBENIUS_FACTOR = 7^((p - 1) / 4) = 2^48`.
- One `uint256` holds `(a << 192) | (b << 128) | (c << 64) | d`. `a` is the constant term in the high
  64 bits and `d` the `w³` coefficient in the low 64 bits. A single `calldataload` reads the 32 bytes of
  `Fp4::to_be_bytes`.
- `isCanonical` adds `2^64 - p` to each limb in two SWAR words and tests the four carry bits. It is
  equivalent to `Fp4::from_be_bytes_checked(...).is_some()`. Arithmetic accepts any word, treats every
  limb as a residue and always returns canonical limbs. Callers must still run `isCanonical` on untrusted
  input. `k384AbsorbFp4` and `k384AbsorbFp4Slice` revert with `NoncanonicalFp4()` on their own.

## Implementation choices

| Function | Approach |
| --- | --- |
| `add`, `sub`, `neg` | Per-limb `ADDMOD`. Subtraction adds `2p - b`, which is positive for every 64-bit limb |
| `mul` | Schoolbook multiplication uses 16 limb products and one `MOD` per coefficient. The largest unreduced coefficient is at most `22 × (2^64 - 1)^2 < 2^133` |
| `square` | 10 limb products |
| `frobenius` | `(a, 2^48 b, -c, -2^48 d)`, as in `Fp4::frobenius` |
| `norm` | Tower norm through `Fp2 = Fp[v] / (v² - 7)`, `v = w²`. It equals the product of the four Frobenius conjugates that `Fp4::norm` computes |
| `inv` | `(A - wB)(y0 - y1 v) / N`. It returns `(false, 0)` for zero and never reverts, mirroring `Fp4::inv` returning `None`. The base inversion is a fixed chain for `x^(p - 2)` with 64 squarings and 9 products. It avoids the MODEXP precompile, whose price differs between Prague and Osaka |
| `horner65` | Degree-64 Horner over 65 coefficients, constant term first |
| `friFold8Fp4` | Given `evals[k] = f(x ω^k)` with `ω = 2^24`, `xInv = x⁻¹` and `beta`, it returns `Σ_j beta^j f_j(x^8)` where `f(X) = Σ_j X^j f_j(X^8)`. A radix-2³ inverse DFT yields `8 x^j f_j(x^8)`, followed by a degree-7 Horner at `beta / x` and one scaling by `1/8` |

K384 follows [`fp4/src/k384.rs`](../../fp4/src/k384.rs). `k384Hash` concatenates
`Keccak(0x80 ‖ tag ‖ m)` and the first 16 bytes of `Keccak(0x81 ‖ tag ‖ m)`. `k384AbsorbFp4` uses tag
`0x0d` and `k384AbsorbFp4Slice` uses `0x0e`. A slice absorbs its concatenated words in one transition, even
when it is empty. `k384SqueezeFp4` makes four tag-`0x05` draws, and each rejects and redraws a word
`≥ p`. `k384SqueezeOod` redraws the whole value while `d = 0`. `k384SqueezeOodFirstTry` leaves the state
unchanged on any rejection. Grinding (`0x07`), nonce absorption (`0x04`) and query draws (`0x06`) mirror
the Rust widths. Above 32 bits, `k384ValidNonce` and `k384AbsorbNonce` return false without advancing
the state. `k384Grind` and `k384SqueezeBits` revert with `K384WidthTooLarge()`. `k384DrawQueryIndex`
reverts with `K384InvalidDomain()` for zero or a non-power of two and `K384WidthTooLarge()` for a
power of two above `2^32`.

> **Warning (v0.5.0 benchmark only):** `k384SqueezeFp4`, `k384SqueezeOod`, and `k384SqueezeOodFirstTry`
> in `GoldilocksExt4.sol` omit the v0.6.0 leading `0x0f` (`SqueezeFp4`) domain-separation transition
> before the four `0x05` draws. Do not copy them verbatim into a v0.6.0 verifier: v0.6.0 requires
> replacing the state with `K384(0x0f, state)` before the four `0x05` draws (and repeating `0x0f` plus
> four `0x05` draws on a `d = 0` OOD retry), as specified in
> [`docs/fp4-profile-spec.md`](../../docs/fp4-profile-spec.md#commitments-and-transcript) and tested in
> `crates/pq-hash/src/k384.rs`. Omitting `0x0f` rejects honest v0.6.0 proofs or loses separation from
> cubic `Fp3` challenges.

## Golden parity

The following tests in [`GoldilocksExt4.t.sol`](../examples/fp4-bench/GoldilocksExt4.t.sol) cover
field and transcript vectors from [`fp4/src/lib.rs`](../../fp4/src/lib.rs).

| Rust vector | Solidity test |
| --- | --- |
| `Fp4([P - 1; 4]).square() == Fp4([22, 16, 10, 4])`, basis products, `w⁴ = 7` | `testBasisProductsAndSquareGolden`, `testConstantsAndEulerCriterion` |
| `7^((p - 1) / 4) = 2^48`, Euler's criterion for `7` and `-7` | `testConstantsAndEulerCriterion` |
| `Fp::new` edges, base inverses, `x^p = x` | `testBaseFieldEdgesAndInverses` |
| `W.frobenius() == Fp4([0, 1 << 48, 0, 0])`, `W.norm() == -7`, `ZERO.inv() == None`, `ONE.inv() == ONE` | `testFrobeniusNormInverseGolden` |
| Field axioms, `x^p`, four-step Frobenius cycle, conjugate product, multiplicative norm, inverses | `testQuarticFieldAxiomsFrobeniusNormAndInverses` (32 triples of `Fp4` values from the Rust seed) |
| Big-endian word `0x0102…3738` | `testBigEndianEvmWordGoldenVector` |
| `P`, `P + 1` and `u64::MAX` at byte offsets `0, 8, 16, 24` | `testBigEndianEncodingRejectsEachNoncanonicalLimb`, `testIsCanonicalMatchesLimbwiseCheck` |
| K384 Leaf, PublicInputs rate boundaries (133, 134, 135, 192 B) and Inner digests | `testK384SolidityHashVectorsAndRateBoundaries` |
| `init`, `absorb_bytes`, `squeeze_fp4`, `squeeze_ood`, `squeeze_ood_first_try`: `d75717e4… → Fp4(5f157be3…)` and state `3fdfc33a…` | `testK384TranscriptUsesFourSuccessiveBigEndianSqueezes` |
| `absorb_fp4`, `absorb_fp4_slice`, `grind(8) == 45`, `absorb_nonce`, `draw_query_index(2^24) == 0xe174c4`, `draw_query_index(2^22) == 0x089990`, `squeeze_bits(32) == 0x334a31e7` | `testK384QuarticTranscriptAndPowVectors` |
| Bad widths and domains leave the state unchanged. An empty slice still transitions | `testK384RejectsBadWidthsAndDomainsWithoutAdvancing` |

`testArithmeticReducesNoncanonicalLimbs` compares arithmetic on unreduced and reduced inputs.
`testK384AbsorbFp4SliceRejectsNoncanonicalLimbs` checks the first, middle and last slice positions.
`testK384DrawQueryIndexBoundaryDomains` checks the index and transcript state for sizes `1` and `2^32`.

`horner65` and `friFold8Fp4` have no Rust counterpart. `testHorner65MatchesPowerSum` compares `horner65`
with an explicit power sum. `testFriFold8MatchesSplitPolynomial` evaluates a random degree-15 polynomial on
the coset `x ω^k` and compares the fold with `Σ_j beta^j (a_j + b_j x^8)`. `testFriConstants` checks `ω`,
`ω⁻¹`, `ω⁻²`, `ω⁻³` and `1/8`.

## Reproduction and measurements

Stage `quorum/target/solidity-deps` with the [offline reproduction steps](../README.md#offline-reproduction),
then run both forks:

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/fp4-bench \
  forge test --offline --out quorum/target/fp4-bench-out --cache-path quorum/target/fp4-bench-cache \
  --match-path 'quorum/examples/fp4-bench/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/fp4-bench \
  forge test --offline --out quorum/target/fp4-bench-out-osaka --cache-path quorum/target/fp4-bench-cache-osaka \
  --match-path 'quorum/examples/fp4-bench/*.t.sol' -vv
```

The profile settings are Solidity 0.8.30, `via_ir = false`, 10,000 optimizer runs and no metadata. Each
probe reports the gas between two `GAS` opcodes around the library call inside `GoldilocksExt4Bench`. The
figure excludes calldata, ABI decoding and the call itself. The library uses no precompile and no
fork-specific opcode, and live Prague and Osaka builds produce byte-identical `GoldilocksExt4Bench`
runtime bytecode (`5,620 B`) and identical gas on every probe:

| Probe | Prague gas | Osaka gas |
| --- | ---: | ---: |
| `mul` | 507 | 507 |
| `square` | 378 | 378 |
| `inv` | 6,016 | 6,016 |
| `horner65` | 59,418 | 59,418 |
| `k384SqueezeFp4` | 1,519 | 1,519 |
| `friFold8Fp4` | 14,452 | 14,452 |
| `GoldilocksExt4Bench` runtime bytes | 5,620 | 5,620 |

## Why direct `Fp4` does not drop into the current L2 wire

Cheap arithmetic is not enough. Two architectural limits from the
[profile spec](../../docs/fp4-profile-spec.md) block a direct switch:

1. **L1b at `q_1b = 38` overflows the L2 schedule.** It needs `38 × 256 = 9,728` slots in the L2 `WrapAir`
   schedule, which has 8,192. The 28-query profiles also exceed 256 slots per window once extension
   registers widen. See [L2 query windows](../../docs/fp4-profile-spec.md#l2-query-windows).
2. **L2 at `q_2 = 24` overflows the transaction pool.** With each extension value growing from 24 B to
   32 B, the fixed-width baseline projects a 150,552 B transaction. That is 19,480 B over Geth's 128 KiB
   (131,072 B) pool limit. See
   [proof size and transaction limits](../../docs/fp4-profile-spec.md#proof-size-and-transaction-limits).

`Fp4` is not integrated into the `v0.5.1` prover or verifier. Any future integration must reschedule or
repack `WrapAir` and cut proof size first. These bench numbers only establish that per-operation EVM
arithmetic cost is not the blocker.

## leanSPHINCS `SCHEME_ID = 0x02` at L0

- `SCHEME_ID_LEAN_SPHINCS = 0x02` in [`lean-sphincs-recursion`](../../lean-sphincs/crates/lean-sphincs-recursion/src/lib.rs).
  The profile spec still lists `SCHEME_ID = 2` as reserved until its AIR and bridge are specified.
- The public key and the message are 40 B each, matching the 40-byte key layout referenced alongside
  [security-council-profiles.md](security-council-profiles.md) (upstream [EIPs#12932](https://github.com/ethereum/EIPs/pull/12932)
  remains external to this repository and should be verified independently).
- The L0 statement has `PUBLIC_INPUTS_LEN = 14` words: seven per 40-byte string. Each word holds a 6-byte
  big-endian chunk (the last one 4 bytes) and starts a new limb for each string
  ([`public_words`](../../lean-sphincs/crates/lean-sphincs-air/src/lib.rs)). Every word is below `2^48`,
  so all 14 are canonical `Fp` limbs with no reduction.
- Moving to `Fp4` changes the challenge field, not these base-field public words. No packing of the 14
  words into `Fp4` wire words is specified, and this bench does not propose one.

## Limits

- Unaudited and unoptimized beyond the choices above. No verifier, AIR or recursion layer calls it.
- The gas probes cover single operations on fixed deterministic inputs. Rejection sampling in
  `k384SqueezeFp` makes its cost input-dependent.
- `friFold8Fp4` defines its own evaluation order (`evals[k] = f(x ω^k)`, `ω = 2^24`). A future `Fp4` FRI
  verifier must match the prover's coset ordering before reusing it.
