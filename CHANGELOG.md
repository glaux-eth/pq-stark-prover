# Changelog

## [0.6.0] - 2026-12-23

- Added quartic Goldilocks (`Fp4`, `u^4 = 7`) domain-separated `K384` transcripts (`0x0f` `SqueezeFp4`), generalized FRI/blinding, compact `253 <= 256` L1b query windows, blinded recursive AIRs, wire codec and standalone prover ([#52](https://github.com/glaux-eth/pq-stark-prover/pull/52), [#55](https://github.com/glaux-eth/pq-stark-prover/pull/55), [#56](https://github.com/glaux-eth/pq-stark-prover/pull/56), [#59](https://github.com/glaux-eth/pq-stark-prover/pull/59)). Finite classical Johnson soundness is **162.12 / 161.63 / 161.16 bits** at capacities `16 / 64 / 128` (excluding hash attacks and Fiat–Shamir reduction losses).
- Added the standalone 6-helper Solidity verifier [`QuorumFp4RecursiveVerifier`](quorum/contracts/src/QuorumFp4RecursiveVerifier.sol) and `codegen --fp4` ([#66](https://github.com/glaux-eth/pq-stark-prover/pull/66)), with `89/89` byte-identical Prague and Osaka build artifacts and all deployed runtimes within EIP-170 (`<= 23,305 B`, see [wire and runtime table](quorum/docs/fp4-wire.md#solidity-verifier)).
  - **Gas and integration caveat:** On the reduced C16 test-domain fixture (`112,769 B`, 16 domain bits = 32,768 rows × blowup 2, zero L2 grinding), isolated verification uses **13,927,265 gas** and the estimated direct transaction uses **15,743,201 gas** (**1,034,015 gas** below Osaka's 16,777,216 EIP-7825 cap). Production-key (`26`-bit domain, execute wire bounded at `180,305 B`, above Geth's 128 KiB pool limit) gas remains **unmeasured**. `Fp4` ships as a standalone verifier: `ZeroDkgQuorumController` and the ERC-8569 adapter remain on the cubic `v0.5.1` program ID, and some malformed inputs revert inside helpers instead of returning `false`.
- Added multi-backend post-quantum signature and quorum components on `main`:
  - [`DirectLeanSphincsQuorumErc8569Verifier`](quorum/examples/DirectLeanSphincsQuorumErc8569Verifier.sol) implementing direct `leanSPHINCS-160` ERC-8569 verification (`k <= 12`, [#57](https://github.com/glaux-eth/pq-stark-prover/pull/57)).
  - Optional stateful [`balanced-fors`](crates/balanced-fors/) signer crate for `leanSPHINCS-160` with unchanged signature encoding ([#58](https://github.com/glaux-eth/pq-stark-prover/pull/58)).
  - Zero-dependency pure-Rust FIPS 204 [`ML-DSA-65`](crates/ml-dsa-65/) verifier crate and [STARK benchmark](docs/ml-dsa-65-benchmark.md) ([#60](https://github.com/glaux-eth/pq-stark-prover/pull/60)).
  - Zero-dependency integer-only [`Falcon-512`](crates/falcon-512/) verifier crate and [STARK benchmark](docs/falcon-512-benchmark.md) ([#61](https://github.com/glaux-eth/pq-stark-prover/pull/61)).
  - `lean-sphincs-quorum` `SCHEME_ID = 0x02` L0-to-L1a bridge and [comparative benchmark](quorum/docs/leansphincs-stark-quorum.md) ([#62](https://github.com/glaux-eth/pq-stark-prover/pull/62)).
- Bumped the `quorum/` workspace version to `0.6.0`, added `--test bridge_gate` to [`.github/workflows/lean-sphincs.yml`](.github/workflows/lean-sphincs.yml), and documented test-only provenance and LGPL-3.0 licensing in [`quorum/vectors/quorum/safe-1.5.0/README.md`](quorum/vectors/quorum/safe-1.5.0/README.md).

## [0.5.1] - 2026-12-21

- Reduced [blinded proof verification](quorum/contracts/test/QuorumGasProfile.t.sol) to 3,110,749 gas on Prague and Osaka (−574,420 gas, −15.59%). The deferred-reduction Horner technique comes from [MuncleUscles/pq-ratchets#990](https://github.com/MuncleUscles/pq-ratchets/pull/990) (`@JoshMelton`, MIT).
- Restored **`t* = 5`** for gas on blinded proofs against raw SLH-DSA at the capacity-16 fixture proof size (17,729 gas margin; worst-case no-sharing proofs remain at `t* = 6`). The calldata crossover remains **`t* = 14`**. The [capacity-16 controller](quorum/README.md#proof-and-transaction-size) uses 3,224,648 execution gas. The fixture transaction costs an estimated 4,900,324 gas, or 4,915,856 with all calldata priced as nonzero and no refund (29.3% of the EIP-7825 cap).
- The wire format and frozen `v0.3.1` core are unchanged.

## [0.5.0] - 2026-12-21

The `v0.3.1` core is unchanged. The new work lives in `quorum/`, the root documentation and CI.

- Replaced `ROSTER_ADMIN` with permissionless, STARK-proven roster rotation under `ROTATE_TAG` (wire discriminant `2`), with sequential rotation nonces and strictly increasing epochs ([#35](https://github.com/glaux-eth/pq-stark-prover/pull/35)).
- Widened roster roots to 48-byte `[Fp; 6]` Poseidon2 digests. The ~128-bit quantum BHT collision estimate covers the roster hash only. The statement grows to 112 bytes, and the draft [ERC-8569](https://github.com/ethereum/ERCs/pull/2400) [`IQuorumVerifier`](quorum/examples/) adapter keeps `0xcf61b5e4` ([#36](https://github.com/glaux-eth/pq-stark-prover/pull/36)).
- Added the standalone [`GoldilocksExt4` benchmark](quorum/examples/fp4-bench/) (`fp4-bench`) with K384 parity tests and a [leanSPHINCS mapping](quorum/docs/fp4-leansphincs-v050-bench.md). Its 5,620 B runtime is identical on Prague and Osaka. The quorum verifier does not use it ([#37](https://github.com/glaux-eth/pq-stark-prover/pull/37)).
- Added L0–L2 [zero-knowledge blinding](quorum/docs/zk-blinding-spec.md) with trace masks, salted Merkle leaves and FRI masking, verified on-chain under program ID `keccak256("glaux.quorum.stark.zk.v1")` ([#38](https://github.com/glaux-eth/pq-stark-prover/pull/38)). The capacity-16 fixture has a 103,993 B wire proof and 104,388 B of `execute` calldata. It uses 3,685,169 verification gas and 3,799,068 controller execution gas, or 5,490,276 gas for the transaction with all fixture calldata bytes priced as nonzero and no refund. Classical Johnson soundness is 101.58, 101.39 and 101.17 bits at capacities 16, 64 and 128. Public signer-subset anonymity remains an unaudited research candidate pending independent review of the recursive Fiat–Shamir simulator. There is zero coordinator privacy.
- Added streaming `C = 128` proving with resumable checkpoints, synced the quorum workspace to `0.5.0`, hardened input boundaries and refreshed the release documentation ([#39](https://github.com/glaux-eth/pq-stark-prover/pull/39)). CI now checks the standalone examples for identical Prague and Osaka runtimes, EIP-170 size and no `CLZ` opcode. It also resolves Markdown anchors from the root README and changelog.

## [0.4.0] - 2026-12-18

The `v0.3.1` core is unchanged. The new work lives in three standalone Rust workspaces.

- Added [Zero-DKG STARK Quorum](quorum/) for count and weighted thresholds over independent SLH-DSA keys. The two-approval fixture uses 2,966,675 verification gas. Its calculated transaction cost is 4,692,557 gas.
- Added [`IQuorumVerifier`](quorum/examples/) (`0xcf61b5e4`), Safe and Zodiac ERC-1271 signers and a [Safe 1.5.0 `9-of-12` council example](quorum/examples/safe-9of12/).
- Added [experimental blinding primitives](quorum/crates/quorum-zk/) and a [proposal for signer privacy](quorum/docs/zk-blinding-spec.md). On-chain verification remains transparent.
- Added a [leanSPHINCS](lean-sphincs/) verifier, Keccak and signature AIRs, L1a proving and L1b witness checks. The outer AIR and bridge remain open.
- Added [Goldilocks⁴ arithmetic, K384 and a Johnson estimator](fp4/). The [38-query L1b schedule](docs/fp4-profile-spec.md#four-layer-slh-budget) projects 130.423 classical bits. The live prover still uses `Fp3`.
- Added Fp4 formatting, lint and offline tests to CI, including tests on Rust 1.85. Every push and pull request now checks the root Cargo files, `crates/` and `contracts/src/` against `v0.3.1`.

## [0.3.1] - 2026-12-17

- Added [104 batch header cases](vectors/slh/header-negatives/cases.json) and independent Python and Foundry hash checks.
- Published [Mainnet replay commands and off-chain benchmarks](docs/evidence-v3.md) for the recursive SLH-DSA prover.

## [0.3.0] - 2026-12-16

- Added four-layer [FIPS 205 SLH-DSA-SHA2-128s recursion](docs/slh-recursion.md) and a Solidity verifier for 16, 64 and 128 slots.
- Verified 128 signatures in one proof on [Ethereum Mainnet](docs/evidence-v3.md#ethereum-mainnet-demonstration) for 4,899,342 gas, or 38,277 gas per signature rounded up.

## [0.2.1] - 2026-12-15

- Bound `publicInputsHash` to the L2 K384 transcript and aligned the [v2 bridge](docs/wire-format-v2.md) with the verifier.

## [0.2.0] - 2026-12-15

- Added [recursive P2SPX batches](docs/recursion.md), cubic Goldilocks arithmetic, K384 multiproofs, the v2 bridge and the recursive Solidity verifier.

[0.6.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/glaux-eth/pq-stark-prover/compare/3baa544162c1f98a5b67602932a9702bfec3854e...v0.2.0
