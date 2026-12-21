# Changelog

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

[0.5.1]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/glaux-eth/pq-stark-prover/compare/3baa544162c1f98a5b67602932a9702bfec3854e...v0.2.0
