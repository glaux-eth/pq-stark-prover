# Changelog

## [2.0.0] - 2026-12-31

### Breaking changes

- Retired Calendar-SHRINCS and removed its three Rust crates (`calendar-shrincs-air`, `calendar-shrincs-recursion`, and `calendar-shrincs-bench`), its direct and STARK L2 Solidity verifier suites, and their adapters, fixtures, and benchmarks. Scheme ID `0x05` and the retired L2 program ID are reserved. Stateful `leanXMSS` keeps `0x06`.
- `QuorumStatement::new` retains the `"CALSHR01"` application message prefix for leanSPHINCS compatibility. `QuorumStatement::from_message_40` preserves all 40 caller-supplied bytes.

### Added

- Added the standalone [EIP-8288 draft adapter](crates/eip8288-adapter/) with `no_std` support and 211 offline vectors across four pinned profiles. [Compatibility notes](docs/eip8288-compatibility.md) · [#136](https://github.com/glaux-eth/pq-stark-prover/pull/136)
- Added the offline Ethereum PQ benchmark under `benchmarks/ethereum-pq/`. The full suite replays 23 rows across project results, raw EVM verifiers, and draft protocol models, with 40 and 64 gas/B floors wherever calldata applies. [#137](https://github.com/glaux-eth/pq-stark-prover/pull/137)

### Performance

- Parallelized large FFTs, streaming Merkle reduction, and query evaluation. Added 16-leaf group caching for eligible coset trees, reused ML-DSA-65 L1a preprocessing, and enabled thin LTO in the root and quorum release profiles. Parity checks matched regenerated proofs and the checked STARK key root byte for byte. [#135](https://github.com/glaux-eth/pq-stark-prover/pull/135)

## [1.2.0] - 2026-12-27

- Rewrote [`QuorumFp4WindowEval`](quorum/docs/fp4-v120-gas-cut.md). Its runtime is `22,464 B` (`−1,803 B`, with `2,112 B` of EIP-170 headroom) with identical Prague and Osaka bytes, `via_ir = false`, zero `CLZ` opcodes and `WINDOW_EVAL_HASH = 0x8f5a11fb7a78fe5706204200ce3715ebc59c7057d70f068ae912c451f0599024`.
- Reduced cold `--isolate` verification gas to `13,561,234` on the C16 test-domain fixture (`−323,611` from `v1.1.0`, `−366,031` from `v0.6.0` Pass 3) and to `13,891,273` on C64 (`−355,947`) and `14,046,409` on C128 (`−356,526`) for Fp4Compact128 V2. Estimated direct EIP-7623 costs are `15,377,170`, `15,837,613` and `15,986,137` gas, respectively. V2 adapters use `15,895,440` gas on C64 and `16,043,730` on C128.
- Standalone ERC-1271 for Fp4Compact128 V2 uses `15,951,939` gas on C64 and `16,100,107` on C128 in the cold fixtures. Both warm and cold calls fit Osaka's EIP-7825 gas limit with EIP-150 forwarding. Cold Safe 1.5.0 execution uses `16,507,888` gas on C64 (`16,523,056` with all-nonzero calldata) and `16,654,254` on C128 (`16,670,286` with all-nonzero calldata). Safe still requires a gas limit above `16,777,216` because EIP-150 reduces the gas forwarded at each of its four nested calls.
- Added [`verify_window_eval_v120.py --smt`](quorum/scripts/verify_window_eval_v120.py) to CI to check the WindowEval schedule, layout and branch conditions.

## [1.1.0] - 2026-12-27

- Added the standalone `Coset4Norm.yul` micro-kernel (`314 B` runtime, Prague == Osaka byte-identical) under `quorum/examples/coset4norm/` with Foundry tests (`Coset4Norm.t.sol`) and Z3 `QF_BV` equivalence verification (`quorum/scripts/verify_coset4norm_qfbv.py`, `z3-solver==5.5.0.0`) wired into `.github/workflows/quorum.yml`.
- Specialized `QuorumFp4WindowEval` direct-combine paths (`currentBlock` and `shiftedBlock`, `24,267 B` runtime, `309 B` under EIP-170, `WINDOW_EVAL_HASH = 0x7de1ec46b815049a0f32427f580d53c8c04a073b3293904432f58714880e39d0`), cutting `C16` test-domain `verifyQuorumProof` execution by `42,420` gas (`13,927,265` to `13,884,845` gas) with identical Prague and Osaka runtimes.
- Added `[fmt]` ignore rules for `quorum/examples/coset4norm/src/*.yul` to `quorum/foundry.toml`, `quorum/foundry.direct-falcon512.toml`, and `quorum/foundry.direct-lean-xmss.toml`, and updated pinned `QuorumFp4WindowEval` sizes and hashes across the `Fp4` documentation.

## [1.0.0] - 2026-12-27

- Packaged live testnet verification receipts in [`quorum/reports/v1-testnet/`](quorum/reports/v1-testnet/README.md): `48` direct verification contracts and `48/48` confirmed `distinct_keys` `direct_1sig`/`direct_2sig` receipts across Ethereum, Base, OP, and Arbitrum Sepolia (documenting the live Ethereum Sepolia post-Osaka calldata repricing delta on `leanSPHINCS-160` and `Calendar-SHRINCS`), plus `7` `Fp4Compact128V2` contracts and `2` confirmed Ethereum Sepolia verification receipts under `128 KiB` (`C64`: `16,232,380` gas / `121,113 B` RLP; `C128`: `16,381,483` gas / `120,729 B` RLP; repeated inactive groups). Fixed the stale merge-tree row in [`quorum/docs/v1-testnet-runbook.md`](quorum/docs/v1-testnet-runbook.md).
- Added `Fp4Compact128 V2` (`(8, 8, 4)` mixed-radix `K320` FRI) Rust prover, wire format and Solidity verifier (`QuorumCompact128V2RecursiveVerifier`) for `C64` and `C128` with `129.16` classical Johnson bits and a `123,033 B` analytical execute wire bound; `C16` is rejected and Prague and Osaka runtimes are byte-identical ([#114](https://github.com/glaux-eth/pq-stark-prover/pull/114), [#117](https://github.com/glaux-eth/pq-stark-prover/pull/117)). Direct EIP-7623 transaction gas measures `16,235,980` on `C64` (`120,833 B` wire) and `16,385,083` on `C128` (`120,473 B` wire).
- Added [`Fp4Compact128V2Erc8569Adapter` and `SafeFp4Compact128V2Signer`](quorum/examples/fp4-erc8569/README.md) with identical Prague and Osaka runtimes ([#117](https://github.com/glaux-eth/pq-stark-prover/pull/117)). Adapter EIP-7623 transaction gas measures `16,293,807` (`C64`) and `16,442,676` (`C128`). Cold standalone Safe 1.5.0 `execTransaction` calls measure `16,906,255` (`C64`) and `17,053,200` (`C128`), exceeding Osaka's `16,777,216` gas limit cap.
- Added the Osaka replay harness ([`quorum/scripts/replay_compact128_v2.py`](quorum/scripts/replay_compact128_v2.py)), wired all six schemes into [`scripts/bench_offchain_distinct_keys.py`](scripts/bench_offchain_distinct_keys.py), and updated [`quorum/docs/v1-testnet-runbook.md`](quorum/docs/v1-testnet-runbook.md) and [`fp4/README.md`](fp4/README.md) ([#114](https://github.com/glaux-eth/pq-stark-prover/pull/114)).
- Documented laptop prover hardware and latency caveats in [`README.md`](README.md) and [`quorum/README.md`](quorum/README.md), and switched Falcon-512 in [`quorum/benchmarks/v1/DirectGas.t.sol`](quorum/benchmarks/v1/DirectGas.t.sol) to real Round-3 vectors ([#117](https://github.com/glaux-eth/pq-stark-prover/pull/117)).
- The [direct Falcon-512 benchmark](quorum/examples/direct-falcon512/README.md) now uses three distinct Round-3 keys. Prague and Osaka each measure `942,996` transaction gas for 1-of-3 and `1,763,354` for 2-of-3. The verifier contracts are unchanged.
- Added direct EIP-7623 transaction gas totals measured with `--isolate` (identical on Prague and Osaka) for [Calendar-SHRINCS](https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/quorum/examples/direct-calendar-shrincs/README.md) (`172,076` fast / `353,752` fallback for 1-of-1; `315,580` fast / `497,490` mixed / `679,532` fallback for 2-of-3) and stateful [leanXMSS](quorum/examples/direct-lean-xmss/README.md) `H = 32` (`7,536,975` standalone, `7,553,067` for 1-of-3, `15,078,005` for 2-of-3).
- Added the [`quorum/benchmarks/v1/`](quorum/benchmarks/v1/README.md) benchmark harness, the local Anvil runtime-pin manifest generator ([`scripts/generate_v1_local_pins.py`](scripts/generate_v1_local_pins.py)), and the zero-dependency Markdown link and hygiene checker ([`scripts/test_docs_links.py`](scripts/test_docs_links.py)), and enforced `--isolate` across all six direct verifier suites on Prague and Osaka in [`.github/workflows/quorum.yml`](.github/workflows/quorum.yml) with workflow hygiene tests ([`quorum/scripts/test_workflow_hygiene.py`](quorum/scripts/test_workflow_hygiene.py)).
- Added [`verify_v1_publication_bundle.py`](scripts/verify_v1_publication_bundle.py) with its [unittest suite](scripts/test_verify_v1_publication_bundle.py) (62 tests in [#104](https://github.com/glaux-eth/pq-stark-prover/pull/104), expanded to 65 in [#118](https://github.com/glaux-eth/pq-stark-prover/pull/118)), updated the [ML-DSA-65 scheme-ID separation table](quorum/docs/mldsa65-stark-l2.md) for shipped verifiers, added the [signature comparison's policy-epoch note](docs/pq-signature-comparison.md), and added a CI codegen `--check` for `CalendarShrincsL2AirEval` ([#104](https://github.com/glaux-eth/pq-stark-prover/pull/104)). Added [`check_v1_testnet_funding.py`](scripts/check_v1_testnet_funding.py), the [Compact128 V2 blueprint](quorum/docs/fp4-compact128-c64-c128-blueprint.md), 128 KiB preflight and multi-chain manifest updates, `--allow-keyed-rpc` / keyed RPC redaction, and fixes for unclosed `HTTPError` responses ([#118](https://github.com/glaux-eth/pq-stark-prover/pull/118)).

## [0.9.0] - 2026-12-24

The `v0.9.0` changes are unaudited research for local testing and testnets only. That release included six L0 STARK AIRs, six STARK L2 Solidity verifiers, four new direct Solidity verifier suites (`DirectFalcon512`, `DirectCalendarShrincs`, `DirectMlDsa65`, `DirectLeanXmss`), Merge Tree L2 hardening, and the benchmark/testnet tooling. The comparison uses the release's SLH-DSA and direct leanSPHINCS-160 baselines alongside `v0.9.0` figures measured on Darwin arm64 (Rust `1.100.1`, Foundry `1.7.1`, `solc 0.8.30`, `via_ir = false`). The new Solidity benchmarks report identical Prague and Osaka runtimes. [Historical six-scheme comparison](https://github.com/glaux-eth/pq-stark-prover/blob/v0.9.0/docs/pq-signature-comparison.md)

- **New L0 STARK AIR crates:**
  - `crates/lean-xmss-poseidon/` and `crates/lean-xmss-air/` ([#81](https://github.com/glaux-eth/pq-stark-prover/pull/81), merged on `main`): stateful Target-Sum XMSS over Poseidon2-W12 (`H = 32`, `GoldilocksPoseidon2W12` profile modeled on `leanEthereum/leanSig` and scalar `Eip8310KoalaBear` reference; not yet checked against upstream EIP-8310 vectors) and its `256`-row Goldilocks L0 STARK AIR (`203` active Poseidon2-W12 rows, `244 / 10 / 0` columns, `261` constraints, `219.543 ms` median prove, `3.478 ms` verify, `480,832 B` proof, `143.51` bits). **Stateful with no stateless fallback:** epoch reuse breaks unforgeability, and neither the STARK proof nor stateless on-chain verification detects off-chain backup or VM rollback.
  - `crates/calendar-shrincs-air/`: experimental hybrid L0 STARK AIR (`16,384` rows fast path `0x01`, `13,700` active, `34.867 s` prove / `24.635 ms` verify, `2,853,912 B` proof; `32,768` rows fallback path `0x02`, `24,925` active, `70.151 s` prove / `25.592 ms` verify, `2,897,112 B` proof; `2,590 / 82 / 0` columns, `4,706` constraints). The recursive L0 AIR commits both schedules in `32,768` rows for mixed-mode quorums. The fast path is **stateful**; the fallback path is stateless `leanSPHINCS-160`.
- **Four new direct Solidity verifiers and ERC-8569 (`IQuorumVerifier` `0xcf61b5e4`) adapters in-tree** (`via_ir = false`, zero storage, zero `CLZ`, identical Prague and Osaka runtimes `<= 24,576 B`):
  - `DirectFalcon512Verifier` (`9,419 B`) and `DirectFalcon512QuorumErc8569Verifier` (`3,546 B`) cover Round-3 padded Falcon-512. Execution spans `831,810–879,145` gas across 16 KATs. KATs 0 and 1 cost `879,226` and `926,434` tx gas, respectively. The original ERC-8569 benchmark used sparse test keys and cost `844,288` exec / `884,988` tx at `k = 1` and `1,730,714` exec / `1,789,082` tx at `k = 2`.
  - `DirectCalendarShrincsVerifier` (`4,168 B`) and `DirectCalendarShrincsQuorumErc8569Verifier` (`3,955 B`): experimental hybrid (`~114k` / `~218k` fast exec and `~223k` / `~437k` fallback exec at `k = 1` / `k = 2`; execution gas only, no tx total logged; supports mixed fast+fallback proofs up to `k <= 4`).
  - `DirectMlDsa65Verifier` (`12,860 B`) and `DirectMlDsa65QuorumErc8569Verifier` (`3,598 B`, [#84](https://github.com/glaux-eth/pq-stark-prover/pull/84)) verify FIPS 204 ML-DSA-65 in `6,059,365` exec / `6,165,917` tx gas standalone. ERC-8569 uses `6,073,512` exec / `6,183,972` tx at `k = 1` and `12,083,118` exec / `12,280,566` tx at `k = 2`. Extrapolating the measured costs puts `k = 3` above Osaka's `16,777,216` gas cap.
  - `DirectLeanXmssVerifier` (`5,358 B`) and `DirectLeanXmssQuorumErc8569Verifier` (`3,470 B`, [#94](https://github.com/glaux-eth/pq-stark-prover/pull/94)): stateful `H = 32` `GoldilocksPoseidon2W12` (`~7.47M` exec standalone and at `k = 1`, `~14.97M` exec at `k = 2`; execution gas only, no tx total logged; projected above the EIP-7825 cap at `k = 3, 4`).
- **STARK L2 recursion and Solidity verifiers across the remaining five schemes.** The `C16` fixtures report identical Prague and Osaka runtimes (`<= 24,576 B`, zero `CLZ`, zero storage). Their reported transaction gas stays below Osaka's `16.78M` cap. Each proof alone exceeds Geth's default `128 KiB` transaction-pool limit.
  - `leanSPHINCS-160` (`0x02`, `quorum/examples/leansphincs-stark-l2/`) uses transparent `Fp3` `K384`. Its fixture has one active signer and repeated inactive witnesses. The verifier, evaluator and adapter are `13,756 B`, `17,564 B` and `1,204 B`. It uses `7,746,992` direct exec / `9,976,244` direct tx gas and `7,813,482` ERC-8569 exec / `10,042,734` ERC-8569 tx gas, with `138,483 B` of wire and `101.82` classical Johnson bits.
  - `Falcon-512` (`0x03`, `crates/falcon-512-recursion/` and `quorum/examples/falcon512-stark-l2/`) uses blinded `Fp4` `K320` Single-L2 with one Round-3 KAT approval and inactive padding. The verifier, evaluator and adapter are `16,026 B`, `15,466 B` and `2,187 B`. It uses `~5.61M` direct exec / `~8.36M` direct tx gas and `~8.46M` ERC-8569 tx gas, with `171,536 B` of wire and `129.20` classical Johnson bits.
  - `Calendar-SHRINCS` (`0x05`, `crates/calendar-shrincs-recursion/` and `quorum/examples/calendar-shrincs-stark-l2/`, **experimental**) uses transparent `Fp3` `K384` with two distinct signers, one **stateful fast** and one stateless fallback. The verifier, evaluator and adapter are `14,314 B`, `17,805 B` and `1,254 B`. It uses `7,824,296` direct exec / `10,023,232` direct tx gas and `10,088,374` ERC-8569 tx gas, with `136,587 B` of wire.
  - `leanXMSS` (`0x06`, `crates/lean-xmss-recursion/` and `quorum/examples/lean-xmss-stark-l2/`, **stateful**): transparent 3-layer `Fp4` `K320` (`18,476 B` verifier, `14,271 B` eval, `1,690 B` adapter; `10,759,679` direct exec, `10,877,056` ERC-8569 exec, `14,081,224` worst-case ERC-8569 tx, `198,760 B` wire, `129.82` classical Johnson bits, `18.81 s` L0 for 16 distinct keys).
  - `ML-DSA-65` (`0x04`, FIPS 204, `crates/ml-dsa-65-recursion/` and `quorum/examples/mldsa65-stark-l2/`) uses transparent `Fp3` `K384` with constant-VK `MlDsa65RecL0Air`. The verifier, evaluator and adapter are `15,652 B`, `17,878 B` and `1,204 B`. It uses `7,845,387` direct exec / `10,081,259` direct tx gas (`+6,695,957` Osaka headroom) and `7,909,676` ERC-8569 exec / `10,145,548` ERC-8569 tx gas (`+6,631,668` headroom), with `138,911 B` of wire for 4 distinct FIPS 204 signers and `101.68` classical Johnson bits.
- **Merge Tree L2 hardening:** `MergeTreeL2Verifier` rejects low-security Smoke keys (`BITS == 16`) at construction (`InsufficientSecurityBits()`), checks canonical Goldilocks limbs on child keys, and validates `C16`–`C16384` `.vk` verification key parity in CI.
- **Testnet, benchmark, and comparison tooling (`v0.9.0` / `v1.0.0` prep):**
  - Added the 6-scheme testnet receipt matrix collector and runbook (`quorum/scripts/v1_testnet_matrix.py`, `quorum/docs/v1-testnet-runbook.md`, [#79](https://github.com/glaux-eth/pq-stark-prover/pull/79), merged on `main`).
  - Added the testnet deployment planner and guide (`scripts/deploy_v1_testnet_verifiers.py`, `docs/v1-testnet-deployment-guide.md`), selection dossier renderer and schema (`scripts/render_pq_selection_dossier.py`, `docs/pq-selection-dossier-schema.md`), off-chain distinct-key prover benchmark harness (`scripts/bench_offchain_distinct_keys.py`, `docs/offchain-prover-benchmark-methodology.md`), and the 6-scheme completeness and scheme-ID disjointness gate (`quorum/scripts/check_v090_scheme_matrix.py`).
  - Updated the [six-scheme post-quantum signature comparison](https://github.com/glaux-eth/pq-stark-prover/blob/v0.9.0/docs/pq-signature-comparison.md) covering `SLH-DSA-SHA2-128s` (`0x01`), `leanSPHINCS-160` (`0x02`), `Falcon-512` (`0x03`), `ML-DSA-65` (`0x04`), `Calendar-SHRINCS` (`0x05`), and `leanXMSS` (`0x06`).

## [0.8.0] - 2026-12-24

Everything here is unaudited research code.

- Added the [Single-Statement L2 ERC-8569 adapter and Safe 1.5.0 signer](quorum/examples/single-l2-erc8569/README.md), `SingleL2Erc8569Adapter` (`2,291 B` runtime, `IQuorumVerifier` `0xcf61b5e4`) and `SafeSingleL2Signer` (`3,274 B` runtime, ERC-1271 `0x1626ba7e`) ([#75](https://github.com/glaux-eth/pq-stark-prover/pull/75)). Both contracts pin their immediate dependency by code hash, reject delegated execution, and pass Prague/Osaka parity and opcode checks in [`check_runtime.py`](quorum/scripts/check_runtime.py). Across C16, C64 and C128 on Prague and Osaka, cold-dependency adapter calls use `8,446,789` to `8,476,558` EIP-7623 transaction gas, and Safe 1.5.0 `execTransaction` calls use `9,381,574` to `9,415,019` gas (`9.38M–9.42M`), leaving `7,362,197` to `7,395,642` gas (`7.36M–7.40M`) headroom under Osaka's `16,777,216` cap. **The `171.5–172.1 KB` wire exceeds Geth's default 128 KiB transaction pool limit.** The Safe benchmark rows use a test-only subclass to map the Safe digest to the committed fixed-action fixtures while verifying the real STARK proofs; unmodified signer wire binding is checked separately with a wire probe.
- Wired [`StreamingMerkleTree`](crates/stark-core/src/merkle_stream.rs) into [`quorum-zk`](quorum/docs/streaming-merkle-zk.md) L2 coset and FRI commitments ([#76](https://github.com/glaux-eth/pq-stark-prover/pull/76)). Worker threads split leaf hashing within each chunk in both passes while preserving roots, salt derivation and transcript order. Calculated Merkle digest array peaks (all retained upper trees plus one largest reusable scratch buffer) fall by `99.95%` to `99.98%` across the four L2 profiles: `3,450,863,376 B` to `1,726,992 B` (`Fp3 L2`), `13,803,454,224 B` (`12.855 GiB`) to `2,190,096 B` (`2.089 MiB`, `Fp4 L2`, `-99.98%`), `5,546,966,880 B` to `1,517,920 B` (`Fp4Compact128`), and `5,457,837,840 B` to `1,004,560 B` (`SingleStatementL2`, `-99.98%`). Those counts cover Merkle digest arrays only and exclude FFT buffers, coefficients, FRI field data and allocator overhead; process RSS can still reach GiB.
- Added the transparent [Merge Tree L2 wrap AIR, symbolic Solidity code generator, and two-contract EVM verifier](quorum/docs/merge-tree-l2.md) (`MergeTreeL2Verifier`, `14,784 B` runtime, and `MergeTreeL2AirEval`, `15,794 B` runtime, identical on Prague and Osaka with zero storage operations, zero `CLZ`, and zero `MODEXP`) plus committed Compact K320 verification keys for `C16` through `C16384` ([#77](https://github.com/glaux-eth/pq-stark-prover/pull/77)). On Prague and Osaka, the Compact C16 K320 fixture (`217,649 B` wire, `217,764 B` direct calldata) measures `8,575,953` execution gas and `12,010,089` direct EIP-7623 transaction gas (`4,767,127` headroom under Osaka's cap). Dividing that measured C16 transaction total across full capacity gives an amortized estimate of `734 gas/sig` per record at `C16384` (`132.36` classical finite Johnson bits in the scaling model; only C16 has a measured Compact proof and C64 has a Smoke proof). **The Compact wire exceeds Geth's default 128 KiB transaction pool limit by `86,577 B`.** Records are synthetic and externally authenticated; the merge verifier provides no signer privacy, signature verification, roster inclusion proof, threshold check or replay protection.
- Wired `fp4-erc8569` Prague and Osaka Foundry tests and runtime-parity checks into [`.github/workflows/quorum.yml`](.github/workflows/quorum.yml) and [`check_example_runtime.py`](quorum/scripts/check_example_runtime.py), and bumped the `quorum/` workspace version to `0.8.0`.

## [0.7.0] - 2026-12-23

Everything here is unaudited research code.

- Added the [`Fp4Compact128` profile](quorum/docs/wire-pack-l2-compact128.md) with a production-key `Fp4` Solidity verifier ([#68](https://github.com/glaux-eth/pq-stark-prover/pull/68)). The execute wire is bounded at `128,225 B` for C16, C64 and C128, and the C16 fixture is `125,985 B`. Finite classical Johnson soundness is `130.14` bits, including 24 bits of grinding. A direct `verifyQuorumProof` call uses `14,138,612` gas, or `16,165,848` gas as an EIP-7623 transaction, below Osaka's `16,777,216` cap.
- Added the [single-statement L2 verifier](quorum/docs/single-statement-l2.md) for C16, C64 and C128, deployed as two contracts, `QuorumSingleL2RecursiveVerifier` and `QuorumSingleL2AirEval` ([#73](https://github.com/glaux-eth/pq-stark-prover/pull/73)). Finite classical Johnson soundness is `129.20` bits, including 28 bits of grinding.

  | Capacity | Wire (B) | Verification gas | Direct EIP-7623 tx gas |
  | --- | ---: | ---: | ---: |
  | C16 | 171,705 | 5,600,830 | 8,353,502 |
  | C64 | 171,545 | 5,601,289 | 8,351,185 |
  | C128 | 172,105 | 5,622,626 | 8,380,454 |

  The smallest headroom under Osaka's cap is `8,396,762` gas. **The wire exceeds Geth's default 128 KiB transaction pool limit.** The gas figures cover a direct verifier call, with no Safe, controller or target action.
- Added [`quorum-merge`](quorum/crates/quorum-merge/), a transparent four-way recursive merge tree prototype with `Merge4Air<Fp4>` ([#67](https://github.com/glaux-eth/pq-stark-prover/pull/67)). Geometry and verifier-key setup cover C128 to C16384, through merge depth 7. A real three-level, 64-record compact tree verified in Rust: prove and verify times for its 21 proofs summed to `487.14 s`, excluding key setup, with `1.871 GiB` peak RSS. The [conditional scaling model](quorum/docs/merge-tree-scaling.md) gives `131.38` classical Johnson bits at C16384, where its modeled wire exceeds 128 KiB. The records are synthetic, signature verification is the caller's responsibility, and there is no Solidity verifier.
- Added the opt-in [`StreamingMerkleTree`](crates/stark-core/src/merkle_stream.rs) with streaming construction and multiproof replay ([#63](https://github.com/glaux-eth/pq-stark-prover/pull/63)). At `2^20` K384 leaves it retains `98,256 B` with 1,024-leaf chunks or `6,096 B` with 16,384-leaf chunks, against `100,663,248 B` (96.0 MiB) for the full tree, excluding scratch buffers. Existing provers still use the full tree. [Benchmark](docs/streaming-merkle-benchmark.md)
- Added an [ERC-8569 adapter and Safe 1.5.0 signer for `Fp4Compact128`](quorum/examples/fp4-erc8569/README.md), with interface ID `0xcf61b5e4` ([#72](https://github.com/glaux-eth/pq-stark-prover/pull/72)). The adapter and ERC-1271 calls fit under Osaka's cap as estimated transactions. **A real Safe 1.5.0 `execTransaction` does not: it measured `16.84M` to `16.87M` gas against the `16.78M` cap.** Single-statement L2 lowers verifier gas, but it has no Safe or ERC-8569 adapter yet.
- Added Goldilocks L0 STARK AIRs for two lattice schemes. Neither has recursion, an on-chain verifier or trace blinding. Timings are medians of three runs on Darwin arm64.
  - [`falcon-512-air`](crates/falcon-512-air/) for Round-3 padded Falcon-512 ([#70](https://github.com/glaux-eth/pq-stark-prover/pull/70)): `512` rows, `3,046 / 25 / 0` main, fixed and auxiliary columns, `3,085` constraints, `2,914,680 B` proof, `5.357 s` prove and `184.87 ms` verify. All 16 reference fixtures satisfy the constraints on every row. The timed proof covers the first fixture. [Measurements](docs/falcon-512-l0-air.md)
  - [`ml-dsa-65-air`](crates/ml-dsa-65-air/) for pure-mode FIPS 204 ML-DSA-65 ([#71](https://github.com/glaux-eth/pq-stark-prover/pull/71)): `1,024` rows, `4,761 / 272 / 15` columns, `6,814` constraints, `5,394,464 B` proof, `25.131 s` prove and `64.91 ms` verify, excluding verifier setup (`392.53 ms` median with setup). [Measurements](docs/ml-dsa-65-l0-air.md)
- Added the experimental [`calendar-shrincs-bench`](https://github.com/glaux-eth/pq-stark-prover/tree/v1.2.0/crates/calendar-shrincs-bench) crate, with `498` Keccak-f permutations on the stateful fast path and `922` on the stateless fallback, and a [five-scheme signature comparison](https://github.com/glaux-eth/pq-stark-prover/blob/v0.7.0/docs/pq-signature-comparison.md) ([#64](https://github.com/glaux-eth/pq-stark-prover/pull/64)).
- Bumped the `quorum/` workspace version to `0.7.0`.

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

[2.0.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v1.2.0...v2.0.0
[1.2.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.9.0...v1.0.0
[0.9.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/glaux-eth/pq-stark-prover/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/glaux-eth/pq-stark-prover/compare/3baa544162c1f98a5b67602932a9702bfec3854e...v0.2.0
