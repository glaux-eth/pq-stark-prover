# Zero-DKG STARK Quorum for post-quantum SLH-DSA multisigs on Ethereum

Zero-DKG uses a four-layer STARK to prove that enough independent `SLH-DSA-SHA2-128s` signers approved an action. Each member generates a key and signs the action digest independently. A coordinator combines the approvals into one proof that meets a threshold by signer count or by total weight. The design requires no distributed key generation (DKG), pairings or trusted setup. Potential uses include rollup security councils and Safe/Zodiac integrations.

## Status

**Unaudited research candidate for public signer-subset anonymity.** An independent audit of the recursive Fiat–Shamir simulator is still pending. There is **zero coordinator privacy**. A coordinator receiving raw SLH-DSA approvals or L0 proofs with keys knows who signed. There is **no receipt-freeness or coercion resistance**.

The L1b context publicly determines all 28 query indices. These refer to masked LDE codewords with salted witness leaves. Fixed preprocessing stays public. A uniquely qualifying subset (for example unanimity or dominant weights) has no anonymity set. Network timing, sender choice and target behavior can still reveal participants.

The blinded program uses `keccak256("glaux.quorum.stark.zk.v1")`. Signatures bind that program through the action preimage. Use fresh approvals when migrating. See the [wire profile](PROFILE.md), [blinding specification and open audit criteria](docs/zk-blinding-spec.md) and [council profiles](docs/security-council-profiles.md).

The additive [Fp4Compact128 profile](docs/wire-pack-l2-compact128.md) uses
`--blinded --fp4-compact128`, a separate action domain and a production-key
Solidity verifier. Its execute wire is at most 128,225 bytes across capacities.
See the report for the Safe envelope assumptions, grinding budget and privacy boundary.

The standalone [`Coset4Norm.yul` kernel](examples/coset4norm/src/Coset4Norm.yul) shipped in
`v1.1.0` with a 314 B runtime, identical on Prague and Osaka. Its Foundry tests
and Z3 equivalence check run in CI.

The `v1.0.0` successor to Fp4Compact128, [Fp4Compact128 V2](examples/fp4-erc8569/README.md#measured-gas-and-wire-sizes)
(`QuorumCompact128V2RecursiveVerifier`, mixed-radix `(8, 8, 4)` K320 FRI), bounds the
execute wire at `123,033 B` with `129.16` classical Johnson bits for `C64` and `C128`
(`C16` is rejected).

With the [`v1.2.0` `QuorumFp4WindowEval` rewrite](docs/fp4-v120-gas-cut.md)
(`22,464 B` with `2,112 B` of EIP-170 headroom), cold `--isolate` C16 test-domain
verification on the standalone quartic verifier falls by `323,611` to
`13,561,234` gas (`15,377,170` direct tx gas).
On both Prague and Osaka, V2 fixture verification falls by `355,947` to `13,891,273`
gas on C64 and by `356,526` to `14,046,409` on C128. The fixtures use `120,833 B` /
`15,837,613` direct tx gas / `15,895,440` adapter tx gas / `15,951,939` standalone
ERC-1271 tx gas on `C64`, and `120,473 B` / `15,986,137` direct tx gas / `16,043,730`
adapter tx gas / `16,100,107` standalone ERC-1271 tx gas on `C128`. All three paths
fit Osaka's `16,777,216` gas limit. Cold Safe 1.5.0 `execTransaction` uses `16,507,888`
gas on the `C64` fixture (`16,523,056` all-nonzero) and `16,654,254` on the `C128`
fixture (`16,670,286` all-nonzero). EIP-150 forwarding across four nested calls
still puts the required Safe gas limit above `16,777,216`.

**Safe 1.5.0 fund-lock warning (#128).** Do not deploy either `Fp4Compact128`
signer (V1 or V2) as the sole owner on a chain with Osaka's EIP-7825
`16,777,216` transaction gas cap. If `execTransaction` needs more gas than the cap
allows, the Safe can lock its funds. [Signer deployment warning](examples/fp4-erc8569/README.md)

The [single-statement profile](docs/single-statement-l2.md) supports C16, C64 and C128. It verifies one
K320 proof with a single AIR helper. Its private L1b proof uses a field transcript.
The six L2 opening trees raise the execute bound to 175,585 bytes, above 128 KiB.
The [Single-Statement L2 ERC-8569 adapter and Safe 1.5.0 signer](examples/single-l2-erc8569/README.md)
(`examples/single-l2-erc8569/`) execute Safe 1.5.0 transactions in `9.38M–9.42M`
EIP-7623 gas across C16–C128, leaving `7.36M–7.40M` gas headroom under Osaka's cap.

The transparent [Merge Tree L2 example](docs/merge-tree-l2.md) (`examples/merge-tree-l2/`)
verifies a recursive merge of externally authenticated records at capacities 16 through
16,384, with committed Compact K320 deployment keys across all six depths. Its
two-contract verifier (`MergeTreeL2Verifier` and `MergeTreeL2AirEval`) accepts a
Compact C16 K320 fixture with 217,649 bytes of wire, 217,764 bytes of calldata and
`12,010,089` direct EIP-7623 gas. Holding the C16 transaction cost fixed gives a
modeled `734 gas/record` at `C16384`, rounded up. Signature checks and roster
membership remain external. The `v0.9.0` hardening rejects Smoke keys at
construction with `InsufficientSecurityBits()` and checks canonical Goldilocks child keys.

### Six-scheme `v1.2.0` comparison (direct Solidity and STARK L2)

`v1.2.0` compares six post-quantum signature schemes across direct ERC-8569 Solidity
verification and STARK L2 aggregation. The unaudited benchmarks are for local testing
and testnets only. They report identical Prague and Osaka runtimes
(`<= 24,576 B`, `0 CLZ`, `0` storage). All six direct suites and all six STARK L2 suites
are in-tree. [Six-scheme comparison](../docs/pq-signature-comparison.md)

The direct `Falcon-512`, `Calendar-SHRINCS` and `leanXMSS` figures use `v1.0.0` benchmarks.
Each gas figure is labeled as execution gas (`exec`) or EIP-7623 transaction gas (`tx`),
and `bits` are classical Johnson soundness bits. `L2 Wire` is the proof payload alone,
before ABI framing and the RLP envelope. The reported L2 transaction gas is below
Osaka's `16.78M` cap. Each wire proof alone exceeds Geth's default `128 KiB`
(`131,072 B`) limit for a signed transaction. The new L2 figures use `C16` fixtures.

- **`Calendar-SHRINCS` is experimental.** Its fast path (`0x01`) is stateful, and its
  fallback path (`0x02`) is a stateless `leanSPHINCS-160` signature.
- **`leanXMSS` (`H = 32`) is stateful and has no stateless fallback.** Restoring a seed or
  backup on a second device, or rewinding a VM snapshot, replays epochs.
- For both stateful paths, reusing a one-time leaf or epoch breaks unforgeability, and
  stateless on-chain verification cannot detect off-chain state rollback.

| Scheme (`SCHEME_ID`) | Flags | Direct ERC-8569 (`1-sig` / `2-sig`) | STARK L2 (Prague == Osaka) | L2 Wire (B) |
| --- | --- | --- | --- | ---: |
| `SLH-DSA-SHA2-128s` (`0x01`) | none | `858k` / `1.64M` exec (`1.01M` / `1.93M` est. tx) | `8.35M–8.38M` direct tx / `9.38M–9.42M` Safe 1.5.0 tx (`v0.8.0`, `C16`–`C128`, `129.20` bits) | `171,545–172,105` |
| `leanSPHINCS-160` (`0x02`) | none | `103k` / `204k` exec (`310k` / `592k` EIP-7623 tx) | `7.75M` direct exec / `9.98M` direct tx / `10.04M` ERC-8569 tx (`101.82` bits) | `138,483` |
| `Falcon-512` (`0x03`, Round-3) | none | `892k` / `1.68M` exec (`943k` / `1.76M` tx, distinct Round-3 keys, `v1.0.0` fixtures) | `~5.61M` direct exec / `~8.36M` direct tx / `~8.46M` ERC-8569 tx (`129.20` bits) | `171,536` |
| `ML-DSA-65` (`0x04`, FIPS 204) | none | `6.07M` / `12.08M` exec (`6.18M` / `12.28M` tx) | `7.85M` direct exec / `10.08M` direct tx / `10.15M` ERC-8569 tx (`101.68` bits, 4 distinct signers) | `138,911` |
| `Calendar-SHRINCS` (`0x05`) | **experimental**, **stateful fast** / stateless fallback | `109k` / `212k` fast exec (`172k` / `316k` tx); `217k` / `430k` fallback exec (`354k` / `680k` tx) | `7.82M` direct exec / `10.02M` direct tx / `10.09M` ERC-8569 tx (mixed fast+fallback) | `136,587` |
| `leanXMSS` (`0x06`, `H = 32`) | **stateful** | `7.49M` / `14.97M` exec (`7.55M` / `15.08M` tx; projected above the EIP-7825 cap at `k = 3, 4`) | `10.76M` direct exec / `10.88M` ERC-8569 exec / `14.08M` worst-case ERC-8569 tx (`129.82` bits) | `198,760` |

SLH-DSA Single-Statement L2 uses repeated inactive witnesses. LeanSPHINCS-160 uses one
active approval and repeated inactive witnesses. Falcon-512 uses one Round-3 KAT
approval with inactive padding. The Calendar-SHRINCS fixture uses two distinct signers,
one per mode. The leanXMSS fixture uses 16 distinct keys.

The [leanSPHINCS-160 C16 verifier](docs/leansphincs-stark-l2.md) uses scheme 2 and a transparent K384 proof. Its ERC-8569 adapter checks a public unanimous roster.

## Proof and transaction size

The blinded [capacity-16 controller fixture](vectors/quorum/controller-execute.json) has two active approvals. Its **103,993 B** wire proof produces **104,388 B** of `execute` calldata and a **104,504 B** signed Type 2 transaction estimate.

The [gas profile](contracts/test/QuorumGasProfile.t.sol) and [controller tests](contracts/test/QuorumFullE2E.t.sol) give identical results on Prague and Osaka for the cubic `Fp3` quorum baseline (the table below holds the `v0.5.1` modeling baseline fixed). The parallel standalone quartic (`Fp4`) prover and 6-helper verifier live alongside it; see [`docs/fp4-wire.md`](docs/fp4-wire.md) for `Fp4` geometry, runtime hashes and C16 test-domain gas caveats.

| Operation | Gas |
| --- | ---: |
| `QuorumRecursiveVerifier.verifyQuorumProof` | 3,110,749 |
| `ZeroDkgQuorumController.execute` including verification and target call | 3,224,648 |
| Fixture transaction with 1,061 zero bytes and a 2,800 gas refund | 4,900,324 |
| Worst-case transaction with all calldata priced as nonzero and no refund | 4,915,856 |

On the current tree, `QuorumGasProfile.t.sol` and `QuorumFullE2E.t.sol` measure `3,090,127` verification gas (`−20,622` gas from the deferred-MOD Horner optimization) and `3,204,345` controller execution gas (`+319` gas from the `TargetHasNoCode()` check), giving `4,880,021` fixture / `4,895,553` worst-case transaction gas.

The historical `4,915,856`-gas worst case uses **29.3%** of the EIP-7825 cap. Holding that baseline fixed, the blinded proof first saves gas at **`t* = 5`** and calldata at **`t* = 14`**. [Comparison with raw SLH-DSA](docs/security-council-profiles.md#modeled-transactions)

Masking changes the roots and Fiat–Shamir draws. Multiproof length varies with shared siblings, including between proofs of the same approvals.

With 17 distinct draws and no sibling sharing, the execute wire is at most
`561 + 9032 + 4760 + 17 × (592 + 248 + 3 × 224 + 48 × (24 + 24 + 21 + 18 + 15)) = 123,289` bytes.
For the fixture action, the selector, nine ABI head words, two lengths, one target-data word and padded proof give at most **123,684 bytes** of calldata, below 131,072. Larger target data adds its own padded length. The transaction envelope is separate.

## Off-chain proving

Every physical slot requires an independently blinded L0 proof. Empty groups also incur the full L1a cost. Cached preprocessing is reusable. The prover obtains new OS entropy for each proof attempt and fails on entropy errors. The two-approval controller vector uses public test keys and fresh randomness. The [9-of-12 fixture commands](examples/safe-9of12/README.md#regenerate-the-public-fixtures) use public test keys and a public seed, so their masks provide no privacy. That mode requires the `fixtures` feature and rejects supplied rosters. Do not use the test keys for production.

The benchmark uses `prove_streaming` at all capacities. It releases L0 preprocessing and signing keys before L1a, then releases the L0 proofs and L1a preprocessing before allocating L1b. L2 starts after the L1b cache has been dropped. The borrowed `prove` API still accepts reusable eager caches from `Caches::new`.

Run from the repository root. This example stops after verifying L1b.

```sh
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  bench --capacity 128 --approvals 100 --roster-size 128 --skip-l2 --json \
  --checkpoint-dir quorum/target/bench-128
```

Use a dedicated directory with one writer. Repeat the command to resume, or omit `--skip-l2` to include wrapping. The manifest binds the statement, capacity, approval and roster counts, and L0 through L1b key and preprocessing commitments. Reload verifies each saved L0 and L1a proof against its expected inputs. An invalid file or mismatched manifest stops the run. Only missing L0 and L1a proofs are generated. The bench recomputes L1b on every run and computes L2 when wrapping is enabled. After verification it publishes `l1b-proof.bin` and, when wrapping is enabled, `l2-proof.bin`. Checkpoint writes use a temporary file and rename.

The JSON field `l1_fold_prove_ms` is the sum of `l1a_prove_total_ms` and `l1b_prove_ms`. The L1a stage includes approval validation, padding and checkpoint I/O. Both stages exclude L1 preprocessing, reported in `l1_caches_ms`. Active L0 signing and proving times count newly generated proofs only.

`--preset 9-of-12` fixes capacity 16, 9 approvals and a 12-member roster. `--distinct-keys N` sets N approvals (it must equal `--approvals` if both are given). In both modes the bench signs all N approvals before proving and stops unless the N public keys and N SLH-DSA signatures are pairwise distinct and none uses the public padding key. Fields appended after `peak_rss_kib` split L0 time into `l0_sign_total_ms`, real signer proving (`l0_real_prove_ms`, `l0_real_proved`) and padding-slot proving (`l0_padding_setup_ms`, `l0_padding_prove_ms`, `l0_padding_proved`). Padding work remains inside `l1a_prove_total_ms`.

The last two JSON fields support external checks. Every digest is `0x` followed by 64 lowercase hex digits.

- `pubkey_digests` holds the SHA-256 of each active signer's raw 32-byte public key (`PK.seed || PK.root`), one per approval in L0 slot order. Entry `i` belongs to the signer proved in `l0-{i}.bin`. L1a groups use a separate ordering by `keyId`. The bench stops on a repeated digest.
- `artifacts` is `null` without `--checkpoint-dir`. Otherwise it holds `manifest`, `l0` (one entry per physical slot, padding included), `l1a` (one entry per group), `l1b` and `l2`. Each artifact has a `file` path relative to the checkpoint directory, a `sha256` digest and a `bytes` count measured from the file on disk. `l2-proof.bin` is the complete wire proof, so its `bytes` equals `wire_bytes`. With `--skip-l2`, `l2` is `null` and the bench removes any `l2-proof.bin` from an earlier run.

```sh
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  bench --preset 9-of-12 --json
```

### Prover hardware and latency expectations

Direct on-chain verification requires no prover. Use **multi-core server or CI hardware** for recursive STARK proving (`L0 -> L1 -> L2`). On an 8-core Apple Silicon laptop (`16 GiB` RAM, Darwin `arm64`, Rust release builds), the solo `leanXMSS` run (`H = 32`, `C16`, `16` distinct keys) finished end-to-end in `237.3 s` (`L0 8.65 s`, `L1 178.1 s`, `L2 34.9 s`, `1,114.5 s` CPU, `1.73 GiB` peak RSS).

Two sequential runs timed out under a `600 s` wall-time cap that included `L0`. `ML-DSA-65` used `2` distinct keys (`L0 76.0 s`, `L1a` preprocessing `35.6 s`, `2.61 GiB` peak RSS). `Calendar-SHRINCS` also used `2` distinct keys (`L0 194.3 s`, `2.10 GiB` peak RSS).

With overlapping workloads on the same host, `Falcon-512` (`2` distinct keys, `L0 438.1 s`, `998.6 MiB` peak RSS) was stopped at `535.1 s` before `L1` finished. `SLH-DSA-SHA2-128s` (`quorum-prover`, `1` key, `1.73 GiB` peak RSS) was stopped at `280.1 s` during `L0`.

The solo `leanSPHINCS-160` single-key run covered only the `L0` bridge and took `183.8 s` (`184.2 s` wall, `2.33 GiB` peak RSS). In isolated single-key `L0` micro-benchmarks without `L1` folding constraints, median times were `1.41 s` for `Falcon-512` (`38.7 MiB` peak RSS) and `5.32 s` for `ML-DSA-65` (`141.4 MiB` peak RSS). See the [full hardware and timing table](../README.md#prover-hardware-and-latency-expectations) in the repository README.

## Architecture

### Four-layer recursive STARK

| Layer | What it proves |
| --- | --- |
| L0 · `SlhAir` | One Pure SLH-DSA signature is valid for its public key and message. |
| L1a · `QuorumFoldAir` | A four-slot group verifies its L0 proofs, checks each active signer's roster membership and action digest, and emits a group summary. |
| L1b · `QuorumL1bAir<M>` | The fold verifies the group proofs for a common statement and enforces the count or weight threshold. `M` is the group count and `C = 4M` is the approval capacity. |
| L2 · `QuorumWrapAir` | The outer proof checks the L1b commitment openings, DEEP consistency and FRI folds for the EVM verifier. |

The statement packs a 48-byte root, a 32-byte action digest and the unchanged 32-byte policy into 112 bytes. The controller stores the full root as `bytes32 rosterRootHi` and `bytes16 rosterRootLo`. The [ERC-8569 adapter](examples/ZeroDkgQuorumVerifierAdapter.sol) preserves selector `0xcf61b5e4` by checking a 32-byte Keccak commitment to the first 48 proof bytes. Each signer includes both root parts in its typed preimage. Migrate by rebuilding the roster and paths, deploying the v2 verifier and obtaining fresh signatures.

The [roster](PROFILE.md#roster) is a 128-leaf Poseidon2-W12 Merkle tree. Occupied leaves bind each signer's `keyId` to its weight, are sorted by `keyId`, and are followed by empty leaves. L1a requires strictly increasing IDs within a group. L1b requires each nonempty group's minimum ID to exceed the preceding maximum. Together those constraints prevent double-counting across the entire quorum. Dummy proofs fill unused slots and contribute zero approvals and zero weight.

### Six-contract star verifier and controller

In the star verifier, [`QuorumRecursiveVerifier`](contracts/src/QuorumRecursiveVerifier.sol) is the hub. It parses the wire proof and dispatches directly to five stateless helper contracts via `STATICCALL`. It checks their runtime code hashes at construction and again during verification. All six contracts are storage-free.

See the [build profiles](foundry.toml) and the [runtime checker](scripts/check_runtime.py) for the 24,576-byte contract limit and cross-fork parity checks.

[`ZeroDkgQuorumController(verifier, initialRootHi, initialRootLo, initialPolicy)`](contracts/src/ZeroDkgQuorumController.sol) pins the verifier address and runtime code hash. At construction it rejects empty code and all `0xef`-prefixed bytecode, including EIP-7702 `0xef0100` and future `0xef`-prefixed indicators. It rechecks the code hash before authorization. Execution, cancellation and rotation bind the chain, controller, program, active roster and policy. Execution and cancellation share a nonce map that persists across rotations. `execute` reverts with `TargetHasNoCode()` when it carries calldata for an address without code, including precompiles, so the nonce stays unused. Plain value transfers with empty calldata are unaffected.

## Classical soundness budget

| Capacity | L0 | L1a | L1b | L2 | Composed |
|---:|---:|---:|---:|---:|---:|
| 16 | 111.569186 | 108.562954 | 102.928932 | 102.413398 | 101.578338 |
| 64 | 111.569186 | 108.562954 | 102.928659 | 102.413398 | 101.386772 |
| 128 | 111.569186 | 108.562954 | 102.927786 | 102.413398 | 101.165310 |

These classical interactive estimates use the blinded rate `(n + r)/(n B)`. The masking allowance adds one proximity term and a collision term for a fresh nonzero cubic challenge. The union includes lookup errors, every physical L0 slot and each L1a group. This accounting excludes signature forgery, hash attacks and Fiat–Shamir reduction losses. It gives no privacy or QROM bound.

## Scope and limitations

### Roster rotation

**The current quorum authorizes its successor.** Anyone can submit `rotateRoster(rotation, proof)` with a STARK proof of the current quorum's approval of the [13-word rotation preimage](PROFILE.md#outer-proof-and-canonical-wire). Its wire discriminant is `2`. The controller requires a valid successor policy with a strictly greater epoch, checks the inclusive validity window and consumes a separate sequential `rotationNonce` starting at zero. Old approvals expire on rotation, even if a later rotation restores the original root.

Initial and successor roots must be nonzero and contain six canonical big-endian Goldilocks limbs. **A canonical root alone cannot establish that the successor can sign.** Before requesting signatures, the coordinator must confirm key availability and use [`build_rotate_preimage`](crates/quorum-prover/src/wire.rs) to derive the root from the successor roster. [`Roster::meets_policy`](crates/quorum-air/src/roster.rs) checks unit weights in unweighted mode and threshold reachability within the new approval capacity. Skipping these off-chain checks can permanently lock the controller.

### Cryptographic assumptions

The proof and roster use Poseidon2-W12 over Goldilocks (`p = 2^64 - 2^32 + 1`). The roster uses all six output words (48 bytes). For an ideal digest with $p^6$ outputs the classical birthday and quantum BHT collision estimates are $3\log_2 p \approx 192$ and $2\log_2 p \approx 128$ bits, respectively. These estimates apply only to the roster hash. The proof system also uses [`K384`](../crates/pq-hash/src/k384.rs), a 384-bit hash formed from 32 bytes of one domain-separated Keccak-256 output and 16 bytes of another. Signatures use SHA-256 as instantiated in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

The table bounds the interactive proof and excludes signature forgery, hash attacks and Fiat-Shamir reduction losses in the quantum random oracle model. The standalone blinded quartic (`Fp4`) profile introduced in `v0.6.0` still reports **162.12 / 161.63 / 161.16** finite classical Johnson bits across capacities `16 / 64 / 128` in `v1.2.0` ([quartic wire specification](docs/fp4-wire.md)). `ZeroDkgQuorumController` and `ZeroDkgQuorumVerifierAdapter` use cubic `Fp3`. Separate ERC-8569 adapters serve [`Fp4Compact128`](examples/fp4-erc8569/README.md) and [Single-Statement L2](examples/single-l2-erc8569/README.md). The earlier [extension-field analysis](../docs/security-reduction.md) covers two proposed three-layer core profiles (`129.84` and `129.74` bits).

## Offline reproduction

As of `v1.2.0`, the default quorum profile uses the cubic `Fp3` program ID and proof wire format from `v0.5.1`. The standalone quartic (`Fp4`) profile uses shared field, transcript and FRI primitives from `crates/pq-field`, `crates/pq-hash`, and `crates/stark-core`. The `K384` transcript uses the `0x0f` tag to domain-separate quartic challenges. Use `codegen --fp4` to generate the Solidity evaluator sources and runtime constants under `quorum/`. [Quartic wire specification](docs/fp4-wire.md)

Run from the repository root with Rust 1.100.1, Foundry, Solidity 0.8.30 and cached dependencies. If the compiler is outside Foundry's cache, set `FOUNDRY_SOLC` to its absolute path. The Rust test verifies the committed proof without regenerating it.

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true
cargo test --release --manifest-path quorum/Cargo.toml --test quorum_e2e verify_committed_controller_fixture
```

On a clean checkout, run the [generator](crates/quorum-prover/src/codegen.rs) to stage shared Solidity imports under `quorum/target/solidity-deps`. The first command writes generated files under `quorum/target/`. The second checks the committed evaluator sources, constants and runtime hashes.

```sh
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  generate --out-dir quorum/target/generated
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  generate --out-dir quorum/contracts/src/generated --check
```

Build both profiles before running either suite. The [bytecode parity test](contracts/test/QuorumVerifierWire.t.sol) skips if either build is missing. The default profile targets Prague.

```sh
FOUNDRY_CONFIG=quorum/foundry.toml forge build --force --build-info --ast --sizes
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka forge build --force --build-info --ast --sizes
```

Run the Solidity suite on each fork. Append `-vv` to either command to print the gas and byte counts.

```sh
FOUNDRY_CONFIG=quorum/foundry.toml forge test --build-info --ast
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka forge test --build-info --ast
```

Recompute the soundness table and compare the two builds with the [runtime checker](scripts/check_runtime.py) using Python 3.10 or later.

```sh
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover -- security --all-capacities
python3 quorum/scripts/check_runtime.py --prague-out quorum/out \
  --osaka-out quorum/out-osaka --contracts-dir quorum/contracts
```
