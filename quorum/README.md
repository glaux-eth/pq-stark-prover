# Zero-DKG STARK Quorum for post-quantum SLH-DSA multisigs on Ethereum

Zero-DKG uses a four-layer STARK to prove that enough independent `SLH-DSA-SHA2-128s` signers approved an action. Each member generates a key and signs the action digest independently. A coordinator combines the approvals into one proof that meets a threshold by signer count or by total weight. The design requires no distributed key generation (DKG), pairings or trusted setup. Potential uses include rollup security councils and Safe/Zodiac integrations.

## Status

**Unaudited research prototype.** The transparent profile has **no zero-knowledge blinding**. The coordinator sees who signed. Public signer anonymity is future work. Do not use this prototype to authorize real funds.

The v2 profile supports approval capacities `C = 16 / 64 / 128` with **101.82 / 101.64 / 101.42 bits** of proven classical Johnson soundness, respectively.

All six Solidity verifier contracts and `ZeroDkgQuorumController` are wired together. [QuorumRuntime.sol](contracts/src/generated/QuorumRuntime.sol) pins the compiled runtime code hashes of the five helpers. The controller pins the verifier's runtime code hash at deployment.

Rust and Foundry verified the same **99,217 B** four-layer [controller proof](vectors/quorum/controller-execute.bin). The Rust test [`verify_committed_controller_fixture`](crates/quorum-prover/tests/quorum_e2e.rs) also checks the [fixture metadata](vectors/quorum/controller-execute.json). [Foundry](contracts/test/QuorumFullE2E.t.sol) executed the action, rejected replay and checked rollback on target failure. The [rotation suite](contracts/test/QuorumRotationE2E.t.sol) uses a wire-only verifier for successful transitions and the recursive verifier to check rejection of a repackaged execute proof. No rotation-specific STARK fixture has been generated yet.

The [quorum GitHub Actions workflow](../.github/workflows/quorum.yml) checks the isolated [Rust workspace](Cargo.toml), Python scripts and Solidity builds for Prague and Osaka. CI verifies the committed proof. The [off-chain proving benchmark](#off-chain-proving-benchmark) generates a fresh proof separately.

## Why aggregate signatures?

Against direct Solidity verification of raw SLH-DSA signatures, the quorum proof saves total gas starting at **5 signers** and calldata starting at **13 signers**. The two thresholds differ because each raw signature adds both verification work and 7,856 bytes.

### Measured EVM gas and transaction size

The [end-to-end test](contracts/test/QuorumFullE2E.t.sol) uses two active approvals at capacity 16. The controller sends one wei to a test target with the six bytes `quorum`. The test measures execution gas and computes transaction gas from the ABI-encoded call under [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623).

| Operation | Gas on Prague and Osaka |
| --- | ---: |
| `ZeroDkgQuorumController.execute` execution, including verification and the target call | 3,103,691 |
| `execute` transaction, worst-case all-nonzero calldata with no refund | **4,718,611** |

The conservative estimate is `3,103,691 + 21,000 + 16 × 99,620 = 4,718,611` gas, **28.1%** of [EIP-7825's 16,777,216 gas cap](https://eips.ethereum.org/EIPS/eip-7825). It exceeds the all-nonzero calldata floor of `21,000 + 40 × 99,620 = 4,005,800` gas.

Verification-only gas and transaction gas at the actual byte mix have not been re-measured for v2. With the earlier v1 fixture, a 100,177 B wire proof in 100,580 B of calldata with 1,077 zero bytes, `verifyQuorumProof` took 2,966,670 gas and `execute` took 3,095,137 gas, for a transaction total of `3,095,137 + 1,617,356 - 19,900 = 4,692,593` gas.

| Encoding | Size | Contents |
| --- | ---: | --- |
| Wire proof | 99,217 B | 112 B statement, 1 B discriminant, 448 B action preimage, 8,984 B L1b context and 89,672 B L2 proof |
| `execute` calldata | 99,620 B | 4 B selector, nine ABI head words, two length words, 32 B padded target data and 99,232 B padded proof |
| Signed Type 2 transaction | **99,736 B** | Calldata plus 116 B for the [RLP envelope](../contracts/test/E2EAggregatorEntryPointV2.t.sol) |

The signed transaction fits under [Geth's 128 KiB transaction pool limit](https://github.com/ethereum/go-ethereum/blob/master/core/txpool/legacypool/legacypool.go) for devp2p propagation, with 31,336 B to spare.

### Break-even against raw signatures

The comparison assumes **856,821 execution gas** per [SLH-DSA-SHA2-128s signature](../crates/slh-dsa/README.md) for [slh-dsa-verifier](https://github.com/glaux-eth/slh-dsa-verifier). The [fips205-evm-bench results](https://github.com/glaux-eth/fips205-evm-bench/blob/main/reports/reproduction.md) show how verification cost varies by signature.

For `t` signers, the raw transaction carries only the signatures, with all bytes priced as nonzero. This excludes application logic, keys and ABI overhead. Total raw gas is `21,000 + t × (856,821 + 16 × 7,856) = 21,000 + 982,517 × t`.

| Comparison | First signer count | Boundary |
| --- | ---: | --- |
| Total gas | **`t* = 5`** | Four signatures cost 3,951,068 gas. Five cost 4,933,585 gas versus 4,718,611 for the quorum. |
| Calldata | **`t* = 13`** | 12 signatures take 94,272 B. 13 take 102,128 B versus 99,620 B for `execute`. |
| 128 KiB propagation limit | **17** | 16 signatures take 125,696 B. 17 take 133,552 B before the transaction envelope, exceeding 131,072 B. |
| EIP-7825 gas cap | **18** | 17 signatures cost 16,723,789 gas. 18 cost 17,706,306 gas. |

### Council and committee examples

Each row assumes exactly the required number of signers and uses **4.72M gas / 99.7 KB** as the quorum reference. Only the capacity-16 fixture was measured. Proof length, capacity and target execution can change the actual cost. The council names illustrate thresholds.

The size columns give signed Type 2 transaction bytes for raw signatures, including the RLP envelope. The two draft [leanSPHINCS parameter sets](https://github.com/ethereum/lean-sphincs/pull/90) use 5,646 B per 144-bit signature and 6,772 B per 160-bit signature. The gas ratio divides raw SLH-DSA gas by the quorum estimate.

| Threshold | Raw SLH-DSA gas | Gas ratio | SLH-DSA (B) | leanSPHINCS 144-bit (B) | leanSPHINCS 160-bit (B) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 3-of-5 | 2.97M | 0.63x | 23,682 | 17,052 | 20,430 |
| 8-of-11 (Base-style) | 7.88M | 1.67x | 62,962 | 45,282 | 54,290 |
| 9-of-12 (Arbitrum-style) | 8.86M | **1.88x** | 70,820 | 50,928 | 61,062 |
| 10-of-13 (Optimism-style) | 9.85M | 2.09x | 78,676 | 56,574 | 67,836 |
| 16-of-21 | 15.74M | 3.34x | 125,812 | 90,452 | 108,468 |
| 20-of-32 | 19.67M | 4.17x | 157,236 | 113,036 | 135,556 |
| 64-of-128 | 62.90M | 13.33x | 502,900 | 361,460 | 433,524 |
| 100-of-100 | 98.27M | **20.8x** | 785,716 | 564,716 | 677,316 |

At **20-of-32**, raw SLH-DSA exceeds both the size and gas limits. The draft 160-bit leanSPHINCS transaction also exceeds 128 KiB at just over 135.5 KB. At **100-of-100**, all three raw schemes exceed both limits. Even the smallest raw payload incurs an EIP-7623 floor of `21,000 + 40 × 564,600 = 22,605,000` gas under the all-nonzero assumption.

## Off-chain proving benchmark

[`verify_committed_controller_fixture`](crates/quorum-prover/tests/quorum_e2e.rs) reads the weighted controller fixture, verifies it, rejects tampered inputs and compares metadata. It never generates a proof.

The following [`quorum-prover bench`](crates/quorum-prover/src/bench.rs) command signs a synthetic execute action with two distinct deterministic test keys, proves a **2-of-2 unweighted** quorum at capacity 16 and verifies the fresh wire proof in Rust. Run from the repository root with Rust 1.100.1.

```sh
cargo run --release --offline --locked --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  bench --capacity 16 --approvals 2 --roster-size 2 --json
```

The stage timers exclude key generation, roster setup and wire encoding. L0 includes sequential signing and proving. L1 includes approval checks and the L1a and L1b proofs. `verify_ms` covers the final wire verification. Adding `--skip-l2` stops after L1b and verifies that certificate instead, with `null` for L2 time and wire size.

`peak_rss_kib` covers the prover process, including setup. Linux reads `VmHWM`. macOS samples `ps` every 250 ms and can miss brief peaks. A `null` value means the measurement was unavailable.

### One measured run

On an 8-core Apple M1 Pro with 16 GB RAM (macOS 27.2.1 arm64, Rust 1.100.1, release build at `4965498`), the fresh **99,601 B** proof verified. This historical v1 benchmark uses a different roster, policy and wire format from the v2 **99,217 B** weighted controller proof. Other tests ran concurrently during part of this single run.

| Stage | Elapsed (ms) |
| --- | ---: |
| L0 preprocessing | 18,522.175 |
| L0 signing and proving, two approvals | 253,326.709 |
| L1 cache construction | 6,755.972 |
| L1a + L1b fold | 166,875.303 |
| L2 wrap | 39,678.223 |
| Wire verification | 8.380 |

The timed stages sum to **485.167 s**. Peak RSS was **2,541,649,920 B (2.37 GiB)**. The sandbox blocked `ps`, so the CLI returned `peak_rss_kib: null`. The commands below built the release binary with the fixture test and measured the prover as Python's only child. On macOS, `ru_maxrss` is in bytes. Compilation and fixture verification ran outside the measurement.

```sh
export CARGO_NET_OFFLINE=true
cargo test --release --locked --manifest-path quorum/Cargo.toml --test quorum_e2e verify_committed_controller_fixture
python3 -B -c '
import resource, subprocess
subprocess.run(["quorum/target/release/quorum-prover", "bench", "--capacity", "16", "--approvals", "2", "--roster-size", "2", "--json"], check=True)
print("ru_maxrss_bytes", resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
'
```

Timing and peak RSS for generating the weighted fixture, larger rosters and full-capacity quorums remain open.

## Architecture

### Four-layer recursive STARK

| Layer | What it proves |
| --- | --- |
| L0 · `SlhAir` | One Pure SLH-DSA signature is valid for its public key and message. |
| L1a · `QuorumFoldAir` | A four-slot group verifies its L0 proofs, checks each active signer's roster membership and action digest, and emits a group summary. |
| L1b · `QuorumL1bAir<M>` | The fold verifies the group proofs for a common statement and enforces the count or weight threshold. `M` is the group count and `C = 4M` is the approval capacity. |
| L2 · `QuorumWrapAir` | The outer proof checks the L1b commitment openings, DEEP consistency and FRI folds for the EVM verifier. |

The v2 statement packs a 48-byte root, a 32-byte action digest and the unchanged 32-byte policy into 112 bytes. The controller stores the full root as `bytes32 rosterRootHi` and `bytes16 rosterRootLo`. The [ERC-8569 adapter](examples/ZeroDkgQuorumVerifierAdapter.sol) preserves selector `0xcf61b5e4` by checking a 32-byte Keccak commitment to the first 48 proof bytes. Each signer includes both root parts in its typed preimage. Migrate by rebuilding the roster and paths, deploying the v2 verifier and obtaining fresh signatures.

The [roster](PROFILE.md#roster) is a 128-leaf Poseidon2-W12 Merkle tree. Occupied leaves bind each signer's `keyId` to its weight, are sorted by `keyId`, and are followed by empty leaves. L1a requires strictly increasing IDs within a group. L1b requires each nonempty group's minimum ID to exceed the preceding maximum. Together those constraints prevent double-counting across the entire quorum. Dummy proofs fill unused slots and contribute zero approvals and zero weight.

### Six-contract star verifier and controller

In the star verifier, [`QuorumRecursiveVerifier`](contracts/src/QuorumRecursiveVerifier.sol) is the hub. It parses the wire proof and dispatches directly to five stateless helper contracts via `STATICCALL`. It checks their runtime code hashes at construction and again during verification. All six contracts are storage-free.

Both [Solidity 0.8.30 build profiles](foundry.toml) produce the same runtime sizes. Each contract fits within [EIP-170's 24,576-byte limit](https://eips.ethereum.org/EIPS/eip-170).

| Verifier contract | Runtime size | Role |
| --- | ---: | --- |
| `QuorumRecursiveVerifier` | 5,813 B | Wire validation and helper dispatch |
| `QuorumTranscriptAndFri` | 19,941 B | Transcript replay and outer FRI checks |
| `QuorumWrapBinding` | 12,999 B | Bind the statement and L1b context to the wrap AIR |
| `QuorumWrapAirEval` | 11,942 B | Check the L2 AIR identity |
| `QuorumRecAirEval` | 21,577 B | Evaluate the recursive portion of the L1b AIR |
| `QuorumFoldEval` | 4,588 B | Complete the L1b AIR identity with the quorum fold constraints |

[`ZeroDkgQuorumController(verifier, initialRootHi, initialRootLo, initialPolicy)`](contracts/src/ZeroDkgQuorumController.sol) pins the verifier address and runtime code hash. It rejects empty or `0xef01`-prefixed code at construction and rechecks the code hash before authorization. Execution, cancellation and rotation bind the chain, controller, program, active roster and policy. Execution and cancellation share a nonce map that persists across rotations.

## Classical soundness budget

Layer and union figures are proven finite classical Johnson soundness bounds in bits. The [union bound](crates/quorum-air/src/security.rs) includes lookup terms and counts every physical L0 slot and L1a group, including padding. [Wrap slots](crates/quorum-air/src/wrap.rs) count the permutation slots used per L1b query in L2.

| Capacity `C` | L0 | L1a | L1b | L2 | Union | Wrap slots per query |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 111.837583 | 108.897418 | 103.242077 | 102.602516 | 101.820606 | 199 |
| 64 | 111.837583 | 108.897418 | 103.241732 | 102.602516 | 101.637526 | 227 |
| 128 | 111.837583 | 108.897418 | 103.240629 | 102.602516 | 101.424580 | 235 |

## Scope and limitations

### Roster rotation

**The current quorum authorizes its successor.** Anyone can submit `rotateRoster(rotation, proof)` with a STARK proof of the current quorum's approval of the [13-word rotation preimage](PROFILE.md#outer-proof-and-canonical-wire). Its wire discriminant is `2`. The controller requires a valid successor policy with a strictly greater epoch, checks the inclusive validity window and consumes a separate sequential `rotationNonce` starting at zero. Old approvals expire on rotation, even if a later rotation restores the original root.

Initial and successor roots must be nonzero and contain six canonical big-endian Goldilocks limbs. **A canonical root alone cannot establish that the successor can sign.** Before requesting signatures, the coordinator must confirm key availability and use [`build_rotate_preimage`](crates/quorum-prover/src/wire.rs) to derive the root from the successor roster. [`Roster::meets_policy`](crates/quorum-air/src/roster.rs) checks unit weights in unweighted mode and threshold reachability within the new approval capacity. Skipping these off-chain checks can permanently lock the controller.

### Signer privacy

The controller receives the proof, the public statement (`rosterRoot`, `actionDigest`, `policyWord`) and the ABI action, cancellation or rotation preimage. Calldata omits explicit signer identities, raw signatures and roster paths. A coordinator collecting signatures sees who signed. Proof commitments and openings depend on the signer witness, so the transparent profile offers no formal guarantee of public signer anonymity.

### Cryptographic assumptions

The proof and roster use Poseidon2-W12 over Goldilocks (`p = 2^64 - 2^32 + 1`). The roster uses all six output words (48 bytes). For an ideal digest with $p^6$ outputs the classical birthday and quantum BHT collision estimates are $3\log_2 p \approx 192$ and $2\log_2 p \approx 128$ bits, respectively. These estimates apply only to the roster hash. The proof system also uses [`K384`](../crates/pq-hash/src/k384.rs), a 384-bit hash formed from 32 bytes of one domain-separated Keccak-256 output and 16 bytes of another. Signatures use SHA-256 as instantiated in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

The table bounds the interactive proof and excludes signature forgery, hash attacks and Fiat-Shamir reduction losses in the quantum random oracle model. A future quartic extension field (`Fp4`) profile targets **>= 128 bits** of proven classical Johnson soundness. The [extension-field analysis](../docs/security-reduction.md) gives 129.84 and 129.74 bits for two proposed three-layer core profiles. The four-layer quorum would need its own bound.

## Offline reproduction

The quorum workspace uses the frozen `pq-stark-prover` core at commit `7131cb2`. The v2 changes are confined to `quorum/`.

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
