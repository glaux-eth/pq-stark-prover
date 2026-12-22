# pq-stark-prover

A single Ethereum Mainnet transaction verified **128 NIST FIPS 205 (`SLH-DSA`) post-quantum signatures under one key over distinct synthetic operation hashes at 38,277 gas/signature**, including calldata. Raw verification costs about **982,517 gas/signature** in the model, or **25.7×** the Mainnet result. The signed transaction was **105,842 B**, about **9.5× smaller** than the **1,005,568 B** of raw signatures alone. [Mainnet transaction](https://etherscan.io/tx/0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32) · [Measurements](docs/evidence-v3.md) · [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)

In the raw `SLH-DSA-SHA2-128s` model, **17 signers** exceed Geth's **128 KiB** transaction pool cap and **18 signers** exceed EIP-7825's **16.78M gas** cap per transaction. [Raw cost model and limits](quorum/docs/security-council-profiles.md#modeled-transactions)

**Zero-DKG STARK Quorum** combines approvals from independent keys and eliminates distributed key generation (DKG). The model projects gas savings over raw verification from **5 signers (`t* = 5`)** through **128 signers**. The estimate uses the cost of the blinded two-approval proof at capacity 16 for every threshold. Higher capacities and off-chain quorum proving times remain unmeasured here. The blinded EVM quorum integrates through `IQuorumVerifier` (draft [ERC-8569](https://github.com/ethereum/ERCs/pull/2400), ERC-165 ID `0xcf61b5e4`). [Local quorum results](#zero-dkg-stark-quorum) · [Ethereum Magicians #30833](https://ethereum-magicians.org/t/30833) · [ethresear.ch #26464 (v0.4.0 figures)](https://ethresear.ch/t/zero-dkg-hash-only-post-quantum-threshold-quorums-on-todays-evm-4-69m-gas-t-5-break-even/26464)

The Mainnet FIPS 205 `SLH-DSA-SHA2-128s` proof profile has **101.42 bits of classical interactive Johnson soundness** (approximately 50.5 heuristic quantum bits under the QROM caveats in [`docs/security-reduction.md`](docs/security-reduction.md#24-recursive-knowledge-extraction-in-the-classical-rom-vs-fiat-shamir-qrom-caveats)). The hash-only STARK uses zero pairings, zero Groth16 and zero trusted setup. There are **zero crates.io dependencies across all four Rust workspaces (`Cargo.lock`, `quorum/Cargo.lock`, `fp4/Cargo.lock`, `lean-sphincs/Cargo.lock`)**. [Soundness bound](docs/evidence-v3.md#soundness) · [Workspace lockfile](Cargo.lock)

The batch verifier rechecks both evaluator runtime code hashes (`codehash`) on every proof verification. Two independent Keccak-256 implementations cross-check all **104 cases** in the header-negative corpus, including four controls. [Verifier source](contracts/src/SlhRecursiveBatchVerifier.sol) · [Header corpus cross-check](vectors/slh/header-negatives/cross_check.py)

**`v0.5.1` · Unaudited research software for testing only.** Johnson bounds cover classical proof soundness and exclude hash attacks and quantum reductions.

[Verify Mainnet](#verify-mainnet) · [Verify committed SLH-DSA proofs offline](#recursive-slh-dsa-batches) · [Local E2E](#local-e2e-verified-rust--foundry-pragueosaka) · [Research](#research--spec-stage) · [Repository map](#repository-map) · [Changelog](CHANGELOG.md)

## Live on Ethereum Mainnet

The frozen `v0.3.1` verifier checked 128 signatures over distinct synthetic operation hashes under one key in block `26640928`. The verification-only demo held no user funds. Verification used **3,097,972 gas** and the full transaction used **4,899,342 gas**. [Mainnet evidence](docs/evidence-v3.md#ethereum-mainnet-demonstration)

The deployed `SlhRecursiveBatchVerifier` runtime is **24,153 B**, **423 B** below the **24,576 B** EIP-170 limit. It uses two storage slots for the `WRAP` and `REC` evaluator addresses set at construction. Verification is stateless after deployment, with zero mutable user or batch state and no replay storage in the verifier. The demo aggregator records batches separately. [Verifier source](contracts/src/SlhRecursiveBatchVerifier.sol) · [Batch record](contracts/test/StarkBatchAggregatorSlh.sol)

<a id="verify-mainnet-in-10-seconds"></a>

### Verify Mainnet

Use Foundry's `cast` to check the deployment, receipt and batch record.

```sh
RPC_URL=https://ethereum-rpc.publicnode.com
VERIFIER=0xF54f7a39d4851849eb87039f0E59B0539dC6C7b9
AGGREGATOR=0xDecCafba613998cD227E9B9b01bad181ad19a7D5
TX=0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32
HEADER_HASH=0xf4633b385a8a6049d872c48e8b7df9220dd7653c789532d199964a052cfff0a7

cast codesize "$VERIFIER" --rpc-url "$RPC_URL"
cast codesize "$AGGREGATOR" --rpc-url "$RPC_URL"
cast receipt "$TX" status --rpc-url "$RPC_URL"
cast receipt "$TX" blockNumber --rpc-url "$RPC_URL"
cast receipt "$TX" gasUsed --rpc-url "$RPC_URL"
cast call "$AGGREGATOR" 'batches(bytes32)(bytes32,uint32,uint48)' \
  "$HEADER_HASH" --rpc-url "$RPC_URL"
cast parse-bytes32-string "0x$(cast tx "$TX" input --rpc-url "$RPC_URL" | cut -c 651-714)"
```

- `SlhRecursiveBatchVerifier` has **24,153 bytes** of runtime code and `StarkBatchAggregatorSlh` has **8,721 bytes**.
- The receipt shows `status = 1`, `blockNumber = 26640928` and `gasUsed = 4899342`.
- `batches(headerHash)` returns `merkleBatchRoot = 0xcc8ce829d4f517e4a382b5eee1d5b0350a023ecb874917c0c3c21c1711661470`, `opCount = 128` and `validUntil = 1797917929`.
- Calldata word 11 after the `submitBatch` selector is `daCommitment`. It decodes to `The owl flies at dusk of ECDSA`.

See the deployment records and replay commands for the signed transaction size and `verifyProof` trace. [Mainnet evidence](docs/evidence-v3.md#ethereum-mainnet-demonstration) · [Verifier on Etherscan](https://etherscan.io/address/0xF54f7a39d4851849eb87039f0E59B0539dC6C7b9#code) · [Demo aggregator on Etherscan](https://etherscan.io/address/0xDecCafba613998cD227E9B9b01bad181ad19a7D5#code)

## Local E2E Verified (Rust + Foundry Prague/Osaka)

### Zero-DKG STARK Quorum

Each member generates an independent key and signs the same action digest. A coordinator combines the approvals into one proof. The [four-layer STARK](quorum/README.md#four-layer-recursive-stark) checks each signature, verifies roster membership and counts each signer once. A `t-of-N` policy counts signers or sums their weights. No distributed key generation (DKG) is required.

Rust and Foundry verified the same blinded two-approval proof at capacity 16 under program ID `keccak256("glaux.quorum.stark.zk.v1")`. The Foundry controller test executed the action, rejected replay and checked rollback on target failure. Gas matched on Prague and Osaka. [Quorum tests and reproduction](quorum/README.md#offline-reproduction)

| Operation | Gas | Basis |
| --- | ---: | --- |
| `verifyQuorumProof` | 3,110,749 | Measured execution |
| `ZeroDkgQuorumController.execute` | 3,224,648 | Measured execution including verification and the target call |
| Fixture transaction | 4,900,324 | Actual calldata byte mix after a 2,800 gas refund |
| Worst-case transaction | 4,915,856 | All 104,388 bytes priced as nonzero, no refund (`29.3%` of the EIP-7825 gas cap) |

The [wire proof](quorum/vectors/quorum/controller-execute.bin) is **103,993 B** and the `execute` ABI calldata is **104,388 B**. The [estimated signed Type 2 transaction](quorum/README.md#proof-and-transaction-size) is **104,504 B** including the RLP envelope, below Geth's **128 KiB** transaction pool limit. Masking changes multiproof sibling sharing from proof to proof. With no sibling sharing, the execute wire is at most **123,289 B**. For the fixture action, this gives at most **123,684 B** of calldata. Larger target data adds its own ABI-padded length.

The model compares the 4,915,856 gas worst case with raw SLH-DSA transactions costing 3,951,068 gas for four signers and 4,933,585 for five. Holding the capacity-16 fixture proof size fixed, the blinded proof first saves gas at **`t* = 5`**, by 17,729 gas (at the 123,684 B no-sharing maximum, gas crossover moves to `t* = 6`). Raw signatures take 102,128 B for 13 signers and 109,984 B for 14, so the fixture proof first saves calldata at **`t* = 14`**.

| Threshold | Modeled raw SLH-DSA gas | Raw gas / quorum gas |
| --- | ---: | ---: |
| `9-of-12` | 8,863,653 | 1.8031× |
| `100-of-100` | 98,272,700 | 19.9910× |

Both ratios use the same capacity-16 fixture estimate. The raw `100-of-100` transaction exceeds both the gas and transaction pool limits. [Council cost model](quorum/docs/security-council-profiles.md) · [Comparison script](quorum/scripts/bench_quorum_comparison.py)

```sh
python3 -B quorum/scripts/bench_quorum_comparison.py \
  --quorum-proof-bytes 103993 --quorum-calldata-bytes 104388 \
  --quorum-verify-gas 3110749 --quorum-execute-gas 3224648
```

Prague and Osaka produce byte-identical batch and quorum verifier runtimes. The six quorum verifier contracts use **zero storage slots**, enforced by the quorum runtime checker. The separate controller holds the replay state. CI also requires identical Prague and Osaka runtimes, EIP-170 size and no `CLZ` opcode for the `delegated-owner`, `safe-9of12` and `fp4-bench` example builds. [Batch runtime check](contracts/check_runtime.py) · [Quorum runtime check](quorum/scripts/check_runtime.py) · [Example runtime check](quorum/scripts/check_example_runtime.py)

The controller prevents replay and authorizes roster or policy changes through permissionless, STARK-proven `ROTATE_TAG` rotations with sequential rotation nonces and strictly increasing epochs. These replace the former `ROSTER_ADMIN`. The roster root is a 48-byte `[Fp; 6]` Poseidon2 digest. Its ~128-bit quantum BHT collision estimate covers the roster hash only. The prover streams `C = 128` proofs through resumable checkpoints. See [off-chain proving](quorum/README.md#off-chain-proving) for proving stages and checkpoints. [Controller](quorum/contracts/src/ZeroDkgQuorumController.sol) · [Quorum profile](quorum/PROFILE.md)

**Claim boundary.** The `v0.5.1` quorum proof applies L0–L2 trace masks, salted Merkle leaves and FRI masking. It is an **unaudited research candidate for public signer-subset anonymity**, pending independent review of the recursive Fiat–Shamir simulator. There is **zero coordinator privacy**, and there is **no receipt-freeness or coercion resistance**. Classical Johnson soundness is **101.58 / 101.39 / 101.17 bits** at `C = 16 / 64 / 128`. [Claim boundary](quorum/docs/zk-blinding-spec.md#claim-boundary) · [Soundness budget](quorum/README.md#classical-soundness-budget)

### Safe 1.5.0 `9-of-12` and `IQuorumVerifier` (`0xcf61b5e4`)

The [adapter](quorum/examples/ZeroDkgQuorumVerifierAdapter.sol) advertises a single-method interface through ERC-165. `verifyQuorum(bytes32,bytes32,uint256,bytes)` takes the Keccak-256 hash of the packed 48-byte roster root, the action digest, the policy and the proof. The [ERC-1271 signers](quorum/examples/README.md) support Safe transaction hashes, domain-separated application hashes and canonical action digests from Zodiac modules.

The [worked council example](quorum/examples/safe-9of12/README.md) uses one contract owner. The roster commits to 12 members. The proof policy requires nine distinct approvals at capacity 16. Safe handles execution and the nonce.

A local Foundry test executes a Safe 1.5.0 transaction with a real nine-approval proof. It costs an estimated **5,349,394 gas**, or 5,364,514 with all calldata priced as nonzero and no refund, on both Prague and Osaka. Separate tests exercise the two-approval weighted proof through the direct-digest signer. The nine-approval controller proof is still pending. [Safe measurements](quorum/examples/safe-9of12/README.md#measured-safe-150-transaction) · [Direct-digest and binding tests](quorum/examples/safe-9of12/Safe9of12QuorumSigner.t.sol) · [Reproduction](quorum/examples/safe-9of12/README.md#reproduce)

## Research / Spec-stage

### Goldilocks⁴ (`Fp4`) and `K384`

The standalone `no_std` crate packs four canonical 64-bit coefficients into one 256-bit EVM word. K384 keeps 48-byte commitments. The live prover uses `Fp3`. The standalone [`GoldilocksExt4` benchmark](quorum/examples/fp4-bench/README.md) (`fp4-bench`) is checked bit for bit against the Rust golden vectors. Its `GoldilocksExt4Bench` runtime is **5,620 B** and identical on Prague and Osaka. The quorum verifier does not use it. [Field encoding](fp4/README.md#field-and-wire-format) · [K384 implementation](fp4/src/k384.rs) · [Solidity benchmark](quorum/examples/fp4-bench/README.md#measurements)

Changing the field alone projects **101.430 bits** for 128 signatures. The [130.423-bit schedule](docs/fp4-profile-spec.md#four-layer-slh-budget) also changes the query counts and blowups. It needs 9,728 L2 slots where 8,192 fit. At 24 L2 queries the [projected transaction](docs/fp4-profile-spec.md#proof-size-and-transaction-limits) reaches 150,552 B, above the 128 KiB pool limit.

### `leanSPHINCS` Recursion

The [Rust verifier](lean-sphincs/README.md#verification-and-trace) supports Keccak-256 and SHAKE256 padding. The [L0 AIR](lean-sphincs/docs/lean-sphincs-air-spec.md) proves one signature verification. L1a aggregates four L0 proofs, and L1b groups 4, 16 or 32 L1a proofs for batches of 16, 64 or 128 signatures.

The [full replay test](lean-sphincs/README.md#recursive-verification) proves and verifies L1a, then checks the L1b witness. It stops before proving L1b. The outer AIR and bridge codec remain open, so this stack has no EVM batch verifier yet.

### `quorum-zk` Blinding

The Rust primitives implement trace masks, salted Merkle leaves and FRI blinding. In `v0.5.1` the quorum prover applies them from L0 to L2, and the Solidity verifier checks the salted openings and masked DEEP equality on-chain. The coordinator still sees who signed. Any public signer-subset anonymity claim waits on the [exit criteria](quorum/docs/zk-blinding-spec.md#exit-criteria-before-any-public-anonymity-claim), including independent review of the recursive Fiat–Shamir simulator. [Rust primitives](quorum/crates/quorum-zk/src/lib.rs) · [Blinding specification](quorum/docs/zk-blinding-spec.md)

## Repository Map

| Path | Start here for |
| --- | --- |
| [`crates/`](crates/) · [`xtask/`](xtask/) | Rust prover and CLI, code generation and benchmarks |
| [`contracts/`](contracts/) | Solidity batch verifiers, Foundry tests and gas checks |
| [`quorum/`](quorum/) · [`quorum/examples/`](quorum/examples/) | Threshold proofs, controller, Safe and Zodiac signers |
| [`lean-sphincs/`](lean-sphincs/) | Signature verification, Keccak proofs and recursion |
| [`fp4/`](fp4/) | Quartic arithmetic, K384 transcript and Johnson estimator |
| [`docs/`](docs/) · [`vectors/`](vectors/) | Protocol specifications, measurements, fixtures and negative cases |

## Try it

> **Legacy / Experimental · P2SPX v1.** For the FIPS 205 Mainnet profile, start with [Recursive SLH-DSA batches](#recursive-slh-dsa-batches).

These examples use `P2SPX-C-GL8-128s`. The [Solidity verifier](contracts/src/P2SpxBatchVerifier.sol) accepts [v1 proofs](docs/wire-format.md) of one to four P2SPX-C-GL8-128s signatures, including two-signer operations. The [batch AIR](docs/air.md) binds keys and messages to the scheme 3 ERC-4337 statement. A fixed-column Merkle commitment lets both verifiers check the program without rebuilding its 65,536 rows.

The P2SPX security proof is pending. See the [scheme specification](docs/scheme.md) for the encoding, verification cost and test vector. The Solidity contracts are unaudited.

The prover uses `no_std` with `alloc` and supports optional `std` parallelism. With Rust 1.100.1 installed, build and test offline.

```sh
cargo test --workspace --release --offline -- --include-ignored
cargo build --release --offline -p pqsp-cli
target/release/pqsp bench --count 4
```

The example below uses a public test seed. The CLI accepts seeds on the command line and `keygen` prints the seed in its JSON output. Use test inputs only.

```sh
seed=4242424242424242424242424242424242424242424242424242424242424242
msg=abababababababababababababababababababababababababababababababab
target/release/pqsp keygen --seed "$seed"
signed=$(target/release/pqsp sign --seed "$seed" --msg "$msg")
```

With `jq` available, extract the two hex strings and verify the signature.

```sh
pk=$(printf '%s' "$signed" | jq -r .pk)
sig=$(printf '%s' "$signed" | jq -r .sig)
target/release/pqsp verify --pk "$pk" --msg "$msg" --sig "$sig"
```

A valid signature produces `{"valid":true,"perm_count":2042}` and exit status zero. The benchmark reports mean milliseconds for key generation, signing with the cached top tree, and verification.

## Recursive SLH-DSA batches

The frozen `v0.3.1` verifier checks four-layer (`L0 -> L1a -> L1b -> L2`) recursive proofs of NIST FIPS 205 `SLH-DSA-SHA2-128s` signatures with `16`, `64`, or `128` signature slots. With Rust 1.100.1, verify the committed proof bundles and their decoded records offline from the repository root. [Solidity verifier](contracts/src/SlhRecursiveBatchVerifier.sol) · [Reproduction details](docs/evidence-v3.md#reproduction)

```sh
cargo run --release --offline -p xtask -- slh-recursive-vectors --check
```

Supply one raw Pure signature per key in SLH bridge record order. The CLI pads the batch and binds `publicInputsHash = keccak256(proof[0..352])` in the outer K384 transcript.

```sh
target/release/pqsp prove-slh-recursive --bridge batch-slh.bridge --signatures signatures.bin --out batch-slh.proof
target/release/pqsp verify-slh-recursive --proof batch-slh.proof --public-inputs-hash "$PUBLIC_HASH" --program-id "$SLH_PROGRAM_ID"
```

### Off-chain prover performance & reproducibility

The `--repeat` benchmark pads **one signature** to each capacity. It reuses one `L0` proof and one `L1a` proof, then proves and verifies `L1b` and `L2` at full capacity. **Full-batch proving benchmarks with distinct keys remain open.** The timings and peak RAM below cover only `--repeat`.

Wall time includes setup and native verification on an 8-core Apple M1 Pro (16 GiB RAM, macOS arm64, Rust 1.100.1).

| Padded slots (`--n`) | Wall time | Max RSS | Peak footprint |
| ---: | ---: | ---: | ---: |
| 16 | 345.38 s | 2.21 GiB | 3.74 GiB |
| 64 | 393.50 s | 2.03 GiB | 3.74 GiB |
| 128 | 498.32 s | 4.09 GiB | 5.74 GiB |

Run from the workspace root with `--n 16`, `--n 64` or `--n 128`. See [per-layer timings](docs/evidence-v3.md#off-chain-prover-timing-and-memory) and [macOS memory reporting](docs/evidence-v3.md#reproduction).

```sh
cargo run --release --offline -p xtask -- bench-slh-recursion --n 128 --repeat
```

### Local gas benchmarks

For the [Prague and Osaka fixtures](docs/evidence-v3.md#isolated-gas), gas per signature is the effective submission gas divided by the number of real signatures (`N`), rounded up.

| `N` | Fixture | Padded slots (`M`) | Distinct `L0` / `L1a` proofs | `verifyProof` gas | Effective submission gas | Gas/sig | Type 2 RLP bytes |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | `entrypoint.bin` | 16 (4) | 1 / 1 | 2,807,692 | 4,480,292 | 4,480,292 | 98,104 |
| 1 | `n16.bin` | 16 (4) | 1 / 1 | 2,795,196 | 4,486,872 | 4,486,872 | 99,288 |
| 5 | `n5.bin` | 16 (4) | 5 / 2 | 2,807,979 | 4,500,149 | 900,030 | 99,320 |
| 16 | `n16-distinct.bin` | 16 (4) | 16 / 4 | 2,822,155 | 4,537,513 | 283,595 | 100,696 |
| 64 | `n64.bin` | 64 (16) | 64 / 16 | 2,953,875 | 4,684,555 | 73,197 | 101,592 |
| 128 | `n128.bin` | 128 (32) | 128 / 32 | 3,110,856 | 4,940,029 | 38,594 | 107,544 |

Both Prague and Osaka passed all four release limits. The [`SlhRecursiveBatchVerifier` runtime](docs/evidence-v3.md#deployed-bytecode) is 24,153 B, leaving 423 B under EIP-170 (24,576 B). The [SLH recursion specification](docs/slh-recursion.md#proof-geometry) gives the classical Johnson bounds for each capacity.

### Header negative corpus

The corpus holds 104 cases across four pinned fixtures (`n5`, `n16`, `n64`, `n128`). Each fixture has one control and 25 mutations. Each mutation XORs one mask into one ABI word of the 352-byte `BatchHeader` prefix. The Solidity test replays every case on both entry points. [Header corpus](vectors/slh/header-negatives/cases.json) · [Solidity test](contracts/test/SlhRecursiveVerifierHeaderNegatives.t.sol)

- `verifyProof(keccak256(mutated[0..352]), mutated)` must return `false`, and so must the stale pinned hash with the mutated proof.
- `submitBatch` receives the same 352 bytes as raw calldata, so dirty words reach the ABI decoder. The revert data must match the recorded bytes exactly.

| Cases per fixture | Mutation | Expected `submitBatch` revert |
| --- | --- | --- |
| `control` | none | none, the batch registers and `verifyProof` returns `true` |
| `<field>-flip` for all 11 words | XOR `0x02` into the low byte | `InvalidHeader(1)` version, `(2)` chainId, `(3)` entryPoint, `(4)` aggregator, `(5)` programId, `(8)` opCount above 128 (`n128` only), otherwise `InvalidBatchProof()` |
| `<field>-dirty-low` for `version`, `chainId`, `entryPoint`, `aggregator`, `batchSeq`, `opCount`, `validUntil` | set the lowest bit above the type width (bit 32, 64, 160 or 48) | empty revert data from the calldata ABI validator |
| `<field>-dirty-top` for the same seven slots | set bit 255 | empty revert data from the calldata ABI validator |

`submitBatch` runs against an aggregator at the pinned `aggregator` address, with the pinned chain ID and entry point, one day before the pinned `validUntil`. The generator models `_checkHeader` in that context and also records the mutated `publicInputsHash` from a pure Python Keccak-256. The test recomputes the hash in Solidity and requires both values to match. These commands regenerate or check the corpus without third-party packages.

```sh
python3 vectors/slh/header-negatives/gen_header_negatives.py
python3 vectors/slh/header-negatives/gen_header_negatives.py --check
```

CI also runs [`cross_check.py`](vectors/slh/header-negatives/cross_check.py). It requires the regenerated file to be byte-identical and hashes every mutated header on two independent paths, the pure Python Keccak-256 and `cast keccak`, against the recorded values.

## Recursive P2SPX batches

> **Legacy / Experimental · P2SPX v2** has been superseded by FIPS 205 [`SLH-DSA-SHA2-128s`](#recursive-slh-dsa-batches). The P2SPX security proof is pending. For the 38,277 gas/signature result, see [Mainnet](#live-on-ethereum-mainnet).

The [v2 verifier](contracts/src/P2SpxRecursiveBatchVerifier.sol) accepts [recursive proofs](docs/recursion.md) with 16, 64 or 128 signature slots. Supply a [v2 bridge](docs/wire-format-v2.md) and one raw signature per key in record order. The CLI pads the batch internally. The outer K384 transcript binds `publicInputsHash = keccak256(proof[0..352])` before the L1 state. The CLI computes this hash and checks it against `--public-inputs-hash` when supplied. Use an independently obtained value to verify a specific header.

```sh
target/release/pqsp prove-recursive --bridge batch-v2.bin --signatures signatures.bin --out batch-v2.proof
target/release/pqsp verify-recursive --proof batch-v2.proof --public-inputs-hash "$PUBLIC_HASH" --program-id "$PROGRAM_ID"
```

All four [fixtures](vectors/v2) passed native verification and the mock v0.7 EntryPoint tests on Prague and Osaka. The five-signature fixture includes a two-key operation and repeats the last pair to fill 16 slots.

At 128 signatures, verification used 3,070,482 gas. The encoded submission occupied 107,800 bytes and cost 4,904,109 gas, or 38,314 per signature rounded up. Both forks passed all four limits. The recursive verifier runtime measures 24,203 bytes, leaving 373 bytes under EIP-170. The classical Johnson union bound is 101.027347 bits at this capacity with 512× blowup, 17 distinct queries and 29 grinding bits. See the [measurements](docs/evidence-v2.md), [security assumptions](docs/security-budget.md), and [cryptographic security analysis](docs/security-reduction.md).

## V1 batch proofs

> **Legacy / Experimental · P2SPX v1** has been superseded by FIPS 205 [`SLH-DSA-SHA2-128s`](#recursive-slh-dsa-batches). The P2SPX security proof is pending. The **~62-bit Johnson bound** for the query phase and **6.2–6.9M gas** per `verifyProof` call apply only to v1.

Create and verify a single-signer test proof with the public seed above. The optional `--user-op-hash` sets the 32-byte operation hash before the bridge computes the signing digest. The example uses the header commitments returned by the demo. In an application, supply independently trusted public inputs and program ID.

```sh
pqsp=target/release/pqsp
report=$("$pqsp" prove --seed "$seed" --out target/demo.proof)
"$pqsp" verify-batch --proof target/demo.proof \
  --public-inputs-hash "$(printf '%s' "$report" | jq -r .public_inputs_hash)" \
  --program-id "$(printf '%s' "$report" | jq -r .program_id)"
"$pqsp" bench-stark --slots 1
"$pqsp" bench-stark --slots 4
```

For external inputs, supply the packed binary bridge and one concatenated 7,368-byte signature per signer in bridge order. Padding happens internally. Both proving commands verify the generated proof and write raw bytes with `--out` or include proof hex in the JSON report if omitted.

```sh
target/release/pqsp prove-batch --bridge batch.bin --signatures signatures.bin --out batch.proof
```

The default `verify-batch` command accepts only `V1` (FRI-16, blowup `B = 16`, `q = 19` distinct queries, 24 grinding bits). The [FRI query and grinding budget](docs/wire-format.md#fri-security-budget) depends on the decoding assumption.

| Up-to-capacity heuristic | Proven Johnson bound |
| --- | --- |
| **~100 bits conjectured** (`19 * 4 + 24`) | **~62 bits** (`19 * 2 + 24`) |

These estimates cover the query phase only. Targeting at least 100 bits in the Johnson regime requires more queries or a larger blowup, for example `q = 38` at `B = 16` or `q = 31` at `B = 32`. Proofs have no zero-knowledge masking.

For tests only, building `pqsp-cli` with `--features insecure-fast-test` enables `--fast` on both proving and verification commands. This profile has only ~38 conjectured bits. The extended three- and four-signer test is ignored by default.

Benchmark times exclude key generation and signing. Peak trace cells count the base trace and its simultaneous coset extension, excluding Merkle trees and polynomial scratch space.

## V1 EVM verification

> **Legacy / Experimental · P2SPX v1.** For the FIPS 205 results, see [Mainnet](#live-on-ethereum-mainnet) and [local gas benchmarks](#local-gas-benchmarks).

The runtime artifacts are byte-identical across Prague and Osaka. Deployed code measures 14,264 bytes for `P2SpxBatchVerifier` and 9,482 bytes for `P2SpxAirEval`.

All [four Rust vectors](vectors/v1/manifest.json) ran through registration and execution on the mock v0.7 EntryPoint. Gas matched across forks. The E2E total sums `submitBatch` and `handleAggregatedOps`. Registration already includes verification.

| Ops | Signers | Padded slots | Proof bytes | `verifyProof` gas | `submitBatch` gas | `handleAggregatedOps` gas | E2E gas |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 1 | 76,026 | 6,220,586 | 6,301,970 | 67,373 | 6,369,343 |
| 1 | 2 | 2 | 81,279 | 6,618,247 | 6,702,222 | 67,834 | 6,770,056 |
| 3 | 3 | 4 | 82,538 | 6,814,177 | 6,898,800 | 198,975 | 7,097,775 |
| 4 | 4 | 4 | 85,088 | 6,904,322 | 6,990,243 | 264,189 | 7,254,432 |

See [measurements and reproduction steps](docs/evidence.md) for native timing, calldata costs, runtime sizes and test conditions. With Foundry 1.7.1 and solc 0.8.28 cached locally, run the verifier tests from `contracts/`.

```sh
forge test --offline -vv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka -vv
```

Deploy `P2SpxAirEval` first. The verifier constructor checks its runtime hash and pins its address. Supply the trusted program ID, scheme 3, blowup 16, query count 19, grinding bits 24, the three [generated roots](contracts/src/generated/P2SpxPrecomputed.sol) in N = 1, 2, 4 order and the evaluator address. The constructor requires those exact roots, at least 19 queries and 24–32 grinding bits. The deployed parameters must match the prover. The verifier returns a boolean. The aggregator enforces chain, deployment and expiry checks.

## Statement bridge

The [bridge](crates/bridge/src/erc4337_glaux_v1) reproduces the aggregator's scheme 1 commitment vectors. Packed statement records use scheme 3 and carry one or two 33-byte P2SPX public keys per operation. Reconstruction checks the header commitment, program ID, key ordering and batch root, then returns ordered public key and digest pairs for signature verification.

## Related projects

- [glaux](https://github.com/glaux-eth/glaux) for Ethereum smart accounts and post-quantum authorization.
- [slh-dsa-verifier](https://github.com/glaux-eth/slh-dsa-verifier) for direct Solidity verification of SLH-DSA.
- [fips205-evm-bench](https://github.com/glaux-eth/fips205-evm-bench) for direct-verification gas benchmarks.
- [glaux-eth](https://github.com/glaux-eth) for the organization profile.

[MIT license](LICENSE) · [Security reports](SECURITY.md)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

AI tools assisted with implementation and review.
