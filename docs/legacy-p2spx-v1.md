# Legacy P2SPX v1 CLI and EVM verification

> **Legacy / P2SPX v1.** Superseded by the FIPS 205 Mainnet profile (`SLH-DSA-SHA2-128s`); see [SLH-DSA recursion](slh-recursion.md), [v3 measurements](evidence-v3.md), and the [Mainnet results](../README.md#live-on-ethereum-mainnet). The P2SPX security proof is pending. The **~62-bit Johnson bound** for the query phase and **6.2–6.9M gas** per `verifyProof` call apply only to v1.

These examples use `P2SPX-C-GL8-128s`. The [Solidity verifier](../contracts/src/P2SpxBatchVerifier.sol) accepts [v1 proofs](wire-format.md) of one to four P2SPX-C-GL8-128s signatures, including two-signer operations. The [batch AIR](air.md) binds keys and messages to the scheme 3 ERC-4337 statement. A fixed-column Merkle commitment lets both verifiers check the program without rebuilding its 65,536 rows.

See the [scheme specification](scheme.md) for the encoding, verification cost and test vector. The Solidity contracts are unaudited.

## Build and single-signature CLI

The prover uses `no_std` with `alloc` and supports optional `std` parallelism. With Rust 1.100.1 installed, build and test offline from the repository root.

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

## V1 batch proofs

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

The default `verify-batch` command accepts only `V1` (FRI-16, blowup `B = 16`, `q = 19` distinct queries, 24 grinding bits). The [FRI query and grinding budget](wire-format.md#fri-security-budget) depends on the decoding assumption.

| Up-to-capacity heuristic | Proven Johnson bound |
| --- | --- |
| **~100 bits conjectured** (`19 * 4 + 24`) | **~62 bits** (`19 * 2 + 24`) |

These estimates cover the query phase only. Targeting at least 100 bits in the Johnson regime requires more queries or a larger blowup, for example `q = 38` at `B = 16` or `q = 31` at `B = 32`. Proofs have no zero-knowledge masking.

For tests only, building `pqsp-cli` with `--features insecure-fast-test` enables `--fast` on both proving and verification commands. This profile has only ~38 conjectured bits. The extended three- and four-signer test is ignored by default.

Benchmark times exclude key generation and signing. Peak trace cells count the base trace and its simultaneous coset extension, excluding Merkle trees and polynomial scratch space.

## V1 EVM verification

The runtime artifacts are byte-identical across Prague and Osaka. Deployed code measures 14,264 bytes for `P2SpxBatchVerifier` and 9,482 bytes for `P2SpxAirEval`.

All [four Rust vectors](../vectors/v1/manifest.json) ran through registration and execution on the mock v0.7 EntryPoint. Gas matched across forks. The E2E total sums `submitBatch` and `handleAggregatedOps`. Registration already includes verification.

| Ops | Signers | Padded slots | Proof bytes | `verifyProof` gas | `submitBatch` gas | `handleAggregatedOps` gas | E2E gas |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 1 | 76,026 | 6,220,586 | 6,301,970 | 67,373 | 6,369,343 |
| 1 | 2 | 2 | 81,279 | 6,618,247 | 6,702,222 | 67,834 | 6,770,056 |
| 3 | 3 | 4 | 82,538 | 6,814,177 | 6,898,800 | 198,975 | 7,097,775 |
| 4 | 4 | 4 | 85,088 | 6,904,322 | 6,990,243 | 264,189 | 7,254,432 |

See [measurements and reproduction steps](evidence.md) for native timing, calldata costs, runtime sizes and test conditions. With Foundry 1.7.1 and solc 0.8.28 cached locally, run the verifier tests from `contracts/`.

```sh
forge test --offline -vv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka -vv
```

Deploy `P2SpxAirEval` first. The verifier constructor checks its runtime hash and pins its address. Supply the trusted program ID, scheme 3, blowup 16, query count 19, grinding bits 24, the three [generated roots](../contracts/src/generated/P2SpxPrecomputed.sol) in N = 1, 2, 4 order and the evaluator address. The constructor requires those exact roots, at least 19 queries and 24–32 grinding bits. The deployed parameters must match the prover. The verifier returns a boolean. The aggregator enforces chain, deployment and expiry checks.

## Statement bridge

The [bridge](../crates/bridge/src/erc4337_glaux_v1) reproduces the aggregator's scheme 1 commitment vectors. Packed statement records use scheme 3 and carry one or two 33-byte P2SPX public keys per operation. Reconstruction checks the header commitment, program ID, key ordering and batch root, then returns ordered public key and digest pairs for signature verification.
