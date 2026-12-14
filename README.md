# pq-stark-prover

Rust primitives for proving batches of hash-based signatures. The workspace has no third-party dependencies. The libraries use `no_std` and `alloc`. The CLI enables the prover’s optional `std` feature for scoped CPU parallelism.

## Status

PR 1 is complete and includes Goldilocks field arithmetic, Poseidon2-8 with known-answer tests, Keccak transcripts and Merkle multiproofs, the P2SPX-C-GL8-128s reference signature implementation, and the ERC-4337 `StarkBatchAggregator` statement bridge.

PR 2 completes the [batch AIR](docs/air.md), DEEP-ALI and FRI prover, native verifier, and [v1 proof format](docs/wire-format.md). It supports one to four signers, including two-signer operations. PR 3 will add the Solidity verifier for the EVM.

The signature scheme is experimental. Its security proof is pending. See the [scheme specification](docs/scheme.md) for the encoding, verification cost and test vector.

## Try it

With Rust 1.100.1 installed, build and test offline.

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

## Batch proofs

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

Default builds accept only `V1` (FRI-16, blowup `B = 16`, `q = 19` distinct queries, 24 grinding bits). The [FRI query and grinding budget](docs/wire-format.md#fri-security-budget) depends on the decoding assumption.

| Up-to-capacity heuristic | Proven Johnson bound |
| --- | --- |
| **~100 bits conjectured** (`19 * 4 + 24`) | **~62 bits** (`19 * 2 + 24`) |

These estimates cover the query phase only. Before PR 3's on-chain verifier, targeting at least 100 bits in the Johnson regime requires more queries or a larger blowup, for example `q = 38` at `B = 16` or `q = 31` at `B = 32`. Proofs have no zero-knowledge masking.

For tests only, building `pqsp-cli` with `--features insecure-fast-test` enables `--fast` on both proving and verification commands. This profile has only ~38 conjectured bits. The release test command above includes the padded three-signer and four-signer batches run in CI.

Benchmark times exclude key generation and signing. Peak trace cells count the base trace and its simultaneous coset extension, excluding Merkle trees and polynomial scratch space.

## Statement bridge

The [bridge](crates/bridge/src/erc4337_glaux_v1) reproduces the aggregator's scheme 1 commitment vectors. Packed statement records use scheme 3 and carry one or two 33-byte P2SPX public keys per operation. Reconstruction checks the header commitment, program ID, key ordering and batch root, then returns ordered public key and digest pairs for signature verification.

[MIT license](LICENSE) · [Security reports](SECURITY.md)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

AI tools assisted with implementation and review.
