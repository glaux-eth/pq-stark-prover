# pq-stark-prover

Rust primitives for proving batches of hash-based signatures. The workspace has no third-party dependencies. The four libraries use `no_std` and the command-line tool uses the Rust standard library.

## Status

PR 1 includes Goldilocks field arithmetic, Poseidon2-8 with known-answer tests, Keccak transcripts and Merkle multiproofs, the P2SPX-C-GL8-128s reference signature implementation, and the ERC-4337 `StarkBatchAggregator` statement bridge. The AIR prover follows in PR 2 and the EVM verifier in PR 3.

The signature scheme is experimental. Its security proof is pending. See the [scheme specification](docs/scheme.md) for the encoding, verification cost and test vector.

## Try it

With Rust 1.100.1 installed, build and test offline.

```sh
cargo test --workspace --release --offline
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

## Statement bridge

The [bridge](crates/bridge/src/erc4337_glaux_v1) reproduces the aggregator's scheme 1 commitment vectors. Packed statement records use scheme 3 and carry one or two 33-byte P2SPX public keys per operation. Reconstruction checks the header commitment, program ID, key ordering and batch root, then returns ordered public key and digest pairs for signature verification.

[MIT license](LICENSE) · [Security reports](SECURITY.md)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

Claude, Codex, and Gemini assisted with implementation and review.
