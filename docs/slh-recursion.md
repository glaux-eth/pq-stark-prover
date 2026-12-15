# Recursive SLH-DSA-SHA2-128s batches

Scheme 1 uses the Pure signature mode with a 32-byte message and an empty context.
The [bridge](../crates/bridge/src/erc4337_glaux_slh_v1/mod.rs) uses header version 2 and
`keccak256("glaux.slh.sha2_128s.stark.v1.scheme1")` as its program ID.

## Statement and wire

1. Hash each 32-byte public key (`PK.seed || PK.root`) with Keccak-256. Supply one or two keys in strictly increasing, nonzero key-ID order. For the resulting array of IDs, compute `set = keccak256(abi.encode(ids))`. Every key signs the same `keccak256(SIG_TAG || userOpHash || set)`.
2. Commit each operation as `keccak256(OP_TAG_V2 || message || word(1) || word(keyCount) || set)`. Each word is a 32-byte big-endian integer. Build the batch tree over operation leaves in record order. The tree uses the same leaf and inner-node domains as [scheme 3](wire-format-v2.md).
3. Encode the 352-byte ABI header followed by one packed record per operation. Each record contains the 32-byte user operation hash, one count byte and the raw keys. A batch of 128 single-key operations occupies 8,672 bytes before the recursive proof.
4. Call `split_bridge`, then `reconstruct_statement` with the expected header hash, program ID and scheme. Use `Statement::padded_inputs` to repeat the final key/message pair to 16, 64 or 128 slots. Each half of a pair contributes five 48-bit limbs and one 16-bit limb in big-endian order.
5. Group the padded pairs in fours. Call `verify_wrap_slh` with those groups, the same header hash and the suffix returned by `split_bridge`. The caller checks chain, EntryPoint, aggregator, sequence and expiry against the deployment.

The proof suffix starts with 1,062 canonical field words and an eight-byte nonce, all big-endian. The first 42 words hold the main, auxiliary, quotient and FRI roots. For 16 signatures the unused fourth FRI root is zero. Then come 276 cubic openings and 64 cubic final coefficients. A deduplicated K384 multiproof follows at byte 8,504. The outer transcript absorbs the Keccak-256 hash of the encoded header before the twelve words of the post-nonce L1b state.

## Proof geometry

| AIR | Rows | Main / fixed / auxiliary | OOD words | Blowup | Queries | Grinding bits |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| SlhAir | 262,144 | 216 / 66 / 12 | 400 | 16 | 48 | 24 |
| RecSlhAir | 65,536 | 177 / 56 / 7 | 277 | 64 | 30 | 24 |
| RecSlhAggAir | 8,192 × M | 177 / 55 / 7 | 276 | 64 | 28 | 24 |
| WrapSlhAir | 32,768 | 69 / 0 / 0 | 120 | 512 | 17 | 29 |

L1a uses 11,316 active rows per child. Column 13 carries the row address throughout the slot and column 55 supplies the repeated 13-bit table. L1b uses 6,692 active rows and column 13 serves both purposes. Each circuit reconstructs the child transcript with two lookup challenges, authenticates eight trees per query and checks the short final FRI round. The static schedule accepts only first-try OOD and query samples.

The classical Johnson estimates from `slh_union_bits` include cleared denominators and lookup poles. The estimates exclude hash attacks and quantum reductions.

| M | Signature capacity | L2 slots per query | Johnson bits |
| ---: | ---: | ---: | ---: |
| 4 | 16 | 198 | 101.8206 |
| 16 | 64 | 226 | 101.6376 |
| 32 | 128 | 234 | 101.4247 |

## Reproduce the fixtures

Run from the workspace root with the pinned Rust toolchain.

```sh
cargo run --release --offline -p xtask -- slh-recursion-keys --check
cargo run --release --offline -p xtask -- bench-slh-recursion --n 16 --repeat --fixtures
cargo run --release --offline -p xtask -- slh-mixed-fixture
```

Omit `--check` to regenerate the recursion and wrap key files. The benchmark accepts 4, 16, 64 or 128 slots. Four slots stop at L1a. The other sizes include L1b and L2. The default signs distinct inputs. With `--repeat`, identical children share one proof at each inner layer.

The fixture command writes the full batch to `vectors/slh/n16.bin` and the three companion proofs to `n16.l0`, `n16.l1a` and `n16.l1b` in the same directory. Unit tests can replay the production transcripts and check the witness rows without repeating production grinding.

The mixed fixture command reuses the L0 and L1a companions to build `n5.bin`. It signs the first operation with two distinct keys and reuses the single-key operation three times. This exercises the 5-to-16 padding rule.

### L0 regression tests

The production verification tests in `slh-air` rebuild the signed trace and both malformed traces. Each `.trace-proof` file stores a 32-byte trace digest followed by a full production proof. The digest is Keccak-256 of the concatenated column digests. Each column digest hashes the canonical big-endian field elements in row order.

The standard release suite checks these digests and verifies the stored proofs, including the expected constraint errors. To run fresh production proving, grinding and byte-for-byte comparison for all three cases, use the following command.

```sh
cargo test --release --offline -p slh-air --features reprove -- --ignored
```
