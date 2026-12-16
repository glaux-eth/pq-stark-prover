# Recursive SLH-DSA-SHA2-128s batches

Scheme 1 uses the Pure signature mode with a 32-byte message and an empty context.
The [bridge](../crates/bridge/src/erc4337_glaux_slh_v1/mod.rs) uses header version 2 and
`keccak256("glaux.slh.sha2_128s.stark.v1.scheme1")` as its program ID.

## Statement and wire

1. Hash each 32-byte public key (`PK.seed || PK.root`) with Keccak-256. Supply one or two keys in strictly increasing, nonzero key-ID order. For the resulting array of IDs, compute `set = keccak256(abi.encode(ids))`. Every key signs the same `keccak256(SIG_TAG || userOpHash || set)`.
2. Commit each operation as `keccak256(OP_TAG_V2 || message || word(1) || word(keyCount) || set)`. Each word is a 32-byte big-endian integer. Build the batch tree over operation leaves in record order. The tree uses the same leaf and inner-node domains as [scheme 3](wire-format-v2.md).
3. Encode the 352-byte ABI header followed by one packed record per operation. Each record contains the 32-byte user operation hash, one count byte and the raw keys. Operation hashes must be unique within the batch. A batch of 128 single-key operations occupies 8,672 bytes before the recursive proof.
4. Pass the complete bridge and proof to `wrap::verify_bridge_slh::<M>(bytes, expected_program_id)`. It splits the proof suffix, derives the header commitment and reconstructs the ordered key/message pairs from the same bridge. The verifier repeats the final pair to the smallest supported capacity of 16, 64 or 128 slots, using `M` of 4, 16 or 32 respectively. Each half of a pair contributes five 48-bit limbs and one 16-bit limb in big-endian order.
5. Check the returned header's chain, EntryPoint, aggregator, sequence and expiry against the deployment.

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

Omit `--check` to regenerate the recursion and wrap key files. The benchmark accepts 4, 16, 64 or 128 slots. Four slots stop at L1a. The other sizes include L1b and L2. The default signs distinct inputs. With `--repeat`, the benchmark pads one operation to the requested slot count and reuses the inner proofs.

The fixture command writes the batch with one operation padded to sixteen slots to `vectors/slh/n16.bin` and the three companion proofs to `n16.l0`, `n16.l1a` and `n16.l1b` in the same directory. Unit tests can replay the production transcripts and check the witness rows without repeating production grinding.

The mixed fixture command builds `n5.bin` from four distinct operations. It signs the first with two keys and the remaining three with one key each. It reuses the L1a companion proof for the final operation and repeat-last padding from five to sixteen slots.

### L0 regression tests

The production verification tests in `slh-air` rebuild the signed trace and both malformed traces. Each `.trace-proof` file stores a 32-byte trace digest followed by a full production proof. The digest is Keccak-256 of the concatenated column digests. Each column digest hashes the canonical big-endian field elements in row order.

The standard release suite checks the trace digests and the pinned Keccak-256 digests of the full files. It verifies the stored proofs, including the expected constraint errors. The default suite also generates and verifies a fresh `SlhAir` proof with zero grinding. To run fresh production proving, grinding and byte-for-byte comparison for all three cases, use the following command.

```sh
cargo test --release --offline -p slh-air --features reprove -- --ignored
```

## Prove and verify from the CLI

Pass a header and packed records in `batch.bridge`. Concatenate the 7,856-byte
Pure signatures in record order, then key-ID order within each record. Supply
one signature per real slot. The prover derives all padding and verifies the
result before returning the combined bridge and proof.

```sh
cargo run --release --offline -p pqsp-cli -- prove-slh-recursive \
  --bridge batch.bridge --signatures batch.sigs --out batch.bin
cargo run --release --offline -p pqsp-cli -- verify-slh-recursive \
  --program-id 8051004fae53fb3d5b18eeb0251e0c29724a3e9809743656ef1a5263ee0e85db \
  --proof batch.bin
```

Add `--public-inputs-hash HEX64` to check the header hash against an independent
commitment. Verification alone does not enforce a deployment's expiry window.

## Solidity and test vectors

```sh
cargo run --release --offline -p xtask -- precomputed-slh-recursive --check
cargo run --release --offline -p xtask -- slh-recursive-runtime --check
cargo run --release --offline -p xtask -- slh-recursive-vectors --check
```

Omit `--check` on the first two commands to regenerate the Solidity AIR and
runtime pins, in that order. The runtime command requires Foundry and a cached
Solidity 0.8.28 compiler. It compares both forks before pinning each runtime.
Deploy `SlhWrapBindingAndAir` and `SlhRecAirEval` first. Pass those addresses in
that order to `SlhRecursiveBatchVerifier`. The constructor writes `WRAP` and
`REC` to storage slots 0 and 1. This keeps both deployment addresses out of
the runtime bytecode and gives it one hash across deployments. The security boundary is the runtime guard
`WRAP.codehash != WRAP_HASH || REC.codehash != REC_HASH` on every
`verifyProof` call. `StarkBatchAggregatorSlh` also verifies the code
hashes of both stored addresses at deployment, alongside the verifier runtime
hash and scheme 1 program ID.

The vector check requires all six binary fixtures, including the three
distinct-operation batches and the EntryPoint fixture. To generate
distinct-operation proofs, reuse the same cache directory to resume work.

```sh
cargo run --release --offline -p xtask -- slh-recursive-vectors \
  --cache-dir target/slh-recursive --max-batch 128
```

The supported ceilings are 16, 64 and 128. Each operation uses the same
public key and a distinct hash `[i; 32]`. Slot zero reuses `n16.l0`. The
generator verifies cached `l0-XXX.proof`, `l1a-XX.proof` and `l1b-N.proof`
against their inputs. It writes completed batches to `n16-distinct.bin`,
`n64.bin` and `n128.bin`, preserving the padded `n16.bin` fixture.

The synthetic hashes allow registration and gas tests. The separate
`slh-entrypoint-fixture` command runs the CLI prover for an actual packed
operation and writes `vectors/slh/entrypoint.bin`. The EntryPoint test uses
this proof for registration, account validation, execution and nonce replay.
Run `python3 check_recursive_gas.py` from `contracts/` after both builds to
measure isolated submissions including calldata and the transaction floor.
The 39,000 gas per signature limit applies at 128 signatures. See the
[release measurements](evidence-v3.md) for all six fixtures.

## Re-wrap a cached aggregation proof

`rewrap-slh-l1b` takes the cached `l1b-128.proof` for the deterministic
128-operation batch. It verifies the cached proof for those exact keys and
messages, binds the new header in L2, verifies the combined bundle, and
atomically writes it to the output path. Standard output contains one JSON
object with the header, public inputs hash and byte counts.

```sh
cargo run --release --offline -p xtask -- rewrap-slh-l1b \
  --l1b target/slh-recursive/l1b-128.proof --chain-id 1 \
  --entry-point "$ENTRY_POINT" --aggregator "$AGGREGATOR" \
  --batch-seq 1 --valid-until "$VALID_UNTIL" \
  --da-commitment "$DA_COMMITMENT" --out target/slh-mainnet.bin
```

Use the target deployment's EntryPoint and aggregator addresses and an expiry
inside its submission window. The addresses and commitment accept hex with or
without a `0x` prefix. The sequence defaults to one. The predecessor hash is
zero and the operation hashes are synthetic.
