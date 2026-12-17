# pq-stark-prover

Zero-dependency Rust transparent post-quantum STARK prover (`no_std` + `alloc`, optional `std` parallelism) and pure-Solidity batch verifiers (`via_ir = false`, `0 CLZ`, `0 MODEXP`) for NIST FIPS 205 `SLH-DSA-SHA2-128s` and experimental `P2SPX-C-GL8-128s`.

> **Mainnet demo & limits:** On 2026-12-16, the 4-layer recursive STARK verified **128 `SLH-DSA-SHA2-128s` signatures** on Ethereum Mainnet (`4,899,342` `submitBatch` gas / **`38,277` gas/sig** rounded up, `3,097,972` `verifyProof` gas, ~`101.42`-bit classical Johnson bound). Contracts are **unaudited**, proofs carry **no zero-knowledge masking**, and distinct `SLH-DSA` proving is CPU-heavy off-chain (see [local prover benchmarks](#local-gas-and-prover-benchmarks) and [Verify Mainnet in 10 seconds](#verify-mainnet-in-10-seconds)).

## Status

The [Solidity verifier](contracts/src/P2SpxBatchVerifier.sol) accepts [v1 proofs](docs/wire-format.md) of one to four P2SPX-C-GL8-128s signatures, including two-signer operations. The [batch AIR](docs/air.md) binds keys and messages to the scheme 3 ERC-4337 statement. A fixed-column Merkle commitment lets both verifiers check the program without rebuilding its 65,536 rows.

P2SPX is experimental and its security proof is pending. See the [scheme specification](docs/scheme.md) for the encoding, verification cost and test vector. The Solidity contracts are unaudited.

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

## Recursive SLH-DSA batches

The `v0.3.0` verifier checks four-layer (`L0 -> L1a -> L1b -> L2`) recursive proofs of NIST FIPS 205 `SLH-DSA-SHA2-128s` signatures with `16`, `64`, or `128` signature slots. See the [Solidity verifier](contracts/src/SlhRecursiveBatchVerifier.sol).

Supply one raw Pure signature per key in SLH bridge record order. The CLI pads the batch and binds `publicInputsHash = keccak256(proof[0..352])` in the outer K384 transcript.

```sh
target/release/pqsp prove-slh-recursive --bridge batch-slh.bridge --signatures signatures.bin --out batch-slh.proof
target/release/pqsp verify-slh-recursive --proof batch-slh.proof --public-inputs-hash "$PUBLIC_HASH" --program-id "$SLH_PROGRAM_ID"
```

### Verify Mainnet in 10 seconds

The unaudited, verification-only demo verified 128 signatures on Ethereum Mainnet. Run these commands with Foundry's `cast` to check the transaction. Any public archive RPC can replace `RPC_URL`. [Mainnet transaction](https://etherscan.io/tx/0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32)

```sh
RPC_URL=https://ethereum-rpc.publicnode.com
TX=0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32
cast receipt "$TX" blockNumber --rpc-url "$RPC_URL"
cast receipt "$TX" gasUsed --rpc-url "$RPC_URL"
cast tx "$TX" --raw --rpc-url "$RPC_URL" | awk '{print (length($0)-2)/2}'
cast call 0xDecCafba613998cD227E9B9b01bad181ad19a7D5 \
  "batches(bytes32)(bytes32,uint32,uint48)" \
  0xf4633b385a8a6049d872c48e8b7df9220dd7653c789532d199964a052cfff0a7 \
  --rpc-url "$RPC_URL"
cast to-ascii "0x$(cast tx "$TX" input --rpc-url "$RPC_URL" | cut -c 651-714)"
```

The commands returned these values on 2026-12-17.

- `blockNumber` = `26640928`
- `gasUsed` = `4899342` (`38,277` gas per signature rounded up)
- Signed Type 2 RLP size = `105842` bytes
- `batches(headerHash)` returned `merkleBatchRoot = 0xcc8ce829d4f517e4a382b5eee1d5b0350a023ecb874917c0c3c21c1711661470`, `opCount = 128`, and `validUntil = 1797917929`.
- `daCommitment` ASCII tag = `The owl flies at dusk of ECDSA`

`cast run "$TX" --rpc-url "$RPC_URL"` replays the full `verifyProof` staticcall, which used `3,097,972` gas. All four contracts are verified on Etherscan and match on Sourcify (partial match because metadata hashing is disabled). [Verifier on Etherscan](https://etherscan.io/address/0xF54f7a39d4851849eb87039f0E59B0539dC6C7b9#code)

### Local gas and prover benchmarks

The gas and RLP sizes below come from the local Prague and Osaka fixtures. Gas per signature divides effective submission gas by `N`, the number of real signatures, and rounds up. Timing and memory come from the `--repeat` run for each padded capacity on an 8-core Apple M1 Pro on 2026-12-17. [Release measurements](docs/evidence-v3.md)

| `N` | Fixture | Padded slots (`M`) | Distinct `L0` / `L1a` proofs | `verifyProof` gas | Effective submission gas | Gas/sig | Type 2 RLP bytes | `--repeat` time | Max RSS / peak footprint (GiB) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | `entrypoint.bin` | 16 (4) | 1 / 1 | 2,807,692 | 4,480,292 | 4,480,292 | 98,104 | 5m 45s | 2.21 / 3.74 |
| 1 | `n16.bin` | 16 (4) | 1 / 1 | 2,795,196 | 4,486,872 | 4,486,872 | 99,288 | 5m 45s | 2.21 / 3.74 |
| 5 | `n5.bin` | 16 (4) | 5 / 2 | 2,807,979 | 4,500,149 | 900,030 | 99,320 | 5m 45s | 2.21 / 3.74 |
| 16 | `n16-distinct.bin` | 16 (4) | 16 / 4 | 2,822,155 | 4,537,513 | 283,595 | 100,696 | 5m 45s | 2.21 / 3.74 |
| 64 | `n64.bin` | 64 (16) | 64 / 16 | 2,953,875 | 4,684,555 | 73,197 | 101,592 | 6m 33s | 2.03 / 3.74 |
| 128 | `n128.bin` | 128 (32) | 128 / 32 | 3,110,856 | 4,940,029 | 38,594 | 107,544 | 8m 18s | 4.09 / 5.74 |

`--repeat` proves one `L0` and one `L1a` and reuses them across slots, then proves `L1b` and `L2` at full capacity. Its wall time is a proxy for the parallel critical path (`1 * L0 + 1 * L1a + L1b + L2`) when enough workers run the independent proofs concurrently within each layer. It excludes worker IPC and network transfers of the 502 KiB `L0` and 296 KiB `L1a` proofs. The memory figures describe the local benchmark process.

On one 8-core laptop proving distinct signatures serially, the work scales as `N * L0 + min(M, ceil((N + 3) / 4)) * L1a + L1b + L2` (repeat-last padding adds one all-padding `L1a` group whenever `ceil(N / 4) < M` and `N % 4 != 1`). Use `xtask slh-recursive-vectors --cache-dir ...` to cache and resume distinct fixture generation. [SLH recursion specification](docs/slh-recursion.md)

Both Prague and Osaka passed all four release limits. The verifier runtime measures 24,153 bytes, leaving 423 bytes under EIP-170. The classical Johnson-regime union bound at 128 slots is 101.424695 bits.

Independently verify the Mainnet result with `cast` above and reproduce the local Rust and Foundry measurements with the [reproduction commands](docs/evidence-v3.md#reproduction) and [SLH recursion specification](docs/slh-recursion.md).

### Header negative corpus

[`vectors/slh/header-negatives/cases.json`](vectors/slh/header-negatives/cases.json) holds 104 cases: 26 per pinned fixture (`n5`, `n16`, `n64`, `n128`). Each case XORs one mask into one ABI word of the 352-byte `BatchHeader` prefix. [`SlhRecursiveVerifierHeaderNegatives`](contracts/test/SlhRecursiveVerifierHeaderNegatives.t.sol) replays every case on both entry points:

- `verifyProof(keccak256(mutated[0..352]), mutated)` must return `false`, and so must the stale pinned hash with the mutated proof.
- `submitBatch` receives the same 352 bytes as raw calldata, so dirty words reach the ABI decoder. The revert data must match the recorded bytes exactly.

| Cases per fixture | Mutation | Expected `submitBatch` revert |
| --- | --- | --- |
| `control` | none | none, the batch registers and `verifyProof` returns `true` |
| `<field>-flip` for all 11 words | XOR `0x02` into the low byte | `InvalidHeader(1)` version, `(2)` chainId, `(3)` entryPoint, `(4)` aggregator, `(5)` programId, `(8)` opCount above 128 (`n128` only), otherwise `InvalidBatchProof()` |
| `<field>-dirty-low` for `version`, `chainId`, `entryPoint`, `aggregator`, `batchSeq`, `opCount`, `validUntil` | set the lowest bit above the type width (bit 32, 64, 160 or 48) | empty revert data from the calldata ABI validator |
| `<field>-dirty-top` for the same seven slots | set bit 255 | empty revert data from the calldata ABI validator |

`submitBatch` runs against an aggregator at the pinned `aggregator` address, with the pinned chain ID and entry point, one day before the pinned `validUntil`. The generator models `_checkHeader` in that context and also records the mutated `publicInputsHash` from a pure Python Keccak-256. The test recomputes the hash in Solidity and requires both values to match. Regenerate or check the corpus without third-party packages:

```sh
python3 vectors/slh/header-negatives/gen_header_negatives.py
python3 vectors/slh/header-negatives/gen_header_negatives.py --check
```

CI also runs [`cross_check.py`](vectors/slh/header-negatives/cross_check.py). It requires the regenerated file to be byte-identical and hashes every mutated header on two independent paths, the pure Python Keccak-256 and `cast keccak`, against the recorded values.

## Recursive P2SPX batches

The [v2 verifier](contracts/src/P2SpxRecursiveBatchVerifier.sol) accepts [recursive proofs](docs/recursion.md) with 16, 64 or 128 signature slots. Supply a [v2 bridge](docs/wire-format-v2.md) and one raw signature per key in record order. The CLI pads the batch internally. The outer K384 transcript binds `publicInputsHash = keccak256(proof[0..352])` before the L1 state. The CLI computes this hash and checks it against `--public-inputs-hash` when supplied. Use an independently obtained value to verify a specific header.

```sh
target/release/pqsp prove-recursive --bridge batch-v2.bin --signatures signatures.bin --out batch-v2.proof
target/release/pqsp verify-recursive --proof batch-v2.proof --public-inputs-hash "$PUBLIC_HASH" --program-id "$PROGRAM_ID"
```

All four [fixtures](vectors/v2) passed native verification and the mock v0.7 EntryPoint tests on Prague and Osaka. The five-signature fixture includes a two-key operation and repeats the last pair to fill 16 slots.

At 128 signatures, verification used 3,070,482 gas. The encoded submission occupied 107,800 bytes and cost 4,904,109 gas, or 38,314 per signature rounded up. Both forks passed all four limits. The recursive verifier runtime measures 24,203 bytes, leaving 373 bytes under EIP-170. The classical Johnson union bound is 101.027347 bits at this capacity with 512× blowup, 17 distinct queries and 29 grinding bits. See the [measurements](docs/evidence-v2.md), [security assumptions](docs/security-budget.md), and [cryptographic security analysis](docs/security-reduction.md).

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

The default `verify-batch` command accepts only `V1` (FRI-16, blowup `B = 16`, `q = 19` distinct queries, 24 grinding bits). The [FRI query and grinding budget](docs/wire-format.md#fri-security-budget) depends on the decoding assumption.

| Up-to-capacity heuristic | Proven Johnson bound |
| --- | --- |
| **~100 bits conjectured** (`19 * 4 + 24`) | **~62 bits** (`19 * 2 + 24`) |

These estimates cover the query phase only. Targeting at least 100 bits in the Johnson regime requires more queries or a larger blowup, for example `q = 38` at `B = 16` or `q = 31` at `B = 32`. Proofs have no zero-knowledge masking.

For tests only, building `pqsp-cli` with `--features insecure-fast-test` enables `--fast` on both proving and verification commands. This profile has only ~38 conjectured bits. The extended three- and four-signer test is ignored by default.

Benchmark times exclude key generation and signing. Peak trace cells count the base trace and its simultaneous coset extension, excluding Merkle trees and polynomial scratch space.

## V1 EVM verification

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

[MIT license](LICENSE) · [Security reports](SECURITY.md)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

AI tools assisted with implementation and review.
