# Recursive SLH-DSA verifier measurements

The six [SLH-DSA-SHA2-128s fixtures](../vectors/slh) passed native verification, Solidity verification and batch registration. The 128-signature fixture used 3,110,856 verification gas and 4,940,029 total submission gas. Its Type 2 transaction occupied 107,544 bytes, leaving 23,528 bytes under the transaction size limit. All four release limits passed on Prague and Osaka.

| 128 signatures | Verification gas | Effective submission gas | Gas per signature, rounded up | RLP bytes |
| --- | ---: | ---: | ---: | ---: |
| Prague and Osaka (local fixture `n128.bin`) | 3,110,856 | 4,940,029 | 38,594 | 107,544 |
| Ethereum Mainnet (`block 26640928`) | 3,097,972 | 4,899,342 | 38,277 | 105,842 |
| Limit | 3,500,000 | 5,000,000 | 39,000 | 131,072 |

## Ethereum Mainnet demonstration

A verification-only demo of the 128-signature `SLH-DSA-SHA2-128s` batch ran on Ethereum Mainnet on 2026-12-16 with `v0.3.0` (`status = 1`, finalized); its verifier bytecode is preserved unchanged in the frozen `v0.3.1` core. The contracts are unaudited, hold no user funds and serve only to demonstrate on-chain verification. The 128 operations use synthetic distinct operation hashes under one key, bound to `chainId = 1`, canonical EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`), `batchSeq = 1`, `validUntil = 1797917929` and `daCommitment = 0x546865206f776c20666c696573206174206475736b206f662045434453410000` (the 30-byte ASCII tag `"The owl flies at dusk of ECDSA"`, right-padded with two zero bytes).

All four contracts were compiled with `solc 0.8.28`, `evm_version = "prague"`, `optimizer_runs = 10000`, `via_ir = false`, `bytecode_hash = "none"` and `cbor_metadata = false`. All four are verified on Etherscan and match on Sourcify (partial match, because metadata hashing is disabled).

| Contract | Mainnet address | Block | Runtime bytes | Deploy gas | Deploy tx |
| --- | --- | ---: | ---: | ---: | --- |
| `SlhWrapBindingAndAir` | `0x6131a5D040583057A521b28455cd103f79EF82af` | 26640900 | 24,173 | 5,257,251 | `0x5478daf22edd98aee04e080d24614f739a6c78131a36465f6657ee66295d8d2d` |
| `SlhRecAirEval` | `0xe8BE5d5a2b9358f656a508a84fA08B9B486D758A` | 26640906 | 21,416 | 4,668,551 | `0x546f22da1266e651a9e2be265800863bf0991fb35a19fcb285a409d7ab529306` |
| `SlhRecursiveBatchVerifier` | `0xF54f7a39d4851849eb87039f0E59B0539dC6C7b9` | 26640914 | 24,153 | 5,314,967 | `0xeb4eb5f2a972ae1f86f4fe265693e1cbf044884cb7fd08e6e044964062416118` |
| `StarkBatchAggregatorSlh` (demo) | `0xDecCafba613998cD227E9B9b01bad181ad19a7D5` | 26640920 | 8,721 | 1,951,972 | `0xbc8cd5075310ff8efaf8c54b0f5ffc509653e42cc6764ee020d4e8923f693251` |

- Submission transaction: `0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32` (block `26640928`)
- `headerHash`: `0xf4633b385a8a6049d872c48e8b7df9220dd7653c789532d199964a052cfff0a7`
- `publicInputsHash`: `0xafcd3f9859bf55a4bc6153f261dac46295465e548f1fcad859ae717cc8c50435`
- Total `gasUsed`: `4,899,342` (`38,277` gas per signature rounded up, including intrinsic gas and calldata)
- `verifyProof` staticcall: `3,097,972` gas (`SlhRecAirEval.evaluate`: `449,571`; `SlhWrapBindingAndAir.evaluate`: `1,048,841`)
- Signed Type 2 transaction RLP size: `105,842` bytes (compared with `1,005,568` bytes for 128 raw 7,856-byte signatures)

Check the Mainnet state with `cast`. These commands were checked on 2026-12-17. Any public archive RPC can replace `RPC_URL`.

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
cast run "$TX" --rpc-url "$RPC_URL"
```

`batches(headerHash)` returned `merkleBatchRoot = 0xcc8ce829d4f517e4a382b5eee1d5b0350a023ecb874917c0c3c21c1711661470`, `opCount = 128`, and `validUntil = 1797917929`. `cast run` replays the full `verifyProof` staticcall.

## Transaction sizes

| Fixture | Signatures | Bridge bytes | Wire bytes | Proof including bridge | ABI calldata | Type 2 RLP bytes | Remaining bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `n5.bin` | 5 | 644 | 98,128 | 98,772 | 99,204 | 99,320 | 31,752 |
| `n16.bin` | 1 | 417 | 98,320 | 98,737 | 99,172 | 99,288 | 31,784 |
| `n16-distinct.bin` | 16 | 1,392 | 98,752 | 100,144 | 100,580 | 100,696 | 30,376 |
| `n64.bin` | 64 | 4,512 | 96,544 | 101,056 | 101,476 | 101,592 | 29,480 |
| `n128.bin` | 128 | 8,672 | 98,320 | 106,992 | 107,428 | 107,544 | 23,528 |
| `entrypoint.bin` | 1 | 417 | 97,120 | 97,537 | 97,988 | 98,104 | 32,968 |

The five-signature fixture contains four operations, with two keys on the first. The padded `n16.bin` fixture contains one operation. Each operation in the distinct-operation fixtures contains one key. The [test encoder](../contracts/test/E2EAggregatorEntryPointV2.t.sol) serializes the actual submission calldata in a representative envelope with chain ID one, nonce zero, priority and maximum fees of one and two gwei, gas limit 16,777,216, zero value, an empty access list and two 32-byte signature placeholders. The transactions ran locally.

## Isolated gas

Both profiles returned these measurements with Foundry 1.7.1 and Solidity 0.8.28. Gas per signature uses the number of real signatures.

| Fixture | `verifyProof` | `submitBatch` execution | Standard total | EIP-7623 floor | Effective total | Gas per signature, rounded up | `handleAggregatedOps` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `n5.bin` | 2,807,979 | 2,903,669 | 4,500,149 | 3,959,700 | 4,500,149 | 900,030 | — |
| `n16.bin` | 2,795,196 | 2,890,868 | 4,486,872 | 3,958,510 | 4,486,872 | 4,486,872 | — |
| `n16-distinct.bin` | 2,822,155 | 2,918,633 | 4,537,513 | 4,015,700 | 4,537,513 | 283,595 | — |
| `n64.bin` | 2,953,875 | 3,050,871 | 4,684,555 | 4,052,710 | 4,684,555 | 73,197 | — |
| `n128.bin` | 3,110,856 | 3,211,365 | 4,940,029 | 4,290,160 | 4,940,029 | 38,594 | — |
| `entrypoint.bin` | 2,807,692 | 2,902,692 | 4,480,292 | 3,912,500 | 4,480,292 | 4,480,292 | 103,817 |

The verifier value measures the static call. Under isolation the submission call includes intrinsic gas. For calldata cost units `T = zero_bytes + 4 * nonzero_bytes`, standard gas is `21000 + 4 * T + execution`. The floor is `21000 + 10 * T`. Effective gas is the greater of those totals. The release gate applies the per-signature limit to the 128-signature fixture.

The [mock v0.7 EntryPoint test](../contracts/test/E2EAggregatorEntryPointSlh.t.sol) registers `entrypoint.bin`, validates the enrolled key set, executes the packed operation and rejects nonce replay. The `handleAggregatedOps` value measures that separate isolated call. The other fixtures use synthetic operation hashes and exercise verification and registration. The distinct-operation fixtures use one deterministic key across distinct digests. The bridge reuses the validated key-set hash for consecutive single-key operations using that key. Key distribution affects the gas measured for a batch.

The bridge tests recompute the Merkle root and header hash for equal keys, decreasing key IDs and excess signature slots. The deployment test copies the verifier runtime to an address with empty storage and checks that the aggregator constructor rejects it.

## Off-chain prover timing and memory

The `--repeat` benchmark ran on 2026-12-17 on one Apple M1 Pro with 8 CPU cores and 16 GiB RAM, running macOS arm64 and Rust 1.100.1. The Rust prover ran on the CPU with `std` scoped threads, without GPU acceleration or SIMD assembly. Each run proved and verified one `L0` and one `L1a`, then reused them across slots. It performed full `L1b` and `L2` proving and native verification. Times vary with machine load and the grinding nonce.

| Measurement | 16 slots (`M = 4`) | 64 slots (`M = 16`) | 128 slots (`M = 32`) |
| --- | ---: | ---: | ---: |
| `L0` prove and verify (1 signature) | 163.91 s | 128.39 s | 114.97 s |
| `L0` proof size | 514,136 B | 514,136 B | 514,136 B |
| `L1a` prove and verify (4 `L0` proofs) | 76.41 s | 70.81 s | 63.96 s |
| `L1a` proof size | 303,488 B | 303,488 B | 303,488 B |
| `L1b` prove and verify (`M` `L1a` proofs) | 33.88 s | 129.43 s | 260.00 s |
| `L1b` proof size | 256,648 B | 291,640 B | 302,392 B |
| `L2` wrap prove | 45.70 s | 37.74 s | 33.14 s |
| `L2` native verify | 11.75 ms | 13.48 ms | 9.14 ms |
| Total `--repeat` | 345.38 s (5m 45s) | 393.50 s (6m 33s) | 498.32 s (8m 18s) |
| Max RSS | 2.21 GiB (2,368,225,280 B) | 2.03 GiB (2,176,237,568 B) | 4.09 GiB (4,388,732,928 B) |
| Peak memory footprint | 3.74 GiB (4,011,364,576 B) | 3.74 GiB (4,020,195,480 B) | 5.74 GiB (6,157,981,024 B) |

The benchmark reports total wall time including setup. `/usr/bin/time -l` reports memory for the local run (the first `n = 16` invocation compiled `xtask` in 12.25 s; `n = 64` and `n = 128` ran on the built binary). The `--repeat` time is a proxy for the parallel critical path (`1 * L0 + 1 * L1a + L1b + L2`). For a full batch of `N = 4 * M` distinct signatures, a worker pool runs `N` independent `L0` proofs and `M` independent `L1a` proofs concurrently within their respective layers. The benchmark excludes worker IPC and network transfers of the 502 KiB `L0` and 296 KiB `L1a` proofs.

With `N` distinct signatures proved serially on one 8-core laptop, total work scales as `N * L0 + min(M, ceil((N + 3) / 4)) * L1a + L1b + L2` (repeat-last padding adds one all-padding `L1a` group whenever `ceil(N / 4) < M` and `N % 4 != 1`). To cache and resume distinct fixture generation, use `xtask slh-recursive-vectors --cache-dir ...`. [Fixture generation commands](slh-recursion.md#solidity-and-test-vectors)

## Deployed bytecode

Both profiles use optimization with 10,000 runs, `via_ir = false` and metadata disabled. The scanner compares the compiled artifacts, checks each runtime against the EIP-170 limit and follows source-mapped instructions to inspect external call sites.

| Contract | Runtime bytes | Remaining bytes |
| --- | ---: | ---: |
| `SlhRecursiveBatchVerifier` | 24,153 | 423 |
| `SlhWrapBindingAndAir` | 24,173 | 403 |
| `SlhRecAirEval` | 21,416 | 3,160 |
| `StarkBatchAggregatorSlh` | 8,721 | 15,855 |

```text
76 identical runtimes, 64 nonempty runtimes within EIP-170, 0 CLZ, 64 call-site scans, 0 MODEXP
```

The [deployment boundary](slh-recursion.md#solidity-and-test-vectors) checks evaluator code hashes in the verifier and aggregator constructors. The verifier checks them again on each proof call. The contracts are unaudited.

## Soundness

The classical Johnson-regime union bound uses the padded capacity. The five-signature fixture, the one-signature fixture, the distinct 16-operation fixture and the EntryPoint fixture use the 16-slot profile. The estimates include cleared denominators and lookup poles and exclude hash attacks and quantum reductions. The Rust generator reported the following values. See the [proof geometry](slh-recursion.md#proof-geometry) for the parameters.

```text
N=16 SLH union bits=101.820621
N=64 SLH union bits=101.637585
N=128 SLH union bits=101.424695
SlhRec native schedule ops=1148, residuals=247
```

## Reproduction

Independently check the transaction using the [Mainnet commands](#ethereum-mainnet-demonstration). Reproduce the local measurements with Rust 1.100.1, Foundry 1.7.1 and a locally cached Solidity 0.8.28 compiler.

From the workspace root on macOS, build `xtask` first, then run the three `--repeat` benchmarks with memory reporting.

```sh
cargo build --release --offline -p xtask
for n in 16 64 128; do
  /usr/bin/time -l target/release/xtask bench-slh-recursion --n "$n" --repeat
done
```

The vector check verifies the committed bundles and compares the decoded records to the deterministic inputs.

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo run --release --offline -p xtask -- slh-recursion-keys --check
cargo run --release --offline -p xtask -- precomputed-slh-recursive --check
cargo run --release --offline -p xtask -- slh-recursive-vectors --check
cargo test --workspace --release --offline
python3 vectors/slh/header-negatives/gen_header_negatives.py --check
python3 vectors/slh/header-negatives/cross_check.py
cd contracts
forge fmt --check
forge build --offline --force
FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --force --out out-osaka --cache-path cache/osaka
python3 check_runtime.py
forge test --offline
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka
python3 check_recursive_gas.py
```

The native vector check reported the following sizes.

```text
capacity=16 ops=4 wire=98128 total=98772
capacity=16 ops=1 wire=98320 total=98737
capacity=16 ops=1 wire=97120 total=97537
capacity=16 ops=16 wire=98752 total=100144
capacity=64 ops=64 wire=96544 total=101056
capacity=128 ops=128 wire=98320 total=106992
```

The full Solidity suite passed 388 tests across 28 suites on each fork, with zero failures and zero skips.
