# Recursive verifier measurements

The four [binary proofs](../vectors/v2) passed native verification, both Solidity identities, registration and account execution. All four release limits pass on Prague and Osaka. At 128 signatures, the submission has 23,112 bytes of RLP headroom and 74,312 gas of headroom under the rounded per-signature limit.

| 128 signatures | Verification gas | Total submission gas | Gas per signature, rounded up | RLP bytes |
| --- | ---: | ---: | ---: | ---: |
| Original | 11,936,389 | 13,829,784 | 108,046 | 111,448 |
| Solidity changes with original proofs | 7,553,146 | 9,446,541 | 73,802 | 111,448 |
| In-trace folds and combined evaluator | 4,896,049 | 6,809,165 | 53,197 | 112,600 |
| Hybrid aggregation transcript and 17 outer queries | 3,081,737 | 4,917,688 | 38,420 | 107,960 |
| Limit | 3,500,000 | 5,000,000 | 39,000 | 131,072 |

## Transaction sizes

| Signatures | Bridge | Context and K384 | Proof including bridge | ABI calldata | Type 2 transaction | Remaining bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 5 | 649 | 98,320 | 98,969 | 99,396 | 99,512 | 31,560 |
| 16 | 1,408 | 98,128 | 99,536 | 99,972 | 100,088 | 30,984 |
| 64 | 4,576 | 99,280 | 103,856 | 104,292 | 104,408 | 26,664 |
| 128 | 8,800 | 98,608 | 107,408 | 107,844 | 107,960 | 23,112 |

The five-signature fixture contains four operations. Its last operation has two keys. The other fixtures use one key per operation. The [test encoder](../contracts/test/E2EAggregatorEntryPointV2.t.sol) serializes the actual submission calldata in a representative RLP envelope with chain ID one, nonce zero, priority and maximum fees of one and two gwei, gas limit 16,777,216, zero value, empty access list and two 32-byte signature placeholders. These are local fixtures. No transaction was broadcast.

## Isolated gas

Both profiles returned these same measurements with Foundry 1.7.1 and solc 0.8.28. Each row uses the same proof across runs.

| Signatures | verifyProof | submitBatch execution | Standard total | EIP-7623 floor | Effective total | Gas per signature rounded up | handleAggregatedOps |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 5 | 2,806,183 | 2,902,188 | 4,501,356 | 3,966,420 | 4,501,356 | 900,272 | 325,769 |
| 16 | 2,807,914 | 2,904,248 | 4,512,920 | 3,990,180 | 4,512,920 | 282,058 | 1,238,472 |
| 64 | 2,928,839 | 3,027,686 | 4,705,238 | 4,162,380 | 4,705,238 | 73,520 | 5,039,816 |
| 128 | 3,081,737 | 3,182,704 | 4,917,688 | 4,305,960 | 4,917,688 | 38,420 | 10,309,682 |

The verifier value measures the static call. Under isolation the submission call already includes intrinsic gas. For calldata cost units `T = zero_bytes + 4 * nonzero_bytes`, standard gas is `21000 + 4 * T + execution`. The floor is `21000 + 10 * T`. Divide the greater of the two totals by the signature count. Account execution is a separate call and is excluded from that division.

The test uses the repository's [mock v0.7 EntryPoint and minimal accounts](../contracts/test/E2EAggregatorEntryPoint.t.sol). It checks distinct operation hashes, the aggregation path, one execution and nonce increment per sender, and rejection of replay. The fixtures use deterministic test keys. The measurements do not cover a deployment of the full reference EntryPoint.

The verifier reuses the validated key-set hash for consecutive single-key operations with the same key. The 128-operation fixture uses one deterministic key across distinct operation digests. A different key distribution can change both execution and calldata costs. The acceptance check measures the committed fixtures.

The [contracts workflow](../.github/workflows/contracts.yml) runs `python3 check_recursive_gas.py` from `contracts`. The command exited with status zero on this build.

```text
prague verifyProof 3081737 limit 3500000 PASS
prague submitBatch 4917688 limit 5000000 PASS
prague gas/sig 38420 limit 39000 PASS
prague RLP 107960 limit 131072 PASS
osaka verifyProof 3081737 limit 3500000 PASS
osaka submitBatch 4917688 limit 5000000 PASS
osaka gas/sig 38420 limit 39000 PASS
osaka RLP 107960 limit 131072 PASS
```

## Deployed bytecode

Both profiles use optimization with 10,000 runs, no IR and no metadata hash. Byte equality is checked on compiled artifacts, with identical slots for constructor immutables. The deployment test checks both evaluator hashes. The scanner follows the instruction source map and skips PUSH data. For each nonempty runtime it checks size, absence of CLZ and the source expressions for all external calls.

```text
BatchBridge 31
BatchBridgeV2 31
BridgeV2Test 5074
Configuration 4849
Cubic 31
E2EAggregatorEntryPoint 21227
MinimalStarkAccount 1363
MockEntryPointV07 2865
E2EAggregatorEntryPointV2 15775
TransactionCost 31
Fp3Vectors 4406
GoldilocksExt2 31
GoldilocksExt3 31
K384 31
K384Multiproof 31
K384Vectors 4870
KeccakMultiproof 31
OuterFri 31
P2SpxAirEval 9482
P2SpxBatchVerifier 14264
P2SpxBatchVerifierNegative 14232
P2SpxBatchVerifierVectors 11441
P2SpxPrecomputed 31
P2SpxRecursiveBatchVerifier 24279
P2SpxRecursivePrecomputed 31
CollisionHarness 14977
PreprocessedCollision 2173
RecAirEval 21416
RecursiveAir 31
FriKernelVectors 6875
RecKernelVectors 20268
TranscriptKernelVectors 6854
WrapKernelVectors 11254
RecursiveRuntime 31
RecursiveSizeAndParity 4915
RecursiveAirNegative 18058
RecursiveVerifierNegative 18269
RecursiveVerifierVectors 2630
SizeAndBytecodeParity 4371
GlauxState 31
StarkBatchAggregatorScheme3 9054
StarkBatchAggregatorV2 8802
ProfiledV1 14398
V1GasProfile 12375
V1VectorMeta 31
V2Vectors 31
WrapBindingAndAir 24168
55 identical runtimes, 47 nonempty runtimes within EIP-170, 0 CLZ, 47 call-site scans, 0 MODEXP
```

## Schedule and soundness

The [classical union bound](security-budget.md) uses the padded capacity. The five-signature fixture shares the 16-slot profile. The recursive generator reported the following values.

```text
N=16 Johnson bits L0=107.183305 L1=103.242079 L2=102.602516 union=101.747278
M=4 slots=198 total=5544
N=64 Johnson bits L0=107.183305 L1=103.241757 L2=102.602516 union=101.394218
M=16 slots=226 total=6328
N=128 Johnson bits L0=107.183305 L1=103.240727 L2=102.602516 union=101.027347
M=32 slots=234 total=6552
REC native schedule ops=1148, residuals=247
WRAP native schedule ops=905, residuals=114
```

## Reproduction

Use Rust 1.100.1 and a locally cached compiler for both Foundry profiles. Generate the runtime checks after building the Solidity artifacts. The vector check verifies committed proofs and independently reconstructs operation hashes. The full generation run rebuilt the children, aggregation proofs and outer proofs, retaining the 16-slot aggregation proof for witness checks. Omit `--check` from the vector command only to repeat the full signature, aggregation and wrap proving run.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
for package in pq-field pq-hash stark-core recursion wrap prover; do
  cargo check --offline -p "$package" --no-default-features
done
cd contracts
forge fmt --check
forge build --offline --force
FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --force --out out-osaka --cache-path cache/osaka
python3 check_runtime.py
forge test --offline
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka
forge test --offline --match-contract 'RecursiveVerifierVectors|E2EAggregatorEntryPointV2' --isolate -vv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka --match-contract 'RecursiveVerifierVectors|E2EAggregatorEntryPointV2' --isolate -vv
cd ..
for check in recursion-keys precomputed-v2 precomputed-recursive recursive-runtime recursive-vectors; do
  cargo run --release --offline -p xtask -- "$check" --check
done
(cd contracts && python3 check_recursive_gas.py)
```

The native vector check and full Foundry suites produced these results, with Prague first. The 132 recursive negative tests are split between `RecursiveVerifierNegative` and `RecursiveAirNegative`.

```text
N=5 wire=98320 total=98969 verify=9.041125ms
N=16 wire=98128 total=99536 verify=8.127959ms
N=64 wire=99280 total=103856 verify=8.093333ms
N=128 wire=98608 total=107408 verify=8.167042ms
Ran 19 test suites in 350.75ms (1.59s CPU time): 233 tests passed, 0 failed, 0 skipped (233 total tests)
Ran 19 test suites in 333.08ms (1.45s CPU time): 233 tests passed, 0 failed, 0 skipped (233 total tests)
```

The release workspace run passed 65 tests with zero failures. Four extended tests were marked ignored. Both format checks, Clippy with warnings denied, all six no-default-feature builds and all five generation checks passed. The native tests include four CLI verification cases and a full row check against the retained 16-signature aggregation proof.

```text
cargo fmt --all -- --check exit 0
cargo clippy --workspace --all-targets -- -D warnings exit 0
cargo test --workspace --release exit 0
pq-field no_std OK
pq-hash no_std OK
stark-core no_std OK
recursion no_std OK
wrap no_std OK
prover no-default-features OK
precomputed-recursive --check OK
precomputed-v2 --check OK
recursive-runtime --check OK
recursive-vectors --check OK
recursion-keys --check OK
forge fmt --check OK
Prague offline build exit 0
Osaka offline build exit 0
check_runtime.py exit 0
Prague offline tests exit 0
Osaka offline tests exit 0
check_recursive_gas.py exit 0
```
