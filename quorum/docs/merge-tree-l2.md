# Merge Tree L2 wrap for v0.8.0

**Unaudited research implementation.** A real C16 Compact K320 proof verified on Prague and Osaka with **8,575,953 execution gas**. Direct calldata is **217,764 bytes**. The calculated transaction fits the Osaka gas cap but exceeds the 128 KiB Geth txpool limit.

The [Rust implementation](../crates/quorum-merge/src/wrap.rs) proves a four-way tree of ordered, externally authenticated records. The base checks record structure and aggregation. Recursive levels verify four child proofs each. The wrap replays the root proof in one slot. It provides no signer privacy, signature verification, roster inclusion proof, threshold decision or replay protection. Applications must authenticate the records and enforce those policies independently. These fixtures use synthetic records. Do not authorize funds or upgrades with this example.

## What was measured

[Foundry tests](../examples/merge-tree-l2/MergeTreeL2Verifier.t.sol) use solc 0.8.30, optimizer 10,000, no IR, no CBOR metadata and isolated calls. Both fork runs gave the same values in every column. Only the execution column measures EVM gas directly. The transaction columns use the actual direct ABI encoding and exclude deployment, access lists and controller overhead. No transaction was broadcast.

| Fixture | Wire B | Calldata B | Tokens | `verifyMergeProof` gas | EIP-7623 tx gas | Osaka headroom |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Compact C16 K320 | 217,649 | 217,764 | 853,284 | 8,575,953 | 12,010,089 | 4,767,127 |
| Smoke C16 K320 | 67,793 | 67,908 | 261,978 | 4,028,817 | 5,097,729 | 11,679,487 |
| Smoke C16 K384 | 71,913 | 72,036 | 278,397 | 4,030,482 | 5,165,070 | 11,612,146 |
| Smoke C64 K320 | 66,793 | 66,916 | 257,869 | 4,018,838 | 5,071,314 | 11,705,902 |

The test reads `vm.lastCallGas()` immediately after a successful call. Each zero byte counts once and each nonzero byte four times. For token count T, direct gas is `21000 + max(execution + 4*T, 10*T)`. Headroom is `16777216 - direct gas`. The top-level Forge test also deploys contracts, reads vectors and scans calldata. Its own gas is excluded.

| Deployed runtime | Prague B | Osaka B | Equal | EIP-170 spare B |
| --- | ---: | ---: | --- | ---: |
| [MergeTreeL2Verifier](../examples/merge-tree-l2/MergeTreeL2Verifier.sol) | 14,784 | 14,784 | yes | 9,792 |
| [MergeTreeL2AirEval](../examples/merge-tree-l2/MergeTreeL2AirEval.sol) | 15,794 | 15,794 | yes | 8,782 |

Deploy only this pair for a chosen configuration. Library code is inlined. Tests also log each deployed code hash with its immutable values. The [example checker](../scripts/check_example_runtime.py) compares compiler runtimes byte for byte, including embedded data, before immutable substitution. Use identical constructor arguments for identical deployed code. Both contracts have zero storage operations, zero CLZ and zero MODEXP calls. The sole external call is a static call to the evaluator. Its pinned runtime Keccak-256 is `0xd267275f7fa95793e208bec29daf1869db35aaa9e0c6894eae7a2980ec5335a7`. The verifier checks the code hash and rejects the EIP-7702 `0xef01` prefix at deployment and on each call.

## Profiles and capacity estimates

The [finite Johnson calculation](../crates/quorum-merge/src/scaling.rs) uses the actual Fp4 merge and wrap AIRs. Each height h contributes `4^(depth-h)` merge proofs. Add one wrap and a lookup numerator of 64 times the total number of rows across these proofs. All layers have maximum degree 8 and 412 OOD openings. Merge has 480 constraints and wrap has 403. The calculator reports a classical interactive estimate under its model. It excludes hash attacks, signature forgery and Fiat–Shamir reduction losses. It gives no QROM or production security guarantee.

| Profile | Recursive rows | Inner blowup / draws / grind | Wrap rows | Outer blowup / draws / grind | Final coefficients | K320 wire bound B | K384 wire bound B |
| --- | ---: | --- | ---: | --- | ---: | ---: | ---: |
| Smoke | 16,384 | 8 / 4 / 0 | 4,096 | 16 / 8 / 8 | 8 | 68,913 | 73,641 |
| Compact | 131,072 | 16 / 80 / 0 | 32,768 | 512 / 24 / 29 | 64 | 223,089 | 245,673 |
| Research | 131,072 | 16 / 96 / 0 | 32,768 | 2,048 / 26 / 32 | 64 | 254,177 | 281,401 |

The 128-row base uses the inner parameters. Base and recursive final lengths are 16 and 32. Inner draws allow repetition. Outer draws are distinct and the wrap uses three arity-eight FRI rounds. K320 uses 40-byte Merkle digests and K384 uses 48. Both keep the full 48-byte transcript state. The bounds include the 273-byte statement and all seven multiproofs. They count at most `min(draws, 2^h)` occupied prefixes h bits from the root of each tree.

**Smoke is only an interoperability test.** Its finite estimate is 2.998370 bits for C16 and 0.927982 bits for C64. The Foundry-only `MergeTreeL2SmokeHarness` runs the Smoke fixtures. Compact C16 uses the full Compact parameters and its own level-derived key. The [vectors](../vectors/quorum/) include Compact K320 deployment keys for all six depths. Only C16 has a measured Compact proof. The C64 proof uses Smoke. There are no measured C256–C16384 proofs here.

The gas columns divide each **C16** transaction total by C, rounded up. They estimate amortization at full occupancy. Actual multiproof sharing and calldata bytes change with the draws and statement. The separate C64 Smoke K320 measurement gives 79,240 gas per record. Gas per signature here means per externally authenticated record and excludes the authentication cost.

| C | Depth | Compact bits | Research bits | Compact K320 gas/sig | Smoke K320 gas/sig | Smoke K384 gas/sig |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 2 | 132.921171 | 165.164554 | 750,631 | 318,609 | 322,817 |
| 64 | 3 | 132.919158 | 165.148943 | 187,658 | 79,653 | 80,705 |
| 256 | 4 | 132.911138 | 165.088135 | 46,915 | 19,914 | 20,177 |
| 1,024 | 5 | 132.879494 | 164.867691 | 11,729 | 4,979 | 5,045 |
| 4,096 | 6 | 132.759435 | 164.219876 | 2,933 | 1,245 | 1,262 |
| 16,384 | 7 | 132.359554 | 162.928852 | 734 | 312 | 316 |

Geth's 128 KiB target applies to the serialized transaction. The Compact fixture's wire alone exceeds 131,072 bytes by 86,577 bytes. Its calldata exceeds that limit by 86,692 bytes before the signed envelope. The smaller Smoke fixtures leave room under this target at the cost of very low soundness. The earlier [scaling model](merge-tree-scaling.md) describes a different proposed adapter and wire format.

## Trust boundary and encoding

Deploy the evaluator first, then pass its address and a trusted Rust-generated `.vk` file to the verifier constructor. The file is `depth:u8 || log2(domain):u8 || digestBytes:u8 || outerPrefix:48 || outerFixedRoot:D || childVk:48 || childRoot:48`. D is 40 or 48. The constructor enforces the 128-bit parameter floor through the allowlist of Compact (`log2(domain) = 24`) and Research (`26`). Smoke keys (`16`) revert with `InsufficientSecurityBits()`.

The outer prefix and fixed root are opaque Keccak bytes. Each child component contains six big-endian Goldilocks limbs, each strictly below `0xffffffff00000001`. The constructor rejects an all-zero component or a malformed field encoding. The deployer must verify the configuration against the intended plan and profile. Constructor checks cannot establish the provenance of these bytes. The fixed-root hash, prefix and child identity are immutable. Never take the key or the expected statement from a prover.

Call `verifyMergeProof(bytes32 publicInputsHash, bytes proof)` with the hash of the independently expected root node. In Rust, use `key.public_inputs_hash(&expected)`. The prefix and root of the child come from the trusted `Level<Fp4>` derived bottom up. The outer transcript starts with its own key prefix and absorbs the following hash before the 102 public words and main commitment.

```text
PROGRAM_ID       = keccak256("glaux.quorum.merge.l2.v1")
publicInputsHash = keccak256(PROGRAM_ID || statement || childVk || childRoot)
```

All concatenations are packed. Field elements and integers use big-endian bytes. The endpoints retain 384 bits each. For the public words, each endpoint expands into twelve u32 limbs in least-significant-first order. The verifier checks the full-tree count `4^depth`, nonzero scheme, weight bounds and canonical field encodings.

| Statement byte range | Field |
| --- | --- |
| [0,48) | roster root |
| [48,80) | action digest |
| [80,112) | policy word |
| [112,116) | scheme ID |
| [116,120) | signer count |
| [120,128) | total weight |
| [128,129) | root depth |
| [129,177) | minimum key ID |
| [177,225) | maximum key ID |
| [225,273) | chain digest |

After the statement come the checked outer fixed root, main, auxiliary and quotient roots, 412 packed Fp4 OOD values, three FRI roots, final coefficients, an eight-byte grinding nonce and the [sorted multiproofs](../examples/merge-tree-l2/MergeTreeL2Fri.sol). Trees are ordered main, fixed, auxiliary, quotient, then FRI rounds 0–2. Leaf widths in bytes are 2,224, 568, 160, 224, 256, 256 and 256. Trace indices use coset order. FRI indices are reduced before deduplication. No salts, trailing bytes or witness-selected keys are accepted.

The [generator](../crates/quorum-merge/src/codegen.rs) traces the Rust constraints symbolically and emits a register program. It uses the shared Poseidon2 taps, binds every public block and checks seven quotient chunks. Rust tests compare all residuals against the native evaluation, check source parity, regenerate all six Compact K320 keys and the three Smoke keys, and replay the four committed proofs. Foundry exercises statement rebinding, malformed keys, Smoke rejection in production, different depths and profiles, mutated commitments and paths, noncanonical limbs, truncation, suffixes, helper replacement and delegation.

## Offline reproduction

Run from the repository root with Rust 1.100.1, Foundry 1.7.1, cached solc 0.8.30 and Python 3.10 or later. These commands use the checked-in fixtures. All Rust dependencies are local paths.

```sh
export CARGO_NET_OFFLINE=true
m=quorum/crates/quorum-merge/Cargo.toml
cargo fmt --manifest-path "$m" --check
cargo clippy --manifest-path "$m" --all-targets --offline --locked -- -D warnings
cargo test --manifest-path "$m" --release --offline --locked
cargo run --manifest-path "$m" --release --offline --locked --example codegen -- --check
cargo run --manifest-path "$m" --release --offline --locked --example merge_l2 -- budget

for manifest in Cargo.toml quorum/Cargo.toml; do
  cargo fmt --manifest-path "$manifest" --all --check
  cargo clippy --manifest-path "$manifest" --workspace --all-targets --offline --locked -- -D warnings
  cargo test --manifest-path "$manifest" --workspace --release --offline --locked
done

cargo run --manifest-path quorum/Cargo.toml --release --offline --locked -p quorum-prover -- \
  generate --out-dir quorum/target/generated
export FOUNDRY_CONFIG=quorum/foundry.toml
forge build --offline --force --build-info --ast
FOUNDRY_PROFILE=osaka forge build --offline --force --build-info --ast
forge test --offline --isolate --build-info --ast
FOUNDRY_PROFILE=osaka forge test --offline --isolate --build-info --ast
python3 quorum/scripts/check_runtime.py
python3 -B -m unittest discover -s quorum/scripts -p 'test_*.py'

export FOUNDRY_TEST=quorum/examples/merge-tree-l2
out=quorum/target/merge-tree-l2
forge test --offline --isolate --out "${out}-out" --cache-path "${out}-cache" -vv
FOUNDRY_PROFILE=osaka forge test --offline --isolate --out "${out}-out-osaka" --cache-path "${out}-cache-osaka" -vv
python3 -B quorum/scripts/check_example_runtime.py merge-tree-l2
```

To regenerate the Solidity evaluator, omit `-- --check` from the codegen command. If the compiled evaluator changes, recompute its runtime hash and update the verifier pin before testing. To regenerate the fixtures and Compact keys, run the commands below. Compact proving and preprocessing require substantially more time and memory than the Smoke cases. The final example writes both digest variants for one chosen configuration under `quorum/target/merge-keys`.

```sh
unset FOUNDRY_TEST
for task in fixture fixture64 compact-fixture compact-keys; do
  cargo run --manifest-path "$m" --release --offline --locked --example merge_l2 -- "$task"
done
cargo run --manifest-path "$m" --release --offline --locked --example merge_l2 -- key compact 256
```
