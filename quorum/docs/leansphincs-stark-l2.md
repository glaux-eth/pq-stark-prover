# leanSPHINCS-160 on the EVM · v0.9.0

**Unaudited research software.** Scheme 2 uses the experimental EF signature format. This transparent C16 proof exposes all signing keys, the signed message and the count. It provides no signer privacy. Do not use it to authorize funds.

## Statement and trust boundary

The [fixture](../vectors/quorum/leansphincs-l2-c16.bin) uses the [EF PR #90 key0_0 record](../../lean-sphincs/crates/lean-sphincs-core/tests/vectors/README.md) with Keccak suffix `01`. The repository records extraction from `d06a1ad1` and checks [`b8baf1b` framing](../../lean-sphincs/crates/lean-sphincs-core/tests/reference.rs). It has **one distinct signer**. The prover computes one 84-query L0 proof, reuses it in four L1a slots, then reuses that L1a proof in four L1b slots. The 15 repeated slots contribute zero approvals. Measurements cover this workload only.

The [C16 AIR](../../lean-sphincs/crates/lean-sphincs-recursion/src/single.rs) runs one recursive verifier slot. L1b retains the existing four-group AIR and fixed commitment. Select `preprocess_single()` and `SingleSlot::child_key()` for a Poseidon2-W12 transcript. The hybrid K384-transcript L1b proof used by `L2Statement::replay` is incompatible. The L2 trace checks the child transcript, nonce, quotient, query indices, authentication paths, DEEP terms, folds and final polynomial. Its extra padding selector handles the last word of the 55-column fixed leaf. The generator also runs the trace constraints directly with a changed fixed opening.

Both `verifyProof` and ERC-8569 `verifyQuorum` take `(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes proof)`. Supply the first three values independently. This profile requires every key in the expected roster to sign the same 40 bytes. Keys are strictly increasing by raw 40-byte value. Its Keccak roster differs from the native [weighted Poseidon2 roster](leansphincs-stark-quorum.md). The contract supports neither weighted voting nor inclusion paths for a subset of a larger roster.

- `PROGRAM_ID = keccak256("glaux.leansphincs.stark.l2.v1")`.
- `rosterRoot = keccak256("glaux.leansphincs.roster.v1" || 02 || count_u8 || keys)`.
- Policy is the signed eight-byte message prefix, 23 zero bytes and the required count (1–16). Message bytes 8–39 are the action digest. The EF prefix is `bb0bc657e29b1da9`. Applications using `CALSHR01` must select that prefix and supply a digest scoped to their chain, verifying contract, program, roster, policy, action and replay protection. The raw EF vector supplies no application-level replay protection.

The stateless [adapter](../examples/leansphincs-stark-l2/LeanSphincsStarkErc8569Adapter.sol) pins a trusted verifier at deployment by code hash and program ID. It rejects empty code and all `0xef`-prefixed bytecode, as well as delegated execution, changed code and noncanonical call results. Deploy the generated evaluator first, then the [verifier](../examples/leansphincs-stark-l2/LeanSphincsL2Verifier.sol), then the adapter. The verifier checks the evaluator code hash at construction and on every call. Deployment must authenticate the verifier implementation independently. A program ID alone cannot establish trust.

## Wire and security budget

All integers are big-endian. The wire begins with `02 01 || PROGRAM_ID || count_u8 || rosterRoot || actionDigest || policy || keys || BatchStatement.public_inputs_hash()`. This last field commits to the unpadded ordered pairs. K384 absorbs the Keccak-256 of this entire prefix immediately after the verification key prefix, then the 224 repeat-last padded public field words and the main root. Each 40-byte item packs into six 48-bit words and one 32-bit word. Solidity reconstructs them and the public Horner evaluation. The next 48 bytes carry a checked copy of the fixed root for the shared Merkle reader.

| Offset from fixed root | Bytes | Contents |
| --- | ---: | --- |
| 0 | 192 | Fixed, main, auxiliary and quotient K384 roots |
| 192 | 6,648 | 240 current, 7 quotient and 30 shifted cubic openings |
| 6,840 | 144 | Three FRI roots |
| 6,984 | 384 | 16 cubic coefficients |
| 7,368 | 8 | Nonce |
| 7,376 | variable | Main, fixed, auxiliary, quotient and three FRI multiproofs |

Sorted unique rows precede level-order siblings in each tree. The first four depths are 22, followed by 19, 16 and 13. Only the first four use coset-major order. The parser rejects extra bytes and noncanonical Goldilocks limbs. Rust decodes against an expected batch and verifies before returning a proof.

| Layer | Rows | Blowup | Queries | Grinding bits | Final length | Proving time | Proof bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L0 | 32,768 | 8 | 84 | 0 | 16 | 177.39587325 s | 3,173,576 |
| L1a | 524,288 | 64 | 30 | 24 | 64 | 911.789651166 s | 358,256 |
| L1b | 32,768 | 64 | 28 | 24 | 64 | 39.934203708 s | 256,648 |
| L2 | 8,192 | 512 | 17 distinct | 29 | 16 | 55.899029042 s | 138,232 |

The inner sizes use `Proof::to_bytes`. The L2 row uses the K384 multiproof alone. The 251-byte fixture header brings the complete wire to 138,483 bytes. Its Keccak-256 is `0x12f56578d49d2ddaa7359ddc4db2e3f11881dfb6feebe67af180a101413787fa`.

On arm64 macOS and Rust 1.100.1, the initial run reached 2,893,332,480 bytes peak RSS. The resumed process reached 1,708,277,760 bytes. The first process proved through L1b. The second rebuilt L1b in 48.528745 s from the same column-major witness checkpoint before proving L2. Both RSS values use macOS `getrusage` for the prover child process. L1b time combines 0.236588875 s for witness construction and 39.697614833 s for preprocessing and proving. L2 includes native L1b verification and preprocessing. Timings exclude checkpoint I/O, encoding and final verification. Other release tests ran concurrently. A second checkpoint replay reproduced all 138,483 bytes, including nonce 251,442,275. It took 41.845609583 s for L1b preprocessing and proving and 48.784599291 s for L2, with peak RSS of 1,934,475,264 bytes.

The [finite classical Johnson union](../../lean-sphincs/crates/lean-sphincs-recursion/src/soundness.rs) is **101.815091603348 bits** for the measured parameters. There is no reduced test domain. All layers use Fp3 and maximum FRI arity 8. L2 has 177 main, 56 fixed and 7 auxiliary columns, 247 constraints of maximum degree 8 and 277 OOD openings. Its list-parameter-four calculation batches 277 terms. The union charges 16 L0 proofs, four L1a proofs, one L1b and one L2 including lookup errors and the L2 Horner check. Grinding discounts only query errors. This conditional estimate excludes hash attacks, Fiat–Shamir reduction losses and implementation errors. It makes no production or post-quantum security claim.

## Prague and Osaka

Solc 0.8.30, optimizer 10,000, `via_ir = false`, no CBOR metadata. Both builds have byte-identical runtimes below 24,576 bytes with no storage, CLZ or MODEXP. Hashes refer to artifacts with immutable slots zeroed.

| Contract | Runtime bytes | Keccak-256 |
| --- | ---: | --- |
| LeanSphincsL2AirEval | 17,564 | `0xfdfdf75ca00062aecf03c15dfae500235a4d4c18ae69f757829ecb14bb8f8850` |
| LeanSphincsL2Verifier | 13,756 | `0xc474859660cd64772e59bbe0d384cf68a29c1531f3010fd3ca4d73b69e1c99e8` |
| LeanSphincsStarkErc8569Adapter | 1,204 | `0x5aacdca2df53a98029f1ad6f595a8ef4e372df5b63214e31e68d98a6d6e041fe` |

| Isolated call on either fork | Execution gas | ABI bytes | Tokens | EIP-7623 gas | Osaka headroom |
| --- | ---: | ---: | ---: | ---: | ---: |
| `verifyProof` | 7,746,992 | 138,660 | 552,063 | 9,976,244 | 6,800,972 |
| `verifyQuorum` | 7,813,482 | 138,660 | 552,063 | 10,042,734 | 6,734,482 |

Each call contained 859 zero bytes and 137,801 nonzero bytes. The [Foundry tests](../contracts/test/LeanSphincsL2Verifier.t.sol) read `vm.lastCallGas()` and count each zero calldata byte once and each nonzero byte four times. Direct transaction gas is `21000 + max(execution + 4 × tokens, 10 × tokens)`. Headroom is 16,777,216 minus this amount. No transaction was broadcast. The figures exclude deployment, access lists, controller dispatch and an application call. Both calls exceed 128 KiB before transaction framing. A node enforcing that transaction-pool limit would reject them.

## Offline reproduction

From the repository root with the local toolchains and cached solc installed, run the following. The optional generator needs several GiB of RAM and can take tens of minutes.

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true FOUNDRY_CONFIG=quorum/foundry.toml
forge fmt --check quorum/examples/
cargo fmt --all -- --check
cargo fmt --manifest-path lean-sphincs/Cargo.toml --all -- --check
cargo clippy --manifest-path lean-sphincs/Cargo.toml --all-targets --offline -- -D warnings
cargo test --release --offline --manifest-path lean-sphincs/Cargo.toml
cargo build --release --offline --manifest-path lean-sphincs/Cargo.toml --examples
lean-sphincs/target/release/examples/codegen --check
lean-sphincs/target/release/examples/keys
# Optional regeneration. Append --resume to reuse a completed checkpoint.
python3 -c 'import resource, subprocess
subprocess.run(["lean-sphincs/target/release/examples/c16","lean-sphincs/target/c16.trace"],check=True)
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)'
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- generate --out-dir quorum/target/generated
for profile in default osaka
do
  export FOUNDRY_PROFILE=$profile
  forge build --offline --force --build-info --ast --sizes
  forge test --offline --isolate --match-path quorum/contracts/test/LeanSphincsL2Verifier.t.sol -vv
  forge test --offline
done
python3 quorum/scripts/check_runtime.py
python3 -B -m unittest discover -s quorum/scripts -p 'test_*.py'
```
