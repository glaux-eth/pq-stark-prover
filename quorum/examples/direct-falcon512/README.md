# Direct Falcon-512 verification

**Unaudited research software. Do not use it to authorize real funds or upgrades.**

| File | Role |
| --- | --- |
| [`DirectFalcon512Verifier.sol`](DirectFalcon512Verifier.sol) | Round-3 padded Falcon-512 `verify(pk, message, sig)`. Imports nothing. |
| [`DirectFalcon512QuorumErc8569Verifier.sol`](DirectFalcon512QuorumErc8569Verifier.sol) | `IQuorumVerifier` (`0xcf61b5e4`) adapter for 1 to 12 signatures |
| [`DirectFalcon512Bench.t.sol`](DirectFalcon512Bench.t.sol) | Known answers, rejection tests and gas measurements |

## Profile

This is the NIST **Round-3** padded profile, matching [`crates/falcon-512`](../../../crates/falcon-512). It is **not FN-DSA**. Draft FIPS 206 changes the transcript, including a BUFF transform that binds the public key, so FN-DSA signatures will not verify here and these signatures will not verify under FN-DSA. The message is hashed exactly as supplied, with no context string and no public-key binding.

- **Public key, 897 bytes.** Header `0x09`, then 512 big-endian 14-bit coefficients. Each must be below 12,289.
- **Signature, 666 bytes.** Header `0x39`, a 40-byte nonce, then a 5,000-bit compressed `s2` with zero padding. Negative zero, magnitudes above 2,047, overruns and nonzero padding are rejected.
- **Challenge.** SHAKE256 over `nonce || message`. Big-endian 16-bit draws of 61,445 or more are rejected.
- **Bound.** `s1 = c - s2*h` is centered in `[-6144, 6144]`, and `||s1||^2 + ||s2||^2` may not exceed 34,034,726.

Malformed keys and signatures return `false`. Malformed ABI encoding reverts in the Solidity decoder, and the adapter treats any revert as `false`.

## Implementation

Polynomials are packed as eight 32-bit lanes per word, so one `MUL` multiplies eight coefficients by a twiddle and one Montgomery step (`R = 2^16`) reduces all eight. Lane bounds are stated next to each transform. The 512 twiddles are derived in memory from eight seeds and six factors. Keccak lanes are stored as four copies per word, which turns rotations into plain shifts and needs cleanup only every second round.

The verifier uses fixed memory offsets. This is safe only because `verify` is the external entry point, so do not copy the private functions into another contract.

## Quorum proof

The adapter follows [`DirectLeanSphincsQuorumErc8569Verifier`](../DirectLeanSphincsQuorumErc8569Verifier.sol): the same policy word, 128-leaf Keccak-256 roster, code-hash pin, rejection of empty code and all `0xef`-prefixed bytecode and `SELF` check.

- The proof is a 32-byte `actionHash` followed by exactly `k` records of 1,788 bytes: `uint8 index || publicKey (897) || bytes32[7] siblings || signature (666)`.
- Each member signs the raw 32 bytes of `keccak256(abi.encode(ACTION_TAG, rosterRoot, policy, actionHash))`, with `ACTION_TAG = keccak256("glaux.quorum.direct.falcon512.action.v1")`.
- The consumer binds chain, account, nonce and validity window in `actionHash` and enforces replay protection. The proof reveals who signed.

## Which signatures are measured

**Standalone verification** covers all 16 [Round-3 KATs](../../../crates/falcon-512/tests/vectors/round3.txt) and the two archived norm cases, with 34,034,726 accepted and 34,034,727 rejected.

**ERC-8569 quorum (`REAL_DISTINCT_KEYS`)** uses the [public test vectors](../../../crates/falcon-512/tests/vectors/real-quorum-vectors.txt) generated with the Round-3 reference key generator and Gaussian sampler. The three 897-byte encodings contain 890, 890 and 892 nonzero bytes. Their public polynomials have 511, 512 and 512 nonzero coefficients. The tests require distinct keys with canonical coefficients and at least 400 nonzero coefficients each. **The deterministic test seeds are public. Anyone can reproduce these keys.**

The first three lines are hex public keys. Each subsequent line holds a member number, message and padded signature. The first nine signatures cover five action digests, including the two modified rosters.

| Roster | Threshold | Signing members |
| --- | ---: | --- |
| Slots 0, 1, 2 | 1 | 0 |
| Slots 0, 1, 2 | 2 | 0, 1, 2, reused across all three pairs |
| Member 2 moved to slot 127 | 2 | 0, 2 |
| Member 0 also enrolled at slot 5 | 1 | 0 |
| Member 0 also enrolled at slot 5 | 2 | 0, 1 for the valid control, then 0 twice for rejection |

The last nine signatures test the standalone verifier with messages from 0 to 500 bytes around SHAKE256 rate boundaries. Rust and Solidity verify all 18 signatures. The adapter checks each quorum signature against the digest derived from the roster, policy and action.

## Results

Measured on Darwin arm64 (`solc 0.8.30`, `via_ir = false`, `--isolate`, identical Prague and Osaka runtimes, no `CLZ`). Runtime sizes: `DirectFalcon512Verifier` **`9,419 B`** (`keccak256` `0x17f134c9369d32b7acbc159da560dc8aef6f35ba2d7223bb56a3b8bc00e8a4b3`), `DirectFalcon512QuorumErc8569Verifier` **`3,546 B`**. Across all 16 Round-3 KATs, `verify` execution gas spans `831,810` (8 SHAKE256 permutations) to `879,145` (9 permutations).

| Call | Calldata (B) | Execution gas | EIP-7623 transaction gas |
| --- | ---: | ---: | ---: |
| `verify`, KAT row 0 (8 permutations) | 1,828 | 831,810 | 879,226 |
| `verify`, KAT row 1 (9 permutations) | 1,828 | 879,054 | 926,434 |
| `verify`, member 0 on the 2-of-3 digest (8 permutations) | 1,828 | 831,810 | 879,214 |
| `verifyQuorum`, 1-of-3 (9 permutations) | 1,988 | 891,532 | 942,996 |
| `verifyQuorum`, 2-of-3 (members 0 and 1, 8 permutations each) | 3,780 | 1,683,470 | 1,763,354 |

Transaction gas is `21,000 + max(execution + 4 * tokens, 10 * tokens)` with one token per zero calldata byte and four per nonzero byte. It models a transaction sent directly to the measured contract. Under `--isolate` the adapter's execution figure includes cold access to the signature verifier. Consumer execution is excluded.

Both quorum calls use the execution branch of the formula. Compared with the sparse `v0.9.0` fixtures, the 1-of-3 calldata rose from 4,925 to 7,616 tokens (**+10,764 gas**) and the 2-of-3 calldata from 9,342 to 14,721 tokens (**+21,516 gas**). These deltas include the complete ABI input. One extra SHAKE256 permutation raised 1-of-3 execution by 47,244 gas. One fewer permutation cut 2-of-3 execution by 47,244 gas. The net transaction changes were **+58,008** and **−25,728** gas respectively.

## Reproduction

After the [offline preparation](../../README.md#offline-reproduction), run from the repository root.
The tests read the Rust known-answer and quorum vectors. Foundry accepts file permissions from a config file only, so they use [`foundry.direct-falcon512.toml`](../../foundry.direct-falcon512.toml), which is `quorum/foundry.toml` plus that read permission.

```sh
cargo test --offline --locked -p falcon-512
FOUNDRY_CONFIG=quorum/foundry.toml forge fmt --check quorum/examples/direct-falcon512/
FOUNDRY_CONFIG=quorum/foundry.direct-falcon512.toml FOUNDRY_TEST=quorum/examples/direct-falcon512 \
  forge test --offline --isolate --out quorum/target/direct-falcon512-out \
  --cache-path quorum/target/direct-falcon512-cache \
  --match-path 'quorum/examples/direct-falcon512/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.direct-falcon512.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/direct-falcon512 \
  forge test --offline --isolate --out quorum/target/direct-falcon512-out-osaka \
  --cache-path quorum/target/direct-falcon512-cache-osaka \
  --match-path 'quorum/examples/direct-falcon512/*.t.sol' -vv
python3 quorum/scripts/check_example_runtime.py direct-falcon512
```

The last command checks that the Prague and Osaka runtimes are identical, within 24,576 bytes and free of `CLZ`. The Foundry tests also scan both runtimes for storage opcodes, and check that the verifier makes no external calls (hence no `MODEXP`) and the adapter exactly one.

### Optional offline regeneration

The [generator](../../scripts/generate_falcon512_vectors.py) requires Python 3, a C compiler and the [Falcon Round-3 reference archive](https://falcon-sign.info/Falcon-impl-20211101.zip). It checks the archive SHA-256, builds the reference with emulated floating point, signs with `FALCON_SIG_PADDED` and checks each signature with `falcon_verify`. It emits only public vectors. With the archive available locally, compare the output from the repository root.

```sh
python3 -B quorum/scripts/generate_falcon512_vectors.py Falcon-impl-20211101.zip \
  | cmp - crates/falcon-512/tests/vectors/real-quorum-vectors.txt
```
