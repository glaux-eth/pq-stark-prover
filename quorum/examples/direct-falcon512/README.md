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

The adapter follows [`DirectLeanSphincsQuorumErc8569Verifier`](../DirectLeanSphincsQuorumErc8569Verifier.sol): the same policy word, 128-leaf Keccak-256 roster, code-hash pin, `0xef01` rejection and `SELF` check.

- The proof is a 32-byte `actionHash` followed by exactly `k` records of 1,788 bytes: `uint8 index || publicKey (897) || bytes32[7] siblings || signature (666)`.
- Each member signs the raw 32 bytes of `keccak256(abi.encode(ACTION_TAG, rosterRoot, policy, actionHash))`, with `ACTION_TAG = keccak256("glaux.quorum.direct.falcon512.action.v1")`.
- The consumer binds chain, account, nonce and validity window in `actionHash` and enforces replay protection. The proof reveals who signed.

## Which signatures are measured

- **One signature:** the Round-3 KATs in [`crates/falcon-512/tests/vectors`](../../../crates/falcon-512/tests/vectors). All 16 must verify, and the two archived norm cases must give 34,034,726 accepted and 34,034,727 rejected.
- **Quorum:** the KAT secret keys are not available, so no KAT can sign an action digest. The quorum tests use deliberately **weak keys** `h = 23 * X^i`, for which anyone can compute a short signature. The signatures satisfy the real verification equation and take the same code path. `testGasDirectOneSignatureWeakKey` measures one directly so that it can be compared with the KAT figures.

Gas varies between signatures, mainly because hash-to-point takes eight or nine Keccak permutations (twelve of the 16 KATs need nine). The benchmark logs the count for the weak-key signatures.

## Results

Measured on Darwin arm64 (`solc 0.8.30`, `via_ir = false`, `--isolate`, Prague and Osaka bit-identical: `7 identical runtimes <= 24576 B, 0 CLZ`). Runtime sizes: `DirectFalcon512Verifier` **`9,419 B`** (`keccak256` `0x17f134c9369d32b7acbc159da560dc8aef6f35ba2d7223bb56a3b8bc00e8a4b3`), `DirectFalcon512QuorumErc8569Verifier` **`3,546 B`**. Across all 16 Round-3 KATs, `verify` execution gas spans `831,810` (8 SHAKE256 permutations) to `879,145` (9 permutations).

| Call | Calldata (B) | Execution gas | EIP-7623 transaction gas |
| --- | ---: | ---: | ---: |
| `verify`, KAT row 0 (8 permutations) | 1,828 | 831,810 | 879,226 |
| `verify`, KAT row 1 (9 permutations) | 1,828 | 879,054 | 926,434 |
| `verifyQuorum`, 1-of-3 | 1,988 | 844,288 | 884,988 |
| `verifyQuorum`, 2-of-3 | 3,780 | 1,730,714 | 1,789,082 |

Transaction gas is `21,000 + max(execution + 4 * tokens, 10 * tokens)` with one token per zero calldata byte and four per nonzero byte. It models a transaction sent directly to the measured contract. Under `--isolate` the adapter's execution figure includes cold access to the signature verifier. Consumer execution is excluded. Because the quorum rows use sparse weak public keys (`~894` zero bytes per 897-byte key), full-entropy Falcon-512 public keys add roughly `10.7k` calldata-token gas per signer to the quorum transaction total while leaving execution gas unchanged.

## Reproduction

After the [offline preparation](../../README.md#offline-reproduction), run from the repository root.
The tests read the Rust known-answer vectors. Foundry accepts file permissions from a config file only, so they use [`foundry.direct-falcon512.toml`](../../foundry.direct-falcon512.toml), which is `quorum/foundry.toml` plus that read permission.

```sh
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
