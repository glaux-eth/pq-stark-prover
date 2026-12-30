# Direct ML-DSA-65 verification

**Unaudited research software. Do not use it to authorize real funds or upgrades.**

Pure-mode [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) ML-DSA-65 verification in the EVM, with no
precompile, storage or external call, and an `IQuorumVerifier` (`0xcf61b5e4`) adapter on top of it.

| File | Role |
| --- | --- |
| [`DirectMlDsa65Verifier.sol`](DirectMlDsa65Verifier.sol) | Stateless verifier with no imports. `verify(pk, message, context, sig)`, plus an overload for the empty context |
| [`DirectMlDsa65QuorumErc8569Verifier.sol`](DirectMlDsa65QuorumErc8569Verifier.sol) | ERC-8569 adapter for one to three approvals from a 128-leaf Keccak-256 roster |
| [`DirectMlDsa65Bench.t.sol`](DirectMlDsa65Bench.t.sol) | Known-answer, negative and gas tests |
| [`solidity_fixtures.rs`](../../../crates/ml-dsa-65/examples/solidity_fixtures.rs) | Generates `fixtures/` with the reference crate |

## Verifier

Each 256-bit word holds four 64-bit lanes. One Keccak-f[1600] call permutes four states and one NTT transforms
four polynomials.

| Step | Work for a 32-byte message |
| --- | --- |
| `ExpandA`, 30 SHAKE128 streams | 8 batches of 5 permutations (150 if run one at a time) |
| `tr`, `mu`, `SampleInBall`, final challenge | 15 + 1 + 1 + 7 permutations (`SampleInBall` can need a second block) |
| Forward NTT of 5 `z`, 1 `c` and 6 `t1` polynomials | 3 batches |
| Inverse NTT of 6 `w` polynomials | 2 batches |

- NTT products use a precomputed quotient per zeta, and lanes are reduced lazily. The matrix product is reduced
  once, with a Montgomery step. The bounds are stated next to each function.
- Zetas are derived from 1753 at run time, so there is no table to audit.
- `ExpandA` handles rejected candidates in the affected lane only and squeezes further blocks if a lane runs short.
  Gas therefore depends on `rho`, and slightly on the challenge.
- Lengths, hint encoding and the bound on `z` are checked before any hashing. Every malformed input returns `false`.

### On-chain `ExpandA` or a precomputed matrix

This verifier takes the standard 1,952-byte key and expands `A` on every call. That is 40 of the 64 permutations.
A deployment with a fixed set of keys could store `NTT(A)` per key instead, at least 22,080 bytes at 23 bits per
coefficient, and skip them. The cost is a large deployment per key and a registration step that must prove the stored
matrix is the expansion of `rho`. An unchecked matrix breaks the scheme. That variant is not implemented here.

## Quorum adapter

It follows [`DirectLeanSphincsQuorumErc8569Verifier`](../DirectLeanSphincsQuorumErc8569Verifier.sol), including the
code-hash pin, the rejection of empty code and all `0xef`-prefixed bytecode and the refusal of delegated execution.

- The proof is a 32-byte `actionHash` and exactly `k` records of 5,486 bytes, by strictly increasing index:
  `uint8 index || publicKey (1,952) || bytes32[7] siblings || signature (3,309)`.
- Occupied leaves are `keccak256(0x00 || publicKey)`, empty leaves are zero and nodes are `keccak256(left || right)`.
- Members sign the raw 32-byte `actionDigestFor(rosterRoot, policy, actionHash)` with an empty ML-DSA context. The
  action tag is `keccak256("glaux.quorum.direct.mldsa65.action.v1")`.
- The policy word must select count mode with a threshold of 1 to 3. The tests measure 1 and 2 only. Check a
  threshold of 3 against the 16,777,216 gas transaction cap (EIP-7825) before relying on it.
- The consumer binds chain, account, nonce and validity window in `actionHash`, and enforces the last two. The proof
  reveals who signed.

## Measurements

Measured on Darwin arm64 (`solc 0.8.30`, `via_ir = false`, `--isolate`, Prague and Osaka bit-identical: `7 identical runtimes <= 24576 B, 0 CLZ`). Runtime sizes: `DirectMlDsa65Verifier` **`12,860 B`**, `DirectMlDsa65QuorumErc8569Verifier` **`3,598 B`**.

| Path | Calldata (B) | Prague execution gas | Osaka execution gas | EIP-7623 transaction gas |
| --- | ---: | ---: | ---: | ---: |
| `verify`, 1 signature | 5,572 | 6,059,365 | 6,059,365 | 6,165,917 |
| `verifyQuorum`, 1 signature | 5,700 | 6,073,512 | 6,073,512 | 6,183,972 |
| `verifyQuorum`, 2-of-3 | 11,172 | 12,083,118 | 12,083,118 | 12,280,566 |

Execution gas is the cost of one `STATICCALL` with a warm target, timed inside a helper contract. Under `--isolate`
the adapter's own call to the verifier is cold, as in a real transaction. Transaction gas is
`21,000 + max(execution + 4 * tokens, 10 * tokens)`, counting four tokens per nonzero byte and one per zero byte.

## Known answers

The crates keep seeds and SHAKE256 fingerprints, so the binary fixtures have to be generated.

- The key in `kat.bin` is NIST ACVP ML-DSA-keyGen-FIPS204 group 2 case 26. The first signature is the deterministic
  OpenSSL signature of `"abc"` under context `"quorum"`. The generator and the Solidity tests both check these two
  against the fingerprints in [`vectors.rs`](../../../crates/ml-dsa-65/tests/vectors.rs). The Solidity check uses a
  separate SHAKE256 implementation.
- The other signatures come from the reference crate. They cover the empty context, a 4,096-byte message with a
  255-byte context, and the quorum digests.
- **There is no NIST ACVP sigVer vector in the repository**, so none is tested here.
- The quorum keys use public seeds. Never use them outside tests.

## Reproduction

Complete the [offline preparation](../../README.md#offline-reproduction), then run from the repository root.

```sh
cargo run --release --locked --offline --manifest-path crates/ml-dsa-65/Cargo.toml --example solidity_fixtures

FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/direct-mldsa65 \
  forge test --offline --isolate --out quorum/target/direct-mldsa65-out \
  --cache-path quorum/target/direct-mldsa65-cache \
  --match-path 'quorum/examples/direct-mldsa65/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/direct-mldsa65 \
  forge test --offline --isolate --out quorum/target/direct-mldsa65-out-osaka \
  --cache-path quorum/target/direct-mldsa65-cache-osaka \
  --match-path 'quorum/examples/direct-mldsa65/*.t.sol' -vv
python3 quorum/scripts/check_example_runtime.py direct-mldsa65
```

The last command compares the Prague and Osaka runtimes byte for byte and checks the EIP-170 limit and the absence of
CLZ. The Solidity tests also scan both runtimes for storage, call and creation opcodes.
