# Direct Calendar-SHRINCS on Ethereum

**EXPERIMENTAL / PROTOTYPE / NON-NIST.** The standalone verifier has no storage. The ERC-8569 adapter pins its runtime code hash and checks exactly one to four approvals.

## Signature wire format

The 40-byte public key is `calendar_p || R_master`. All multi-byte fields are big-endian. Hash nodes are the leading 20 bytes of Ethereum Keccak-256. The master commitment hashes `"CALSHRINCS:MASTER:v1" || calendar_root || hash20(fallback_pk)`.

| Envelope | Fields in order |
|---|---|
| Fast, 2,261 bytes | `0x01 || 0x00 || uint16 epoch || uint8 replica || uint16 leaf || zero[6] || bottom WOTS+C[804] || bottom path[200] || top WOTS+C[804] || top path[100] || calendar path[320] || fallback key hash[20]` |
| Fallback, 6,834 bytes | `0x02 || 0x01 || fallback public key[40] || calendar root[20] || randomizer[20] || FORS[3740] || hypertree[3012]` |

Fast coordinates satisfy `epoch < 8192`, `replica < 8` and `leaf < 32768`. The Merkle path heights are 10, 5 and 16. The bottom WOTS+C signs the 32-byte digest. The upper one signs the 20-byte bottom root. The fallback message hash starts with the randomizer and fallback public key, then `0x0012 || "leanSPHINCS:160-v1" || "CALSHR01" || digest`. Fallback accepts the disabled-calendar sentinel and enforces the standard-profile index bound `index < 2^20`, 17 height-10 FORS openings, and hypertree heights 5, 5 and 20.

Both paths use `P || uint8 layer || uint64 tree || uint8 type || uint32 leaf || uint32 a || uint32 b` as the hash prefix. Every WOTS+C opening comprises a four-byte counter and 40 chain values. The first 40 high-to-low nibbles of the type-7 hash must sum to 375.

## ERC-8569 proof layout

`verifyQuorum(bytes32,bytes32,uint256,bytes)` uses selector `0xcf61b5e4`. Its third argument is the version-one count-mode policy word. A proof contains `domainHash[32] || actionHash[32]` followed by as many records as the policy threshold specifies. Each record contains `uint8 index || calendar public key[40] || siblings[7][32] || envelope`. The record's first envelope byte fixes its length. Fast and fallback envelopes can appear in either order when the roster indices are strictly increasing. The adapter rejects repeated master commitments. [Policy format](../../PROFILE.md#statement-and-policy)

The roster has 128 leaves, with zero for empty leaves and `keccak256(0x00 || publicKey)` for enrolled keys. Internal nodes hash the left and right words in that order. The action digest is `keccak256(abi.encode(ACTION_TAG, domainHash, rosterRoot, policy, actionHash))`. The member signs `keccak256(abi.encode(MEMBER_TAG, actionDigest, uint8(index), keccak256(publicKey)))`. Membership and action digests are computed independently by the Rust fixture exporter.

The host must derive the expected digest from its own domain and intended action, bind the chain, account, nonce and validity window, and enforce action replay protection. For each fast approval it must also atomically enforce monotonic epochs and one-time leaf use per signer and replica outside the verifier. Fast signers must durably reserve leaves before signing. Fallback requires no leaf state.

## Direct transaction gas (Prague == Osaka)

With `--isolate`, `vm.lastCallGas()` measures execution inside the verifier or adapter, including cold access to the verifier from the adapter. Fixture loading, deployment and caller-side ABI encoding are excluded. The benchmark counts one token per zero byte and four per nonzero byte of the complete ABI call, including the selector and padding. EIP-7623 transaction gas is `21,000 + max(execution + 4 × tokens, 10 × tokens)`.

| Call | Calldata (B) | Tokens | Execution gas | EIP-7623 transaction gas |
| --- | ---: | ---: | ---: | ---: |
| Standalone fast | 2,500 | 9,457 | 97,477 | 156,305 |
| Standalone fallback | 7,076 | 27,716 | 205,141 | 337,005 |
| 1-of-1 fast | 2,756 | 10,583 | 108,744 | 172,076 |
| 1-of-1 fallback | 7,332 | 28,842 | 217,384 | 353,752 |
| 2-of-3 fast | 5,284 | 20,521 | 212,496 | 315,580 |
| 2-of-3 mixed | 9,860 | 38,789 | 321,334 | 497,490 |
| 2-of-3 fallback | 14,436 | 57,075 | 430,232 | 679,532 |

Standard gas exceeds the calldata floor for every fixture. The tests enforce Osaka's EIP-7825 cap of 16,777,216 gas on each total.

## Run from the repository root

```sh
mkdir -p quorum/target
cargo run --release -p calendar-shrincs-bench --example export_solidity_fixtures > quorum/target/calendar-shrincs-fixtures.json
(
    cd quorum/examples/direct-calendar-shrincs
    FOUNDRY_CONFIG=foundry.toml forge test --root . --offline --isolate -vv
    FOUNDRY_CONFIG=foundry.osaka.toml forge test --root . --offline --isolate -vv
)
python3 -B quorum/scripts/check_example_runtime.py direct-calendar-shrincs
```

The exporter uses fixed public test seeds and checks its signed envelopes against the Rust verifier before writing the JSON. Both Foundry configurations pin Solidity 0.8.30 and compile separately for Prague and Osaka with `via_ir = false`. The parity check compares both deployed runtimes, enforces the 24,576-byte limit, and rejects CLZ.
