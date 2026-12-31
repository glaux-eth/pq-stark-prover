# EIP-8288 wire formats

All byte ranges below are half-open. The draft snapshots and vector provenance
are recorded in the [upstream lock](../vectors/eip8288/upstream-lock.json).

## Master dependency verification frame

The frame uses mode `5` and carries one to 256 concatenated 96-byte declarations.

| Range | Field |
| --- | --- |
| 0–31 | Zero padding |
| 31–32 | Scheme `0x10`. Scheme `0x11` is reserved |
| 32–64 | Data hash |
| 64–96 | Verification-key field. For `0x10`, this is the 16-byte seed followed by the 16-byte root |

The target is absent. Value, flags, and state gas are zero. The preceding
frame, when present, must clear `ATOMIC_BATCH_FLAG = 0x04`. Execution gas equals
`3,000 × declaration_count`. The frame receipt reports success, the full
execution limit, zero state gas, and an empty log list. The transaction
intrinsic and calldata floor surcharge is `30,000 × declaration_count`,
including duplicates. An all-zero
data hash resolves to the containing transaction's signature hash. Resolve
before sorting and deduplicating the declared tuples.

Master block dependency hashing remains open because the snapshot leaves
`DEPS_HASH` unspecified. The mode 0 and mode 1 wrapper checks cover typed
dependency lists, per-transaction and per-wrapper limits of 16 unique
leanSPHINCS dependencies, exact coverage, and witness shape. Transport,
transaction lookup, and witness verification belong to the caller.

## PR #13057 proof frame

The EIP-8141 mode is `PROOF = 3`. The aggregatable target is the provisional
`LEANSPHINCS_VERIFIER` address, `0x00000000000000000000000000000000000081a3`.
The 82-byte aggregatable claim is `0x28 0x28 || key[40] || message[40]`.
EIP-8141 also allows generic claim key and message lengths from 32 to 64.
Every claim key must be nonzero. Proof frames declare zero value and zero state gas.

| Form | Flags | Frame data | SSZ proofs entry |
| --- | --- | --- | --- |
| Inline | `0` | `claim \|\| proof`, with exactly 6,772 proof bytes for aggregation eligibility | Proof bytes |
| Stripped | `0x40` | `claim \|\| proof_length:u32be`, exactly 86 bytes | Empty byte list |

The only valid stripped length is 6,772, encoded as `00 00 1a 74`. Stripping
requires valid aggregation fields, at least 23,600 execution gas, and block or
mempool aggregate context. The minimum comprises 100 warm frame-entry gas and
23,500 native verification gas. Other inline proof frames can remain
unaggregated subject to EIP-8141 verification.

Both forms project into the SSZ payload as flags zero and data
`claim || proof_length:u32be`. The typed transaction API calculates the payload
root, 40-byte signature hash, 32-byte transaction hash, and type-prefixed
transaction trie value. The payload root and both hashes are invariant under
stripping. The trie commitment includes ordered proof entries and changes when
a signature is stripped. This implements the EIP-8141 Merkleization rules for
typed inputs. Ethereum transaction decoding and full transaction validation
belong to the caller.

The EVM-visible flags are zero and the data length is 6,854 for an aggregatable
frame. The frame consumes its full execution limit. Inline and stripped forms
contribute the same intrinsic data tokens, `tokens_in(claim) + 4 × 6,772`, and
calldata floor gas, `64 × (70 + 82) + 48 × 6,772 = 334,784`.

A zero message of length 40 resolves to the containing transaction's 40-byte
signature hash. Encode resolved dependencies as
`bytes32(0x10) || key[40] || message[40]`. Sort by key then message and deduplicate
after resolution. Only stripped frames contribute to the block's aggregate.
`block_deps_hash` is Keccak-256 over the concatenated canonical 112-byte entries.
`dependency_proof_hash` is Keccak-256 over the bare aggregate bytes. The block
proof is empty exactly when the block has no stripped dependencies. Both
commitments then equal Keccak-256 of empty input.

The block digest preserves the frame key order, seed before root. The internal
leanVM claim digest places each root before its seed. A networking coverage
digest has separate semantics.

The full PR diff specifies a 1,048,576-byte dependency-proof maximum checked
before hashing. It sets no independent `MAX_AGGREGATED_DEPS` count. The
transaction and block rules bound how many stripped frames fit. The 100,000 gas
mempool prefix limit comes from EIP-8141 and admits at most four leanSPHINCS
proof frames. The leanVM child and raw-signature counts in the PR are proving
step limits of the pinned bindings.

The SSZ rules draw on [EIP-6493](https://eips.ethereum.org/EIPS/eip-6493),
[EIP-7495](https://eips.ethereum.org/EIPS/eip-7495),
[EIP-7916](https://eips.ethereum.org/EIPS/eip-7916),
[EIP-8016](https://eips.ethereum.org/EIPS/eip-8016) and
[EIP-8526](https://eips.ethereum.org/EIPS/eip-8526).

## PR #12667 committed verification key

The input is exactly 32 bytes. The identifier is
`keccak256(b"EIP8288:vk:v1" || program_commitment[32])`. The tag is 13 ASCII bytes.
Program authentication requires the pinned Lean proof system. See the
[compatibility status](eip8288-compatibility.md).
