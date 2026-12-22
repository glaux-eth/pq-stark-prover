# Recursive proof wire format

> **Legacy / P2SPX v2.** Superseded by the FIPS 205 Mainnet profile; see [SLH-DSA recursion](slh-recursion.md) and [v3 measurements](evidence-v3.md).

All integers are big-endian. A field word occupies eight bytes and must be less than `0xffffffff00000001`. A cubic word is three consecutive field words in coefficient order. A K384 digest occupies 48 unrestricted bytes. No length prefixes or alignment bytes occur inside the proof.

For the [128-signature fixture](evidence-v2.md), the bridge occupies 8,800 bytes, the context 8,504 and the outer proof 89,960. The complete proof is 107,264 bytes. The ABI calldata and type 2 RLP envelope bring the encoded transaction to 107,800 bytes.

## Bridge

The proof starts with the 352-byte ABI encoding of the eleven [header fields](../crates/bridge/src/erc4337_glaux_v1/abi.rs). Version is 2. The program ID is the Keccak-256 hash of `glaux.p2spx.stark.v2.scheme3`. The verifier checks the program ID in the header and computes `publicInputsHash = keccak256(proof[0..352])`. The separately tagged registration hash uses `glaux.stark.header.v1`.

The batch builder chooses `header.validUntil`. The proof binds that expiry through `publicInputsHash`. A signer who requires an expiration must include it in the data committed by `userOpHash`. The per-operation Merkle path has at most seven siblings.

Read exactly the declared operation count. Each record contains `userOpHash[32] || keyCount[1] || key[33] || optional second key[33]`. A key is `0xa2 || seed[16] || root[16]`. Both seed and root contain two canonical field words. Each key ID is the Keccak-256 hash of its complete 33 bytes. IDs must be nonzero and strictly increasing within a record.

| Keys | Bytes | Signed pairs |
| ---: | ---: | ---: |
| 1 | 66 | 1 |
| 2 | 99 | 2 |

Compute the key set hash over the ABI-encoded dynamic array of IDs. Hash the ABI tuple of the signature tag, operation hash and key set hash to obtain the signed digest. Hash the ABI tuple of the operation tag, signed digest, scheme 3, key count and key set hash to obtain the operation leaf. The signature tag hashes `glaux.stark.sig.v1` and the operation tag hashes `glaux.stark.op.v2`. Hash leaves with byte prefix zero and pad with zero nodes to a power of two. Hash pairs with byte prefix one.

Both versions use the same `SIG_TAG`. A signature is portable between v1 and v2 when the `userOpHash` and ordered key IDs match. The operation hash binds the account, nonce, chain and EntryPoint. The versioned operation leaf and header bind the batch to its protocol version.

## Inner public context

The records are followed by exactly 8,504 bytes. The first 8,496 bytes are 1,062 canonical field words. Each commitment is a Poseidon2 digest of six field words. Offsets are half-open byte ranges relative to the start of the context.

| Byte range | Contents |
| --- | --- |
| 0..48 | Main root |
| 48..96 | Auxiliary root |
| 96..144 | Quotient root |
| 144..336 | Four FRI roots |
| 336..6960 | 276 cubic OOD values in main, fixed, auxiliary, quotient, shifted order |
| 6960..8496 | 64 cubic final coefficients, constant first |
| 8496..8504 | Raw unsigned 64-bit nonce |

At capacity 16 the fourth FRI root at `288..336` must be all zero and is omitted from the transcript. The nonce may exceed the field modulus. It must satisfy 24 bits of grinding.

The bridge reconstructs the padded public rows from the records. Each row contains four key limbs followed by eight big-endian 32-bit chunks of the signed digest, each zero-extended to a field word. The K384 transcript starts from the capacity-specific aggregation prefix and absorbs these rows as one field slice. It absorbs each Poseidon2 root as 48 bytes. Main, auxiliary and quotient roots precede the lookup challenges, composition challenge and OOD point respectively. Repeat the cubic OOD squeeze while the last limb is zero. Absorb the OOD slice before the two DEEP challenges, then absorb each FRI root before its fold challenge. Absorb the final polynomial as a cubic slice, check grinding and absorb the eight nonce bytes.

Encode the resulting 48-byte state as twelve big-endian 32-bit integers lifted to field words for the outer transcript. From the same state draw 28 indices with replacement at 21, 23 or 24 bits for capacities 16, 64 or 128. Each K384 draw masks the low bits of the first 64-bit word directly.

## Outer K384 proof

Start from the common L2 prefix. Absorb the 32 raw bytes of `publicInputsHash` in one K384 step with tag `0x04`. Next absorb `stateToFp12(l1State)` as one 96-byte field slice with tag `0x0b`, then absorb the main root. The header hash adds no bytes to the wire. Capacity is already bound by the L1 prefix.

Offsets are relative to the byte immediately following the 8,504-byte context.

| Byte range | Contents |
| --- | --- |
| 0..96 | Main and quotient roots |
| 96..2976 | 69 current, seven quotient and 44 shifted cubic words |
| 2976..3120 | Three FRI roots |
| 3120..4656 | 64 cubic final coefficients |
| 4656..4664 | Unsigned 64-bit nonce |
| 4664..end | Five consecutive multiproofs |

Shifted openings follow the zero-based current-column ranges `0..12`, `36..53` and `54..69` in order. All ranges exclude the upper endpoint.

Verify 29 bits of grinding, absorb the nonce and derive 17 distinct 24-bit draws from the outer transcript. For main and quotient map each draw to `(draw % 512) * 32768 + draw / 512` using integer division. For each FRI tree reduce the draw modulo the tree size. Sort and deduplicate **after** mapping. No prover-supplied indices are accepted.

| Tree | Depth | Leaf bytes |
| --- | ---: | ---: |
| Main | 24 | 552 |
| Quotient | 24 | 168 |
| FRI 0 | 21 | 192 |
| FRI 1 | 18 | 192 |
| FRI 2 | 15 | 192 |

Each tree starts with all its canonical leaf rows in strictly increasing position order. At each level walk the active nodes left to right. Merge present siblings directly and otherwise consume one digest. Continue with the ordered parents until only the expected root remains. K384 uses tag 1 for leaves and tag 2 for inner nodes. The first Keccak branch has prefix `0x80 || tag`. Append the first sixteen bytes of the branch with prefix `0x81 || tag`. The last tree must consume the entire remaining slice, including rejection of a single trailing zero.
