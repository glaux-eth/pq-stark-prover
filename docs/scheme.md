# P2SPX-C-GL8-128s

> **Legacy / P2SPX v1–v2.** Experimental scheme superseded by NIST FIPS 205 (`SLH-DSA-SHA2-128s`); see [SLH-DSA recursion](slh-recursion.md) and [v3 measurements](evidence-v3.md).

This is an experimental, deterministic, stateless hash-based signature scheme. A security proof is pending. The parameter name does not establish a security level. The reference signer uses variable-time searches.

## Parameters and conventions

| Parameter | Value |
| --- | --- |
| Goldilocks modulus p | 2⁶⁴ − 2³² + 1 |
| Node | Two field elements, 16 bytes |
| Message | 32 bytes |
| Hypertree | H = 63, D = 7, H′ = 9 |
| WOTS+C | Base 16, 32 chains, digit sum 240, no checksum chains |
| FORS+C | K = 14, A = 12, 13 transmitted trees |
| Public key | 33 bytes |
| Signature | 7,368 bytes |

All integer encodings are big-endian. Each field element occupies eight bytes and must be less than p. Concatenation is written `||`. Arrays are serialized in index order. Indices start at zero. A node is an ordered pair of field elements. Hashing a list of nodes flattens the pairs without length prefixes.

Let P8 be the Goldilocks width-eight Poseidon2 permutation with [these constants](../crates/pq-hash/src/poseidon2.rs) from [Plonky3](https://github.com/Plonky3/Plonky3/blob/4faefa94a1b58c5693e7f1151034e23cd1d4cec6/goldilocks/src/poseidon2.rs). Apply the external layer once, then four full rounds, 22 partial rounds and four full rounds. A full round adds the round constants, raises all lanes to the seventh power and applies the external layer. A partial round adds the constant to lane zero, raises that lane to the seventh power and applies the internal layer.

The external layer multiplies each four-lane block by the circulant matrix with first row (2, 3, 1, 1) and successive right rotations. Add the sum of the two resulting blocks to each block. The internal layer adds the sum of all lanes to each lane after multiplying that lane by its diagonal coefficient. Compute the sum before scaling.

## Addresses

An address A consists of two canonical elements. The first is packed as follows.

```text
(tag << 56) | (layer << 48) | (keypair << 32) | (chain_or_tree << 16) | step_or_height
```

The second is the tree address, strictly below 2⁵⁴. Layers run from 0 at the bottom to 6 at the top. The keypair is the current nine-bit leaf index except for hypertree parents. Each tree numbers nodes from left to right at each height. Height zero denotes leaves.

| Tag | Purpose | Keypair field | Chain or tree | Step or height |
| --- | --- | --- | --- | --- |
| 0 | WOTS hash | keypair | chain 0–31 | step 0–14 |
| 0 | WOTS message | keypair | 65535 | 0 |
| 1 | WOTS public key | keypair | 0 | 0 |
| 2 | Hypertree parent | parent index | 0 | height 1–9 |
| 3 | FORS leaf or parent | keypair | tree 0–12 | (height << 12) OR node index |
| 4 | FORS roots | keypair | 0 | 0 |
| 5 | WOTS secret | keypair | chain 0–31 | 0 |
| 6 | FORS secret | keypair | tree 0–12 | leaf index |

The FORS height occupies four bits and the node index occupies twelve. Both the FORS secret and leaf hash bind the leaf position. Tag 7 is the message sponge domain.

## Hashes and seed expansion

Write S for the public seed and `first2` for lanes 0 and 1. Define

```text
F(A, X)    = first2(P8(S || A || X || [0, 0]))
H(A, X, Y) = first2(P8(S || A || X || Y))
```

The sponge starts with four zero rate lanes followed by four capacity lanes. Divide the input into four-element blocks, padding the last block on the right with zero elements when needed. Add the block to the rate lanes in the field and apply P8 once. No extra block follows a full block. T uses capacity `S || A` and returns the first two lanes after the last block. Its inputs are exactly 32 WOTS chain tips or 13 FORS roots.

For a 32-byte master seed B, define a candidate node as the first 16 bytes of Ethereum Keccak-256 of `domain_u8 || B || payload || counter_u64`. Skip candidates with a noncanonical limb. Start each search at counter zero and increment by one.

- Domain 0 with empty payload yields the first canonical secret node X.
- Domain 1 with empty payload yields the first canonical public seed S.
- Domain 2 with the entire message as payload yields candidates for r. Take the first canonical candidate that meets the FORS+C condition below.

Derive each WOTS or FORS secret as F(A, X) with tag 5 or 6. Key generation builds the entire layer-6 subtree at tree address zero and retains it for signing. Its root R and S form the public key. The cache is immutable during signing.

## Message digest and FORS+C

Split the message into eight big-endian 32-bit words m0 through m7, each embedded directly into the field. Use the additive sponge with capacity `[7, 0, 0, 0]` and these four blocks.

```text
r0 r1 S0 S1
R0 R1 m0 m1
m2 m3 m4 m5
m6 m7  0  0
```

For output lanes y0 through y3 form the integer `b = Σ ((yi mod 2^60) << (60i))`. Bits are numbered from the least significant bit. Read fourteen consecutive 12-bit indices from bits 0–167, the tree address from bits 168–221 and the leaf index from bits 222–230. Ignore bits 231–239. Reject if index 13 is nonzero.

For each of trees 0 through 12 at the layer-0 keypair, hash the selected secret with F under tag 3 at height zero. Reconstruct the tree root with twelve siblings and H under tag 3. At each step put the current node on the left for an even index and on the right otherwise, then halve the index rounding down to obtain the parent index. Compress the thirteen roots with T under tag 4. This node is the first WOTS message.

## Hypertree

For each layer, starting with layer zero, hash the current node M and a canonical counter c as `H(A, M, [c, 0])` using the reserved WOTS message address. Read the resulting 16 bytes in order, high nibble first in each byte. The signer tries c from zero upward until the 32 digits sum to 240. The verifier checks the sum for the transmitted counter.

Chain i starts at its tag-5 secret. Each step j applies F with tag 0, chain i and step j. For digit d the signer executes steps 0 through d−1 and transmits the result. The verifier executes steps d through 14. An empty interval applies no hashes. Compress the 32 tips with T under tag 1 to obtain the hypertree leaf.

Reconstruct the subtree root from nine siblings with tag-2 H using the same left/right convention as FORS. This root becomes the message for the next layer. Set the next keypair to the low nine bits of the tree address and shift that address right by nine. Accept only if the final root equals R.

## Wire formats

The public key is `0xa2 || S || R`. Reject any other tag. Both codecs reject wrong lengths and noncanonical field encodings, including for counters.

| Signature section in wire order | Bytes |
| --- | ---: |
| r | 16 |
| All 13 FORS secrets | 208 |
| All 13 FORS paths, 12 siblings each | 2,496 |
| Seven layers, each counter (8), 32 chain values (512), nine siblings (144) | 4,648 |
| Total | 7,368 |

Each path starts with the sibling of the leaf and proceeds upward. The first layer starts at offset 2,720. The stride is 664 bytes.

## Verification budget

| Component | P8 calls |
| --- | ---: |
| Message sponge | 4 |
| FORS leaves and paths | 13 × (1 + 12) = 169 |
| FORS root compression | 7 |
| Seven hypertree layers | 7 × (1 + 240 + 16 + 9) = 1,862 |
| Total | 2,042 |

The remaining chain work per layer is 32 × 15 − 240 = 240. The budget counts successful verification only. Signing includes counter searches and tree construction.

## Known-answer test

For a seed of 32 bytes of `42` hex and a message of 32 bytes of `ab` hex, the [signature test](../crates/pq-sig/tests/signature.rs) checks the public key and the Ethereum Keccak-256 digest of all signature bytes.

```text
pk  a23085eedbe3d93c8369c1078cf196e8f1722b3a43e71de55022504c45f328ccaa
sig digest  1b9b5349e726bc1d4ca662a504fab4269e4f07d00e06006b01b6b10619aa9527
```
