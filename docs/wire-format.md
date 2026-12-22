# Batch proof wire format v1

> **Legacy / P2SPX v1.** Superseded by the FIPS 205 Mainnet profile; see [SLH-DSA recursion](slh-recursion.md) and [v3 measurements](evidence-v3.md).

The byte string is `bridge_bytes || stark_bytes`. All integers use fixed-width big-endian encoding. K is Ethereum Keccak-256. A digest is 32 raw bytes. An Fp value is a u64 strictly below p = 0xffffffff00000001. An Fp2 value a + bu is a followed by b, with u² = 7. Reject noncanonical elements, missing bytes, excess bytes and any profile mismatch. No field reduction occurs during parsing.

## Bridge prefix

The verifier takes public_inputs_hash, program_id, scheme_id and the expected profile from the caller. Require scheme 3. Use the [PR 1 bridge](../crates/bridge/src/erc4337_glaux_v1/records.rs) unchanged.

* Read eleven 32-byte ABI words in order. They encode version u32, chain ID u64, entry point address, aggregator address, batch sequence u64, previous header hash, operation count u32, batch root, valid-until u48, program ID and DA commitment. Require zero left padding. Version must be 1. Sequence, expiry, program ID and batch root must be nonzero.
* Require program ID equality and public_inputs_hash = K(program_id || K(header)). Deployment context and expiry checks belong to the aggregator.
* For each of 1–4 operations read user_op_hash[32], sender[20], nonce[32], key count u8 and that many [public keys](scheme.md) of 33 bytes each. Require one or two keys in strictly increasing order of nonzero K(key). Each record occupies 118 or 151 bytes. Stop after the last record. This determines the exact prefix length.
* Recompute the key set hash with ABI encoding of a dynamic bytes32 array of key IDs. Recompute operation leaves, the domain-separated batch tree with zero padding, and op_digest as specified in [the bridge](../crates/bridge/src/erc4337_glaux_v1/mod.rs). Require root equality. Flatten pairs in operation order, then key order. Require 1–4 signers in total. The statement_hash is K(bridge_bytes).

## STARK suffix

Set N to the signer count rounded up to a power of two, n = 65536 N and m = B n. The [AIR](air.md) specifies padding and column order. All offsets are relative to the suffix. Arrays have no count prefix.

| Offset | Bytes | Contents |
| --- | ---: | --- |
| 0 | 4 | Four u8s for version, B, q, grinding bits |
| 4 | 32 | Main trace root |
| 36 | 32 | Quotient root |
| 68 | 992 | 62 Fp2 values T(z) |
| 1060 | 992 | 62 Fp2 values T(hz), h = root(n) |
| 2052 | 112 | Seven Fp2 values Q₀(z) through Q₆(z) |
| 2164 | 608 | 38 Fp2 values fixed(z^N) in program order |
| 2772 | 32 R | R FRI roots in folding order |
| 2772 + 32 R | 16 L | L Fp2 final coefficients in ascending order, including high zeros |
| 2772 + 32 R + 16 L | 8 | Grinding nonce u64 |
| 2780 + 32 R + 16 L | variable | Main, quotient, preprocessed and R FRI multiproofs in that order |

The verifier selects the expected profile independently. Default builds accept only the `V1` header `01101318` (16, 19, 24). The insecure `FAST` header `01080a08` (8, 10, 8) is available only in prover unit tests or with the `insecure-fast-test` feature. Even with that feature, the CLI requires explicit `--fast` selection for each command.

| Signers | N | Arities | R | L |
| --- | ---: | --- | ---: | ---: |
| 1 | 1 | 16, 16, 16 | 3 | 16 |
| 2 | 2 | 16, 16, 16, 4 | 4 | 8 |
| 3 or 4 | 4 | 16, 16, 16, 4 | 4 | 16 |

## FRI security budget

`V1` uses FRI-16 with blowup `B = 16`, `q = 19` distinct queries and 24 grinding bits.

| Up-to-capacity heuristic | Proven Johnson bound |
| --- | --- |
| **~100 bits conjectured** (`19 * 4 + 24`) | **~62 bits** (`19 * 2 + 24`) |

At rate `1/B`, the heuristic counts `log₂(B)` bits per query. The [Johnson regime](https://eprint.iacr.org/2023/1071.pdf#page=31) gives a limiting `log₂(B)/2` bits per query. Both estimates assume ideal grinding costs and omit finite-size losses and other [soundness terms](https://eprint.iacr.org/2024/1161.pdf#page=12). Neither establishes end-to-end security for this prover.

The Solidity constructor fixes B = 16, pins the three generated preprocessed roots and requires at least 19 queries and 24–32 grinding bits. The deployed settings must match the prover. With 24 grinding bits, reaching at least 100 bits in the Johnson query budget requires increasing these parameters, for example to `q = 38` at `B = 16` or `q = 31` at `B = 32`. Both examples require a new prover profile. Changing B also requires new fixed commitments and a different EVM verifier.

## Preprocessed commitment

For each N in {1, 2, 4}, interpolate the 38 columns of the fixed program over the order-65536 subgroup. Evaluate them on the 65536 B points 7^N · root(65536 B)^i. Hash the resulting rows using layer 255 and the binary tree below. The root is a verifier parameter. Only the openings and OOD values travel in the proof. Given x = 7 · root(m)^t, its projected row at t mod (65536 B) evaluates the program at x^N. Each composed polynomial has degree below n.

The [Rust keys](../crates/prover/src/roots.rs) and [Solidity constants](../contracts/src/generated/P2SpxPrecomputed.sol) are generated together. The preprocessed commitment changes the v1 transcript and layout. Regenerate proofs made with the earlier draft.

## Fiat–Shamir replay

Initialize state S = K(ASCII `glaux.p2spx.stark.v1`). Absorb(tag, payload) replaces S with K(tag || S || payload). Tags, challenge indices and component numbers are u8. Challenge(tag, i) leaves S unchanged. For components j = 0,1 take the big-endian integer K(tag || S || i || j) modulo p. For j = 1 with an odd tag use 1 plus the integer modulo p−1 instead. Thus z has nonzero imaginary part and lies outside both base-field domains.

1. Absorb 2 with the four suffix header bytes, CONSTANTS_DIGEST from the AIR, the verifier-known preprocessed_root(N, B), public_inputs_hash and statement_hash concatenated in that order.
2. Absorb 3 with the main root and derive α = Challenge(16, 0). Absorb 4 with the quotient root and derive z = Challenge(17, 0).
3. Check the out-of-domain identity below. Absorb 5 with all 2,704 suffix bytes [68,2772). Derive ρ = Challenge(18, 0) and λ = Challenge(20, 0).
4. For each FRI round r starting at zero, absorb 6 with its root and derive βᵣ = Challenge(19, 2+r).
5. Absorb 7 with the final coefficient bytes. Absorb 8 with the nonce. Require at least the specified number of high zero bits in the resulting S. The reference prover searches for the smallest valid nonce.
6. Starting at draw 0, take the low log₂(m) bits of K(9 || S || draw). Encode draws 0–255 as u8 and subsequent draws as u32. Skip duplicates until q distinct indices are collected, then sort ascending. Reject counter exhaustion. Folding can merge paths, but every initial query is checked.

## Polynomial identities

For power-of-two d, root(d) = 1753635133440165772^(2³²/d) in Fp. The trace subgroup is generated by h and the main evaluation points are xᵢ = 7·root(m)^i. Interpolate each column on the trace subgroup. The quotient is

```text
C(X) = sum_j α^j residual_j(T(X), T(hX), fixed(X^N), constants(X), public(X))
Q(X) = C(X)/(X^n − 1) = sum_{j=0..6} X^(jn) Q_j(X)
```

Use [evaluate](../crates/air/src/constraints.rs) emission order starting with α⁰, including residuals with zero values. Use the 38 claimed fixed polynomial values at z^N. Evaluate the nine round polynomials at z^(n/32) and the twelve public polynomials at z as described in the AIR. Require C(z) = (z^n − 1)·sum_j z^(jn) Q_j(z).

For each query open T(x), Q_j(x) and fixed(x^N). The 169 powers of ρ follow OOD order. Form the first FRI value as follows. The factor x + λ restores the degree bound after divided differences.

```text
A = sum_{j=0..61} ρ^j       (T_j(x) − T_j(z))
  + sum_{j=0..6}  ρ^(124+j) (Q_j(x) − Q_j(z))
  + sum_{k=0..37} ρ^(131+k) (fixed_k(x^N) − fixed_k(z^N))
B = sum_{j=0..61} ρ^(62+j)  (T_j(x) − T_j(hz))
D(x) = (x + λ) (A/(x − z) + B/(x − hz))
```

## FRI and authentication

Start the round with size s = m and offset δ = 7. For arity a set k = s/a. Leaf i stores the a evaluations at indices i + j k for j = 0 through a−1. For a query t require entry floor((t mod s)/k) of leaf i = t mod k to equal the expected value. Inverse-transform that leaf over root(a), including normalization by 1/a. Evaluate the resulting coefficient list at βᵣ/(δ·root(s)^i). This is the next expected value. Set δ to δ^a and s to k. After the last fold compare with the final polynomial evaluated at δ·root(s)^t.

Each binary tree uses layer ID 0 for main, 1 for quotient, 255 for preprocessed and 2+r for FRI. A leaf hashes as K(0x00 || layer_u8 || value). A parent hashes as K(0x01 || layer_u8 || left || right). Tree sizes and leaf widths follow from the protocol.

| Tree | Leaves | Value |
| --- | ---: | --- |
| Main | m | 62 Fp in column order, 496 bytes |
| Quotient | m | 7 Fp2 in chunk order, 112 bytes |
| Preprocessed | 65536 B | 38 Fp in column order, 304 bytes |
| Round r | k | a Fp2 in group order, 16a bytes |

Each multiproof begins with a u32 byte length excluding the length word. First read the leaf values at sorted unique indices. Use t for the first two trees, t mod (65536 B) for the preprocessed tree and t mod k for each round. Sort and deduplicate each projection before reading. Reuse an authenticated row for every query with the same projection. Then, level by level from the bottom, scan active indices ascending. Read one 32-byte sibling exactly when the sibling index is absent. Hash in left/right order, replace active indices with sorted unique parent indices, and repeat to the root. Require the committed root and exact exhaustion of each multiproof and the entire suffix.
