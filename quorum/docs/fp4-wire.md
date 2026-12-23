# Blinded quartic quorum wire

Select the profile with `quorum-prover prove --blinded --fp4` for both
`--inputs-only` and proof generation. Sign the resulting action digest.
The default remains cubic. Quartic proofs cannot reuse cubic checkpoints.
The Rust entry points are `quorum_prover::fp4::{prove, verify, wrap, verify_quorum_proof}`.
The first pair operates on certificates through L1b. The second pair produces
and verifies the complete wire. Solidity generation remains on the cubic profile.

## Domain and layout

Use `keccak256("glaux.quorum.stark.zk.v1.fp4")` as the program ID in ABI word
3 (zero-based). The statement contains the 48-byte roster root, 32-byte
action digest and 32-byte policy in that order. Compute `publicInputsHash`
as Keccak-256 of the program ID concatenated with these 112 bytes. K384
absorbs this hash after the L2 key prefix and before the 12 public words
derived from the L1b transcript state after grinding.

| Section in wire order | Bytes | Contents |
| --- | ---: | --- |
| Statement and tag | 113 | Statement followed by 0x80 execute, 0x81 cancel or 0x82 rotate |
| ABI preimage | 448 / 288 / 416 | Execute / cancel / rotate |
| L1b context | 14,296 | Main, auxiliary, quotient and four FRI root slots, 307 OOD values, 129 coefficients, nonce |
| L2 header | 6,136 | Main and quotient roots, 119 OOD values, three FRI roots, 65 coefficients, nonce |
| L2 multiproofs | Variable | Main, joint quotient and three FRI trees |

Encode each field limb as eight big-endian bytes strictly below the
Goldilocks modulus. Encode quartics in ascending basis order through w³.
L1b roots have six limbs. C16 requires six zeros in the unused last FRI
slot. Nonces are unsigned 64-bit big-endian integers. L2 digests and salts
are opaque 48-byte and 32-byte strings respectively. Each tree carries one
salt and payload per unique projected leaf in ascending index order, then
missing siblings in ascending order at each height. The transcript determines
all positions. The decoder rejects trailing bytes.

## Geometry and envelope

The L1a period is 32,768 rows per signature and L1b uses 16,384 rows per
group. L2 uses two rows per Poseidon2 permutation. Its 49 query windows use
215, 244 or 253 of 256 slots each for C16, C64 or C128. The Rust verifier
replays the L1b identity and derives the public DEEP and fold weights from
the transcript. The wrap authenticates the salted paths and checks the folds.

Use `wire::fp4::wire_size` with 26 distinct natural L2 draws for an exact size.
For execute, the fixed sections total 20,993 bytes. The upper bound adds
26 sets of leaves of 712, 320, 288, 288 and 288 bytes plus at most 2,292
siblings of 48 bytes each. The result is **180,305 bytes**. Under the
[Type-2 envelope assumptions](soundness-128bit-under-128kib.md) the corresponding
bounds are **180,824 bytes** for Controller and **180,984 bytes** for Safe.
Neither guarantees the 131,072-byte limit. These bounds do not measure a
particular production proof.

Run `quorum-prover security --all-capacities --fp4` for the finite Johnson
estimates. The blinded unions are 162.122066, 161.628604 and 161.157386 bits
respectively. They assume the blinded batching argument and exclude hash
security and reduction losses. See the [profile specification](../../docs/fp4-profile-spec.md).

The fast C16 test uses authenticated synthetic inner openings and a separate
test domain with reduced L2 blowup and no grinding. The production key rejects
that domain. The ignored `production_c16_wire` test uses fresh padding proofs
and all production parameters.
