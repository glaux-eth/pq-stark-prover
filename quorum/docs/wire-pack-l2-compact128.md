# Wire Pack L2 for Fp4Compact128

The compact profile bounds the execute wire at **128,225 bytes** for C16, C64 and C128.
Under the repository's [Safe Type 2 assumptions](../scripts/calc_128bit_envelope.py)
the signed envelope is at most **128,888 bytes**, leaving **2,184 bytes** below 131,072.
The new verifier accepts the production L2 key. The public test witness uses repeated padding.

## Comparison

| C16 execute | [v0.6.0 quartic](fp4-wire.md) | Fp4Compact128 |
| --- | ---: | ---: |
| Production LDE points | 67,108,864 | 33,554,432 |
| Distinct natural draws | 26 | 22 |
| Verified L2 nonce bits | 32 | 24 |
| Folds | 8 × 8 × 8 | 16 × 16 |
| Mask dimension / final coefficients | 512 / 65 | 256 / 129 |
| Merkle digest / opening salt, bytes | 48 / 32 | 40 / 0 |
| Execute wire upper bound, bytes | 180,305 | 128,225 |
| Safe envelope upper bound, bytes | 180,984 | 128,888 |
| Four-layer finite Johnson bits, production | 162.122066 | 130.138150158286 |
| Fixture LDE points / nonce bits | 65,536 / 0 | 33,554,432 / 24 |
| Measured fixture wire, bytes | 112,769 | 125,985 |
| Measured direct ABI bytes | 112,932 | 126,148 |
| Isolated verification gas | 13,927,265 | 14,138,612 |
| Intrinsic gas including calldata | 1,815,936 | 2,027,236 |
| Direct EIP-7623 transaction gas | 15,743,201 | 16,165,848 |
| Recursive verifier runtime, bytes | 6,559 | 6,559 |
| Production transcript and FRI runtime, bytes | 15,031 | 15,142 |

The `v0.6.0` column reflects its Pass 3 reduced test transcript; after the
[`v1.2.0` `QuorumFp4WindowEval` rewrite](fp4-v120-gas-cut.md) (`22,464 B`,
cold `--isolate`, Prague == Osaka), that C16 test fixture drops to `13,561,234`
isolated verification gas (`−323,611` vs `v1.1.0`'s `13,884,845`; `−366,031` vs
Pass 3's `13,927,265`) and `15,377,170` direct EIP-7623 tx gas (`+1,400,046`
under `16,777,216`). The `v0.6.0` production verifier still rejects that reduced
fixture. The compact `v0.7.0` column uses the same transcript and verifier as
production and is kept as the historical V1 baseline. Both columns measure a
direct `verifyQuorumProof(bytes32,uint256,bytes)` call. The gas numbers exclude
deployment, Safe dispatch, controller overhead and target execution.

The [compact C16 vector](../vectors/quorum/fp4-compact128-c16-test.bin) has Keccak-256
`0xfd59c17dfcfcef222dd67ddd172a87f8f994762fe777d290ed13cf56d17862a1`. Its modeled Safe envelope is 126,648 bytes. The ABI encoding of the direct
call contains 1,011 zero and 125,137 nonzero bytes. With no access list, this gives
`T = zero + 4 × nonzero = 501559`. Both forks give the same isolated execution cost.
The transaction charge is `21,000 + max(execution + 4T, 10T)`, leaving 611,368 gas
under 16,777,216. The Solidity test counts bytes in the actual encoded call after reading
`vm.lastCallGas()`. This is a calculation from measured execution and calldata.

## Wire and signing

Select `--blinded --fp4-compact128` on both `prove --inputs-only` and `prove`.
The corresponding Rust module is [quorum_prover::compact128](../crates/quorum-prover/src/wire/compact128.rs).
Use `prove` and `verify` for the shared blinded certificate, then `wrap` and
`verify_quorum_proof` for the complete wire. Sign the new digest. ABI word 3 and
the statement hash both bind `keccak256("glaux.quorum.stark.zk.v1.fp4.compact128")`.
The L2 key prefix also binds that label, tag 7, mask dimension, schedule and AIR geometry.
The inner quartic domains are unchanged.

The 112-byte statement is followed by 0x90 for execute, 0x91 for cancel or 0x92 for rotate,
the respective 448, 288 or 416 preimage bytes and the unchanged 14,296-byte L1b context.
The context reserves four root slots even at C16. The unused slot must be zero.
L2 offsets below are relative to the byte after that context.

| Half-open byte range | Contents |
| --- | --- |
| [0, 80) | Main and joint quotient roots |
| [80, 3888) | 119 quartic OOD openings |
| [3888, 3968) | Two FRI roots |
| [3968, 8096) | 129 final quartic coefficients |
| [8096, 8104) | Big-endian nonce |
| [8104, end) | Four sorted multiproofs in root order |

Field limbs use eight canonical big-endian bytes. K320 takes 32 bytes from the first
Keccak branch and eight from the second at every node. Its generic ideal-hash collision
exponents are 160 classical and approximately 106.67 quantum. These are separate from
the classical algebraic budget. Internal hashes cover two 40-byte children. Leaf hashes
cover the domain tag, projected index, limb count and payload with no salt bytes.
The tag is 0x52070100, 0x52070300, 0x52070400 or 0x52070401. The transcript
retains a full 48-byte K384 state and absorbs exactly 40 bytes per outer root.

Each tree sends unique rows in increasing index order followed by missing siblings in
increasing order at each height. Main and quotient use coset-major order. FRI projects
the natural draw modulo the folded length. The fold interpolates 16 values and evaluates
at the challenge divided by the coset base. Solidity splits the even and odd lanes into
two degree-seven interpolants and combines them with weights `(1 ± t^8)/2`.
The verifier also checks the masked DEEP relation, both AIR identities and exact consumption.

| Tree | Depth | Row bytes | Maximum siblings |
| --- | ---: | ---: | ---: |
| Main | 25 | 680 | 450 |
| Joint quotient and mask | 25 | 288 | 450 |
| First FRI | 21 | 512 | 362 |
| Second FRI | 17 | 512 | 274 |

For depth d, let U(h) count distinct nodes after h shifts. The sibling count is
`Σ (2U(h+1) − U(h))`. In the sum, each interior count has coefficient one.
The total row and sibling size increases with U(0) since every row exceeds 40 bytes.
Using `U(h) ≤ min(22, 2^(d−h))` therefore bounds the entire tree. The execute sum is
`561 + 14296 + 8104 + 22 × 1992 + 1536 × 40 = 128225`.
The same geometry applies to all capacities. C64 and C128 are analytical bounds.

The envelope model uses one Safe contract signature with a 16-byte validity window,
one padded target-data word, empty access list and the repository's Type 2 field lengths.
It gives `536 + ceil32(wire + 113)` bytes. Larger data, additional signatures or different
RLP fields change the result. Existing cubic controllers and signer adapters bind a
different program ID. Integrations must use the compact ID for both signing and verification.
No Safe transaction was broadcast or executed.

## Finite classical budget

The [blinded calculation](../crates/quorum-air/src/security.rs) uses list parameter 4
and the actual masked degree. For each layer set `D = nB`,
`K = n + ceil_multiple(2q + 22, product(folds))`, `R = K/D`, `S = p^4`,
`A = max(constraints, OOD openings)` and `L = 4/(R − 8/D)`.
With `G = 4.5^7 D² / (R^1.5 S)`, the terms are

```text
query       = (1.125 sqrt(R))^q / 2^g
composition = (constraints − 1)/S
proximity   = (A + 1) G/3
DEEP        = A L/S + (9K + 2) L²/(S − p³ − 2D − K)
masking     = G/3 + L²/(S − 1)
FRI         = G/6 + 9(D + 1) sum(folds)/(sqrt(R) S)
```

For C slots and M = C/4 groups, add C L0, M L1a, one L1b and one L2 error plus
`[C(276 × 262144 + 60 × 32768 + 36) + M(60 × 16384 + 18)]/S`.
The [independent threshold test](../scripts/test_compact128.py) bounds square roots on
both sides with integer square roots and uses rational arithmetic to check the error
against 2⁻¹³⁰. Decimal logarithms below are rounded.

| Capacity | v0.6.0 union | Compact union | Execute bound B | Modeled Safe bound B |
| --- | ---: | ---: | ---: | ---: |
| C16 | 162.122066 | 130.138150158286 | 128,225 | 128,888 |
| C64 | 161.628604 | 130.138150158147 | 128,225 | 128,888 |
| C128 | 161.157386 | 130.138150157962 | 128,225 | 128,888 |

L2 has K = 33,024. The finite query exponent alone is 106.138150158613 bits.
Both verifiers check 24 leading zero bits on the domain-separated nonce hash before
absorbing the nonce and sampling distinct queries. Only the query term receives this
factor. Under the repository's random-oracle work model the joint per-trial exponent
is 130.138150158613 bits. Dropping that work assumption puts the profile below 128 bits.
This calculation uses no capacity conjecture. It assumes the blinded batching argument
and excludes Fiat–Shamir reduction losses, hash attacks and implementation flaws.

## Privacy boundary

Fix the public statement, action preimage, protocol parameters and public oracle.
The wrap witness is a function of the **complete blinded L1b proof**, including its
authenticated openings. All other inputs to the outer prover are public or independent
fresh randomness. A simulator for the complete L1b view can run this same wrapping
algorithm. Under that assumption, computational indistinguishability for two signer
subsets with identical public inputs is preserved by this processing. The argument
requires simulation of the openings as well as the published context.

Only the L2 Merkle salts are omitted. Trace masks, quotient masks, the independent
FRI input mask, and all inner salted witness commitments remain. Unsalted roots
provide no standalone leaf-hiding guarantee. The [recursive simulation and audit
criteria](zk-blinding-spec.md) remain open. No unconditional zero-knowledge or
action-hiding claim follows. The preimage, digest, roster root, policy, capacity
and transcript-derived draws are public. The coordinator sees approvals. Public
metadata and a uniquely eligible subset can reveal signers.

The deterministic test uses one public signer, a public seed and repeated inactive
witnesses. It provides no privacy. Normal proving uses independent OS randomness
for each physical slot and group.

## Runtime and reproduction

Both builds use solc 0.8.30, 10,000 optimizer runs, `via_ir = false` and no metadata hash.
The runtime checker compares the full Prague and Osaka bytes and enforces the opcode,
dispatch and 24,576-byte limits. The recursive verifier artifact has zeroed immutable
address slots. Its deployed hash depends on the six constructor addresses. Each helper
hash is pinned during deployment and rechecked on every call.

| Contract | Runtime B | Keccak-256 on both forks |
| --- | ---: | --- |
| QuorumFp4RecursiveVerifier | 6,559 | `0xd80c6fc9fddf4f0a3af74378d2dbb0bdf6d55d2ba934be72a814cde1f1b4fbd0` |
| QuorumFp4TranscriptAndFri | 15,031 | `0x0aa5bce1b93205faf1e0c28e8fd7305916b2931b451769a46f329e10eb2793bc` |
| QuorumCompact128RecursiveVerifier | 6,559 | `0x524823a4ebbf1c7a1fde16205ab36f0561a70e6f01a21aabdeecfc19d5083185` |
| QuorumCompact128TranscriptAndFri | 15,142 | `0xbe9737437783e36c28b31e493709210e936fdf625d1a012c44f0493e45081ad1` |
| QuorumFp4WrapBinding | 10,396 | `0xde0244f09769679a8922a7d6b738e8c6bded4c33e018756966ddcce860416f03` |
| QuorumFp4WrapAirEval | 9,830 | `0x83dd42f7acc13bed99a1233618bae492a48da923a2019b25bba80f2490308c06` |
| QuorumFp4RecAirEval | 15,108 | `0x8eed1838aba79520edb9233fa451df1a10d9c063548fb6bf6606ef383865cd6e` |
| QuorumFp4FoldEval | 4,786 | `0xe411046ea2638954ca2e6b11f71886d054ebe44e7398ba7757bab2854a380911` |
| QuorumFp4WindowEval | 22,464 | `0x8f5a11fb7a78fe5706204200ce3715ebc59c7057d70f068ae912c451f0599024` |
| QuorumCompact128Fri and QuorumCompact128Wire, inlined library stubs | 31 each | `0x66076029b06c42591444336c42abc937e305980247827a8802a8486c6d97919b` |

Run from the repository root. The ignored fixture generator is expensive. Standard
tests read the checked-in vector. Code generation stages the shared Solidity imports.

```sh
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline -- \
  security --all-capacities --fp4-compact128
cargo test --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline \
  --features fixtures --test fp4 compact128_fixture -- --ignored --nocapture
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline -- \
  codegen --fp4 --out-dir quorum/target/generated
export FOUNDRY_CONFIG=quorum/foundry.toml
forge build --offline --force --build-info --ast
FOUNDRY_PROFILE=osaka forge build --offline --force --build-info --ast
python3 quorum/scripts/check_runtime.py
python3 -B -m unittest discover -s quorum/scripts -p 'test_*.py'
forge test --offline --isolate --match-contract QuorumCompact128VerifierTest -vv
FOUNDRY_PROFILE=osaka forge test --offline --isolate --match-contract QuorumCompact128VerifierTest -vv
```
