# Blinded quartic quorum wire

Select the profile with `quorum-prover prove --blinded --fp4` for both
`--inputs-only` and proof generation. Sign the resulting action digest.
The default remains cubic. Quartic proofs cannot reuse cubic checkpoints.
The Rust entry points are `quorum_prover::fp4::{prove, verify, wrap, verify_quorum_proof}`.
The first pair operates on certificates through L1b. The second pair produces
and verifies the complete wire. Use `quorum-prover codegen --fp4` for the parallel Solidity verifier.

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

The Rust unit test `c16_blinded_wrap_roundtrip` uses authenticated synthetic inner openings and a separate
test domain with reduced L2 blowup and no grinding. The production key rejects
that domain. The ignored `production_c16_wire` test uses fresh padding proofs
and all production parameters.

## Solidity verifier

`QuorumFp4RecursiveVerifier.verifyQuorumProof(bytes32,uint256,bytes)` takes
the expected public inputs hash, policy and wire. It checks the ABI preimage
and rechecks all six immutable helper addresses against
[`QuorumFp4Runtime.sol`](../contracts/src/generated/QuorumFp4Runtime.sol)
on every call. Deploy the helpers in any order and pass them to the
constructor in the order shown below. The verifier runtime is **6,559 B**.
Its deployed hash depends on the addresses. All sizes and helper hashes
match between Prague and Osaka.

| Constructor argument | Helper | Runtime B | Keccak-256 of runtime |
| --- | --- | ---: | --- |
| 1 | QuorumFp4TranscriptAndFri | 15,031 | `0x0aa5bce1b93205faf1e0c28e8fd7305916b2931b451769a46f329e10eb2793bc` |
| 2 | QuorumFp4WrapBinding | 10,396 | `0xde0244f09769679a8922a7d6b738e8c6bded4c33e018756966ddcce860416f03` |
| 3 | QuorumFp4WrapAirEval | 9,830 | `0x83dd42f7acc13bed99a1233618bae492a48da923a2019b25bba80f2490308c06` |
| 4 | QuorumFp4RecAirEval | 15,108 | `0x8eed1838aba79520edb9233fa451df1a10d9c063548fb6bf6606ef383865cd6e` |
| 5 | QuorumFp4FoldEval | 4,786 | `0xe411046ea2638954ca2e6b11f71886d054ebe44e7398ba7757bab2854a380911` |
| 6 | QuorumFp4WindowEval | 22,464 | `0x8f5a11fb7a78fe5706204200ce3715ebc59c7057d70f068ae912c451f0599024` |

The compiler inlines the internal libraries. The artifacts for
`QuorumFp4Air`, `QuorumFp4Field`, `QuorumFp4K384`, `QuorumFp4Precomputed`,
`QuorumFp4Runtime`, `QuorumFp4SaltedFri` and `QuorumFp4Wire` each contain a
31-byte reverting stub. The six interfaces have empty runtime.

The transcript helper authenticates the five salted trees and checks DEEP,
the three radix-eight folds and the 65-coefficient final polynomial. The two
L1b programs check 253 recursive residuals and 43 carry and range residuals
in the Rust order. The two binding helpers interpolate the odd selector and
85 public columns at the L2 challenge. The wrap program checks 123 residuals.
The generator matches Poseidon2 expressions against the Rust AIR
and supplies their results as extra registers. All residuals and phase
gates remain in the register program. Each remaining instruction uses
two opcode bits and two 15-bit indices. Opcode 3 multiplies by a literal
base-field scalar.

The sixth constructor argument, `QuorumFp4WindowEval`, runs just before
`QuorumFp4WrapBinding`. This requires a new verifier deployment. The
external proof ABI, program ID and wire format are unchanged.
`WindowEval` validates the inputs and computes four scalar moments per
slot. Each of the 49 windows shares one base-field inversion across its
slot norms, draw point and both DEEP denominators. C64 pads 244 slots
to 248 for the eight-slot kernel. The extra factors cancel in the reverse
sweep. Path bits select two buckets. A 96-bit low lane leaves 160 bits
for unreduced products in the high lane.

The 55 current and 16 shifted payload slots accumulate five DEEP scalars
in blocks of seven draws. Each scalar is below `2^58`, so 49 products
with 64-bit moments fit in each 128-bit lane. Unpacked FRI weights are
reduced after summing the three residue classes. C64 uses a radix-four
last round.

The verifier forwards a fixed 50,176-byte internal result between the two
pinned helpers. It contains the selector and column sums, basis, compact
slot totals, 71 DEEP matrices, 49 final points and their moment rows.
These bytes never appear in transaction calldata. `WrapBinding` evaluates
the 129 coefficients at the final points, removes the DEEP encoding bias,
applies the rho powers and shared controls, and projects the moments onto
the quartic basis. The wrap AIR receives the same 86 words as before.

**Integration limit.** Both `ZeroDkgQuorumController` and the
[ERC-8569 adapter](../examples/ZeroDkgQuorumVerifierAdapter.sol) call the
same verifier ABI. Both use the cubic program ID in the statement hash.
The controller also includes it in typed action preimages. Changing only
the verifier address cannot authorize an Fp4 proof. Quartic integration
requires the Fp4 domain in both the signed preimage and the statement.

## Reproduction

Run from the repository root with Forge 1.7.1 and solc 0.8.30 cached.
Generating to a scratch directory also stages the shared Solidity imports.
The default output for `codegen --fp4` is `quorum/contracts/src/generated`.

```sh
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  codegen --fp4 --out-dir quorum/target/generated
quorum/target/release/quorum-prover codegen --fp4 --check
cargo test --release --offline --manifest-path quorum/Cargo.toml -p quorum-air --lib solidity_
export FOUNDRY_CONFIG=quorum/foundry.toml
forge build --offline --force --build-info --ast
FOUNDRY_PROFILE=osaka forge build --offline --force --build-info --ast
python3 quorum/scripts/check_runtime.py
forge test --offline --isolate --match-path '*QuorumFp4Verifier.t.sol' -vv
FOUNDRY_PROFILE=osaka forge test --offline --isolate --match-path '*QuorumFp4Verifier.t.sol' -vv
```

### C16 test key

[`fp4-c16-test.bin`](../vectors/quorum/fp4-c16-test.bin) is a blinded
execute wire generated by the ignored `solidity_c16_fixture` Rust test.
It uses one public test signer, reuses the L0 witness for padding and
repeats the empty L1a group. This shortcut is only for testing. Production
proving requires independent masking for every physical slot. The generator
verifies the L1b proof using the production C16 key, builds the full wrap
trace and verifies the reduced-domain L2 proof before encoding it.

`Fp4FixtureTranscript` uses `glaux.test.fp4.wrap`, blowup 2 and zero
L2 grinding bits. Production uses `glaux.quorum.wrap.l2.v2.fp4`, blowup
2,048 and 32 grinding bits. Both use 32,768 trace rows and 26 distinct
L2 draws. The test verifier pins the test transcript hash
`0x835bf36bca0871802a18432033f320ac921928cda765a06a6b89cf8996538de6`
and uses the other five production helpers unchanged. Both production
verifiers reject this fixture. The test verifier exposes
`keccak256("glaux.test.fp4.wrap")` as its program ID. It still parses
the committed wire with the production Fp4 statement domain.

### Isolated gas

The committed wire is **112,769 bytes**. Its Keccak-256 is
`0xcbb4e30d51c9db5c08c3fc9fbf015358fb5b80e95a24a8a1aef876d5d5dd7da9`.
`testVerifyQuorumProofGas` records the successful external call with
`vm.lastCallGas()` under `--isolate`. This includes the six helpers.
Deployment, the test harness and transaction calldata costs are excluded.

For the six inclusive helper costs,
inspect the first successful call tree in each profile. The subsequent
production rejection is a separate call. The difference between the
total and the six frames includes parsing, codehash checks and ABI copies.

```sh
forge test --offline --isolate --match-contract QuorumFp4VerifierTest --match-test testVerifyQuorumProofGas -vvvv
FOUNDRY_PROFILE=osaka forge test --offline --isolate --match-contract QuorumFp4VerifierTest --match-test testVerifyQuorumProofGas -vvvv
```

The table below preserves the Pass 2 and Pass 3 (`v0.6.0`) per-helper baselines on the
112,769-byte C16 test wire. Under the [`v1.2.0` `QuorumFp4WindowEval` rewrite](fp4-v120-gas-cut.md)
(`22,464 B`, `2,112 B` EIP-170 headroom, cold `--isolate`, Prague == Osaka), total
`verifyQuorumProof` execution drops to **13,561,234 gas** (`−323,611` vs `v1.1.0`'s
`13,884,845`; `−366,031` vs Pass 3's `13,927,265`), giving **15,377,170 gas** estimated
direct EIP-7623 tx gas (**1,400,046 gas** under Osaka's `16,777,216` EIP-7825 cap).
Production-key gas remains unmeasured for this 6-helper profile.

| C16 test domain (Pass 2 / Pass 3 historical baseline) | Pass 2 Prague | Pass 3 Prague | Pass 3 Osaka |
| --- | ---: | ---: | ---: |
| TranscriptAndFri | 2,840,891 | 2,840,891 | 2,840,891 |
| RecAirEval | 1,540,860 | 1,540,860 | 1,540,860 |
| FoldEval | 141,823 | 141,823 | 141,823 |
| WindowEval | — | 7,156,138 | 7,156,138 |
| WrapBinding | 10,977,683 | 1,217,965 | 1,217,965 |
| WrapAirEval | 878,528 | 878,528 | 878,528 |
| Verifier overhead | 95,961 | 151,060 | 151,060 |
| **`verifyQuorumProof`** | **16,475,746** | **13,927,265** | **13,927,265** |
| Intrinsic gas including calldata | 1,815,936 | 1,815,936 | 1,815,936 |
| **Estimated direct transaction** | **18,291,682** | **15,743,201** | **15,743,201** |
| **Margin under 16,777,216** | **−1,514,466** | **1,034,015** | **1,034,015** |

In the Pass 3 historical baseline, the two binding frames total **8,374,103 gas**,
a reduction of 2,603,580 from Pass 2. Verifier overhead rose by 55,099, including
the extra dispatch and copying the result. Execution fell by **2,548,481 gas**.
After `v1.2.0`, `QuorumFp4WindowEval` shrinks to **22,464 B**, leaving **2,112 B**
of EIP-170 headroom.

The direct ABI call uses 112,932 bytes with 998 zero bytes and 111,934
nonzero bytes. With no access list, the intrinsic charge is 1,815,936
gas and the calldata floor is 4,508,340 gas. In Pass 3, the larger of the
floor and execution plus intrinsic gas was **15,743,201 gas** (**1,034,015 gas**
under `16,777,216`); with `v1.2.0`, it drops to **15,377,170 gas**
(**1,400,046 gas** under `16,777,216`). The test asserts a margin of at least
one million gas for this committed fixture. The estimate excludes controller
and adapter overhead. Production-key gas remains unmeasured.

Add `--decode-internal` to the trace command above to inspect these
disjoint calls across the two binding helpers for the Pass 3 historical
baseline (before the `v1.2.0` `WindowEval` rewrite). Both profiles gave
the same counts and costs. The remaining gas includes setup, ABI handling,
memory expansion and loop overhead.

| Binding function | Calls | Pass 3 inclusive gas |
| --- | ---: | ---: |
| `interpolate` | 49 | 1,605,730 |
| `path` | 343 | 1,382,731 |
| `combine` | 7 | 991,900 |
| `fri` | 147 | 677,376 |
| `collect` | 196 | 567,959 |
| `finalSum` | 1 | 543,520 |
| `fold` | 147 | 503,622 |
| `expand` | 441 | 419,979 |
| `deep` | 49 | 336,679 |
| `weights` | 1 | 239,653 |
| `decodeMatrices` | 1 | 143,115 |

CI reads the committed binary. To replace it locally, run the following
command. It samples fresh masks, so the resulting wire bytes, length and
gas measurements can change.

```sh
cargo test --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover \
  --features fixtures --test fp4 solidity_c16_fixture -- --ignored --nocapture
```
