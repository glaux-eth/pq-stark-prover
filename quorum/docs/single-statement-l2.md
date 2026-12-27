# Single-statement L2 for C16, C64 and C128

This profile removes the 14,296-byte inner context and the on-chain window and
binding evaluations. **It misses the 116 KB wire target.** The new proof opens
a complete recursive verifier, including a fixed program and an auxiliary
trace. The execute bound rises by 47,360 bytes relative to Compact128. Use the
[compact profile](wire-pack-l2-compact128.md) when Geth's default 128 KiB
transaction-pool limit is the binding limit.

## C16 comparison

| Execute | [Fp4](fp4-wire.md) | [Fp4Compact128](wire-pack-l2-compact128.md) | Single-statement L2 |
| --- | ---: | ---: | ---: |
| Rows | 32,768 | 32,768 | 16,384 |
| Main / fixed / quartic auxiliary | 85 / 0 / 0 | 85 / 0 / 0 | 193 / 59 / 7 |
| Constraints / maximum degree | 123 / 8 | 123 / 8 | 253 / 8 |
| Quartic OOD openings | 119 | 119 | 307 |
| Production LDE points | 67,108,864 | 33,554,432 | 16,777,216 |
| Folds | 8 × 8 × 8 | 16 × 16 | 16 × 16 |
| Queries / nonce bits | 26 / 32 | 22 / 24 | 21 / 28 |
| Production finite Johnson union, bits | 162.122066 | 130.138150158286 | 129.196712932742 |
| Public inner context, B | 14,296 | 14,296 | 0 |
| Execute bound, B | 180,305 | 128,225 | 175,585 |
| Fixture key | Reduced test | Production | Production |
| Fixture wire, B | 112,769 | 125,985 | 171,705 |
| Direct ABI call, B | 112,932 | 126,148 | 171,844 |
| Isolated verification gas | 13,927,265 | 14,138,612 | 5,600,830 |
| Direct EIP-7623 gas | 15,743,201 | 16,165,848 | 8,353,502 |
| Deployed contracts | 7 | 7 | 2 |

The first column measures a 65,536-point, zero-grinding test vector. Its
production proof bound and security estimate apply to a different key. The
other two fixtures use production parameters with repeated inactive witnesses.
All three measurements use a direct call to
`verifyQuorumProof(bytes32,uint256,bytes)`. Deployment, a Safe, controller
dispatch and the target action are outside that measurement.

## What the proof checks

The [previous wrap](../crates/quorum-air/src/fp4/wrap.rs) authenticates L1b
openings with a table derived from a public transcript. Deleting the table
inputs would remove the source of the expected roots, branch directions,
DEEP coefficients and FRI evaluation points.

[SingleStatementL2](../crates/quorum-air/src/fp4/single.rs) uses one slot of
the repository's recursive engine. L0 and L1a are unchanged. The new private
L1b proof retains the quartic L1b AIR, fixed commitment and salted
Poseidon2 trees. It switches the L1b transcript from twin Keccak to
Poseidon2-W12 so the recursive engine can evaluate it directly. Existing
hybrid L1b certificates cannot be repackaged for this profile.

The slot links three six-word blocks to their transcript copies and checks
their public Horner accumulator against the 18 words of the statement. It
derives the challenges, checks the L1b quotient identity, enforces the nonce
predicate, derives 49 query positions, authenticates the inner trees and checks DEEP,
every fold and the final polynomial. The two arithmetic lanes and hash
schedule run concurrently. All three programs fit in 16,384 rows.

| Capacity | L1b rows | Query bits | Inner folds | Hash rows | Instructions by lane |
| --- | ---: | ---: | --- | ---: | ---: |
| C16 | 65,536 | 22 | 8 × 8 × 8 | 10,982 | 12,863 / 12,990 |
| C64 | 262,144 | 24 | 8 × 8 × 8 × 4 | 12,408 | 13,354 / 13,481 |
| C128 | 524,288 | 25 | 8 × 8 × 8 × 8 | 12,849 | 13,874 / 13,746 |

The fixed program pins the five-word padding selector separately from the
range table. The terminal row closes the accumulators. There is no group
aggregation tail.

The native prover checks the child before wrapping. The AIR also enforces
the relation independently. The fixture test changes the child witness and
evaluates the trace directly, bypassing native proof verification. The Rust
code generator checks the 253 residuals symbolically for maximum degree 8
and compares the emitted arithmetic program with the native evaluator.

## Domain and wire

Sign the action with ABI word 3 set to
`keccak256("glaux.quorum.stark.zk.v1.fp4.single-l2")`. The external statement
hash is `keccak256(PROGRAM_ID || stmt112)`. The wire begins with the statement,
one of 0xa0, 0xa1, 0xa2 and the respective 448, 288 or 416 preimage bytes.
The preimage remains public.

Policy byte 3 selects 16, 64 or 128 slots. The parser requires identical
policy words in the call, statement and signed preimage. Dividing the
capacity by four gives the L1b group count M. The L1b relation checks the
same byte against 4 × M. Rust uses M to select the child verification key,
leaf tags, opening depths, fold schedule and compiled L2 program. Solidity
selects the corresponding K320 transcript prefix and fixed root. Its AIR
helper selects a generated constant table containing the child VK state,
fixed root and query parameters. The generator checks that all three
tables use identical instructions and output registers. No key material
comes from the caller.

Both test suites exercise all six ordered capacity swaps by attaching an
unchanged proof to a different valid statement and action preimage.

The Rust API is [quorum_prover::single_l2](../crates/quorum-prover/src/wire/single_l2.rs).
Use `prove` to construct the inner proof, `wrap` for the wire and
`verify_quorum_proof` for verification.

The L2 key commits to layer 8, its domain, schedule, geometry, shifted
columns and fixed root. K320 retains a 48-byte transcript state. It absorbs
the statement hash and canonical field encoding before the main root. Each
quartic squeeze uses 0x0f followed by four 0x05 field squeezes with rejection
sampling. All field limbs use canonical big-endian eight-byte encodings.
Root and sibling bytes are digests. The proof follows the preimage immediately.

| Relative bytes, half-open | Contents |
| --- | --- |
| [0, 120) | Main, auxiliary and joint quotient roots |
| [120, 9944) | 259 current, 8 quotient and 40 shifted quartics |
| [9944, 10024) | Two FRI roots |
| [10024, 12104) | 65 quartic final coefficients |
| [12104, 12112) | Nonce |
| [12112, end) | Six sorted K320 multiproofs |

| Tree | Depth | Row B | Maximum siblings |
| --- | ---: | ---: | ---: |
| Main | 24 | 1,544 | 410 |
| Fixed | 24 | 472 | 410 |
| Auxiliary | 24 | 224 | 410 |
| Quotient and independent mask | 24 | 288 | 410 |
| FRI 0 | 20 | 512 | 326 |
| FRI 1 | 16 | 512 | 242 |

Fixed leaves use the preprocessing hash. Other L2 leaves bind layer,
tree, index, width and row. Main through quotient use coset-major order.
FRI uses the natural draw modulo the folded size. Each tree sends unique
rows followed by the missing siblings in level order. With U(h) distinct
nodes at height h, the sibling count sums 2U(h+1) − U(h). Bounding U(h)
by min(21, 2^(depth−h)) gives 2,208 siblings. Every row exceeds one digest
so maximizing the leaf count also maximizes the combined bound.

The execute bound is `561 + 12112 + 21 × 3552 + 2208 × 40 = 175585`.
Relative to Compact128, the header grows by 4,008 bytes, the maximum row
payload by 30,768 and the authentication data by 26,880. Removing 14,296
bytes offsets only part of that increase.

## Finite budget and limitations

The [Rust budget](../crates/quorum-air/src/security.rs) uses the same finite
Johnson formulas and list parameter 4 as the compact report. The L2 mask
dimension is 256, K is 16,640 and D is 16,777,216. The batch size is
max(253, 307). For M groups, the union includes 4 × M L0 proofs, M L1a proofs, one L1b and
one L2. It charges the inner lookup terms plus (60 × 16,384 + 18) / p⁴ for
the additional L2 memory, range and public input checks.

The [rational threshold test](../scripts/test_single_l2.py) bounds square
roots on both sides and checks each union below 2⁻¹²⁹ with integer arithmetic.
It uses no capacity conjecture. This is a conditional classical bound under
the repository's blinded batching and random-oracle work assumptions.
The verified 28-bit nonce predicate discounts only the query term. Omitting
that factor gives 101.196712932913 bits. The estimate excludes hash attacks,
Fiat–Shamir reduction losses and implementation errors. It gives no
unconditional privacy guarantee. The public deterministic fixtures have no
signer privacy. Production proving uses fresh randomness for physical slots,
trace masks, quotient masks and the independent FRI input mask.

## Runtimes and gas

Both builds use solc 0.8.30, 10,000 optimizer runs, `via_ir = false` and no
metadata hash. The checker compares complete Prague and Osaka runtimes,
enforces EIP-170 and checks the verifier dispatch. The sole helper is
codehash-pinned at deployment and rechecked on every call. Artifact hashes
use zeroed immutable slots. The deployed verifier hash depends on the
helper address.

| Contract | Runtime B | Keccak-256 on both forks |
| --- | ---: | --- |
| QuorumSingleL2RecursiveVerifier | 17,083 | `0xf756c8138d8891c35376beca717e8391765bd89b62c21939e3e01e5c1cf8f6e6` |
| QuorumSingleL2AirEval | 15,466 | `0x17ce1f0270e3b5636e033d2500440f9ade2459e82f6c84477452b69457bcd850` |

QuorumSingleL2Wire and QuorumSingleL2Fri inline into the verifier. Their
31-byte library stubs require no deployment. The complete verifier fits
the gas target. This implementation supplies no 150-bit profile under
128 KiB.

The previous verifier and transcript runtimes are 6,559 and 15,031 bytes
for Fp4, and 6,559 and 15,142 for Compact128. Both also deploy WindowEval
(22,464), WrapBinding (10,396), WrapAirEval (9,830), RecAirEval (15,108)
and FoldEval (4,786). The new path deploys none of those helpers.
The Fp4 and Compact128 gas figures in the C16 comparison predate the
[`v1.2.0` WindowEval rewrite](fp4-v120-gas-cut.md).

The [C16 vector](../vectors/quorum/fp4-single-l2-c16-test.bin) has Keccak-256
`0x75770edb895ef85291cab9570b7b89e15004ca585d4aee441d23f601397ca417`.
Its 171,144-byte proof follows the 561-byte execute prefix. The measured
wire is 45,720 bytes larger than Compact128. The direct call includes
1,486 zero and 170,358 nonzero bytes, for 682,918 calldata tokens.

All three capacities are measured on both Prague and Osaka against production-parameter
fixtures in [`QuorumSingleL2Verifier.t.sol`](../contracts/test/QuorumSingleL2Verifier.t.sol):

| Capacity | Fixture wire (B) | Direct ABI call (B) | Calldata tokens | Isolated `verifyQuorumProof` gas | Direct EIP-7623 tx gas | Osaka headroom | Gas / capacity slot | Fixture Keccak-256 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `C16` | 171,705 | 171,844 | 682,918 | 5,600,830 | 8,353,502 | 8,423,714 | 522,093 | `0x75770edb…7ca417` |
| `C64` | 171,545 | 171,684 | 682,224 | 5,601,289 | 8,351,185 | 8,426,031 | 130,487 | `0x2a864bd6…97663` |
| `C128` | 172,105 | 172,260 | 684,207 | 5,622,626 | 8,380,454 | 8,396,762 | 65,472 | `0x200c8e80…a3ea2d4` |

The [isolated test](../contracts/test/QuorumSingleL2Verifier.t.sol) reads
`vm.lastCallGas()` immediately after successful verification, counts bytes
in the actual ABI encoding and calculates the EIP-7623 charge for a direct
transaction with no access list. Both forks give
`21000 + max(5600830 + 4 × 682918, 10 × 682918) = 8353502`.
That leaves 8,423,714 gas below 16,777,216. The same calculation saves
7,812,346 gas relative to Compact128. No transaction was broadcast.

## Reproduction

Run from the repository root. The ignored generators build a signed witness
and a production proof for each capacity. The filter below selects both
generators. Standard tests read the binary vectors.

```sh
cargo test --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline \
  --features fixtures --test fp4 single_fixture -- --ignored --nocapture --test-threads=1
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover --locked --offline -- \
  codegen --fp4 --out-dir quorum/target/generated
export FOUNDRY_CONFIG=quorum/foundry.toml
forge build --offline --force --build-info --ast
FOUNDRY_PROFILE=osaka forge build --offline --force --build-info --ast
python3 quorum/scripts/check_runtime.py
python3 -B -m unittest discover -s quorum/scripts -p 'test_*.py'
forge test --offline --isolate --match-contract QuorumSingleL2VerifierTest -vv
FOUNDRY_PROFILE=osaka forge test --offline --isolate --match-contract QuorumSingleL2VerifierTest -vv
```
