# Recursive scheme 3 batches

> **Legacy / P2SPX v2.** Superseded by the FIPS 205 Mainnet profile; see [SLH-DSA recursion](slh-recursion.md) and [v3 measurements](evidence-v3.md).

An operation contributes one or two signatures. The verifier counts signatures in record order, then by ascending key ID. It chooses the smallest supported capacity and fills every unused position with the last real pair. Each group of four goes to one signature proof. An aggregation proof covers the ordered groups. One outer proof authenticates that aggregation.

| Signature count | Groups M | Aggregation rows | Inner FRI arities | Slots per query | Used slots | Spare slots |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| 1–16 | 4 | 32,768 | 8, 8, 8 | 198 | 5,544 | 2,648 |
| 17–64 | 16 | 131,072 | 8, 8, 8, 4 | 226 | 6,328 | 1,864 |
| 65–128 | 32 | 262,144 | 8, 8, 8, 8 | 234 | 6,552 | 1,640 |

Run `cargo run --release --offline -p xtask -- precomputed-recursive --check` to print the schedule counts and [error estimates](security-budget.md). Each of the 28 query segments has a 256-slot window including the segment reset and the root comparison for each tree. Every slot, including unused space, runs the same permutation.

## Binding the batch

The batch builder chooses `header.validUntil`. The proof binds this deadline and the rest of the 352-byte header through `publicInputsHash = keccak256(abi.encode(header))`. To enforce a signer's own expiration, the account must include that deadline in the data committed by `userOpHash` and check it during validation.

The bridge derives one twelve-word public row per slot. The aggregation AIR takes the resulting `48 * M` words in order. Its 177 main columns include six absorption words at indices 130 through 135. Each child has eight public absorption rows. The AIR checks the child transcript against the fixed signature key digest at the start of every child.

The aggregation layer commits to the main trace with Poseidon2 and absorbs the root into K384 before sampling the two cubic lookup challenges. The second challenge, `beta`, also binds the absorption words to the public rows. Auxiliary column six starts at zero. On each public row it takes six Horner steps in the cubic field, most significant coefficient first. It holds its value elsewhere. The last row has the public selector off. Its transition back to row zero subtracts the independently evaluated public polynomial, enforcing equality. The Solidity verifier evaluates the same polynomial in blocks of 32 using precomputed powers of `beta`.

The aggregation trace has 55 fixed and seven auxiliary columns. Its 247 constraints use 30 shifted openings. The 276 cubic openings include all 239 current columns, seven quotient chunks and the shifted values. The [hybrid hasher](../crates/pq-hash/src/k384.rs) keeps Poseidon2 width 12 for all Merkle paths, including the unchanged fixed-tree roots.

## Layout and degree

The [four-row chip](../crates/wrap/src/p2w12_4row.rs) uses twelve state columns, 24 intermediate wires and six feed-forward words. Full rounds store the state after the linear layer. Partial rounds store the nonlinear output before the internal linear layer. The four phases apply 36, 24, 34 and 24 seventh powers. Phase three exposes the permutation output and routes the next input. An internal Merkle node adds back the left six input words. Leaf sponges use the unmodified output.

The outer trace has 32,768 rows, 69 main columns, 44 shifted openings, seven quotient chunks and 114 residuals. After the 42 permutation columns come 12 columns for activation, the path index, three cubic accumulators and a path bit. The last 15 carry the query index, evaluation point, final cubic value, three lane bits, two cubic temporaries and a scaled inverse. Both fixed and auxiliary widths are zero. The four phase selectors have degree at most 24,576. The symbolic degree test bounds the largest residual by `7 * 32767 + 24576 = 253945`, below `8 * 32768`.

The [schedule](../crates/wrap/src/schedule.rs) routes from the [public context](wire-format-v2.md) at two interpolation domains. With `g` the trace generator, set `y = z / g^3`. Phase-three rows have `y` in the order-8192 subgroup. The 79 query controls repeat every 256 slots and are evaluated at `y^32`. Six sparse columns interpolate at `y`. Another 27 values are constant. Rust expands the polynomials by FFT for proving. Solidity evaluates only the active periodic slots and batches their base-field norms with the sparse points for one inversion.

Each query needs two sparse points, one at the segment start and one at the fixed-tree root. All capacities use 56 sparse points. These carry activation, the query index, the evaluation point and three limbs of the final evaluation. Rust and Solidity derive these values by replaying the aggregation transcript outside the trace.

## Inner folding

The verifier derives the initial point and evaluates the final polynomial at the point after all folds. The trace checks the steps in between. At each FRI root the old index must equal the authenticated path index plus the lane times the tree size. The next round takes the path index. Three Boolean lane bits identify the selected opening, with the highest bit forced to zero for a four-element group.

For arity `k` the trace checks `x * inv = root(k)^lane` and uses `beta * inv` in the butterflies. It squares the point three times for arity eight and twice for arity four. Each group checks its selected value against the previous accumulator before passing the folded value to the next group. The final accumulator must agree with the injected final polynomial evaluation.

## Verification boundary

1. The bridge validates the header, ordered keys, operation leaves and batch root. It derives the padded public rows, including a separate row for each key of a two-key operation.
2. Both verifiers replay K384 from the pinned aggregation prefix over the public rows and [wire context](wire-format-v2.md). They verify 24 bits of grinding and absorb the raw nonce. The resulting 48-byte state becomes twelve big-endian 32-bit words lifted into the base field. The L2 K384 transcript starts from a common prefix, absorbs the 32 raw bytes of `publicInputsHash` with tag `0x04`, then absorbs these twelve field words with tag `0x0b` before the main root. The L1 prefix distinguishes the three capacities.
3. From the post-nonce L1 state, both verifiers derive 28 independent draws with replacement. Each query segment checks all leaf blocks, padding, sibling order, accumulated index and roots. Trace trees use coset order. FRI groups use natural reduced indices. The DEEP equation cross-multiplies both denominators.
4. The native identity check and `RecAirEval` use the same public evaluation, lookup challenges, composition challenge, point and aggregation openings. `WrapBindingAndAir` computes the public polynomials and checks the outer identity over 120 openings. The verifier checks 29 bits of outer grinding, 17 distinct queries, five multiproofs, DEEP and all three radix-eight FRI folds over a domain of 16,777,216 points.

The evaluator generator emits a native Poseidon2 kernel for each AIR. It lowers the remaining aggregation arithmetic from the Rust residual graph. The outer schedule uses [native loops](../xtask/src/wrap.yul) with the same residual order as Rust. Packed additions use three 85-bit lanes. The generated schedules require the register file to be the first memory allocation and check its address before using fixed offsets. Rust compares individual residuals for all capacities. Solidity tests compare the combined evaluations on synthetic inputs against native Rust results. The verifier checks the two evaluator runtime hashes at deployment and at each verification.

## Measured cost

For 128 signatures both forks measured 3,070,482 gas for verification and 4,904,109 for the full submission, or 38,314 per signature rounded up. The [isolated measurements](evidence-v2.md) include all four batch sizes.

## Reproduction

Use `cargo run --release -p xtask -- recursive-vectors` for full proof generation. It signs distinct operation digests with a deterministic test key and reuses the already proven prefix of the batch. The 16-slot L1 proof is retained for full trace tests. A separate CLI fixture uses four operations with key counts 1, 1, 1 and 2. It repeats the fifth pair through position 16, so the three identical padded children can share one proof. CI runs `recursive-vectors --check` to verify the committed outer proofs and their operation hashes.

After a change to the evaluator code, regenerate `precomputed-recursive`, build the contracts and run `cargo run --release -p xtask -- recursive-runtime` with solc 0.8.28 available offline. Rebuild both profiles and run the [evidence checks](evidence-v2.md).
