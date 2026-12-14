# Batch AIR v1

The relation asserts knowledge of one valid [P2SPX-C-GL8-128s](scheme.md) signature for each public key and digest pair reconstructed by the scheme 3 bridge. Proofs are transparent and unmasked. Applications must assume that openings reveal witness information.

## Domain and layout

Let N be the next power of two above or equal to the signer count (1 through 4). Repeat the last pair and witness to fill unused slots. Set n = 65536 N, h = root(n), where root(m) is the order-m generator from pq-field. Row i is at h^i, and the next row wraps modulo n. An instruction at the last row of a block initializes the next block. In particular the last row of each slot starts the next message.

[The builder](../crates/air/src/witness.rs) records permutation inputs from PR 1 and interleaves sponge calls without changing their order within each sponge. [The evaluator](../crates/air/src/constraints.rs) emits the same ordered residuals over Fp for direct checking and coset composition and over Fp2 for verification. Indices below are zero-based and inclusive.

| Trace columns | Contents |
| --- | --- |
| 0–7 | P8 lanes in scheme order |
| 8–9, 10–11, 12–19 | Public seed, root, eight big-endian u32 message words |
| 20, 21 | Current tree address and keypair |
| 22, 23 | Node index after shifting and discarded parity bit, with the original FORS index at height zero |
| 24–26 | Packed queues of 5, 5 and 3 remaining FORS indices, low index first |
| 27–28 | Pending left root or first tip |
| 29–36 | T sponge before the current absorption |
| 37–39 | One-hot WOTS first chain A, second chain B, absorption T |
| 40–43 | Two WOTS digits in low, high base-4 pairs |
| 44–46 | Low and high base-4 step and inverse of step minus 15 |
| 47–48, 49–52 | Little-endian position within a group of four pairs and one-hot group |
| 53–56, 57–58 | Four running u32 digest words in big-endian order and two target digest lanes |
| 59, 60–61 | Digit sum and canonicality inverse witnesses |

During rows 96–127, columns 37–61 instead decode the last message output. Columns 37–44 hold bits 2k and 2k+1 for each of four lanes at row 96+k. Columns 45–48 and 49–52 accumulate the low and high u32 halves. Columns 53–55 accumulate the three FORS queues, 56 the tree, 57 the keypair and 58–61 the four canonicality inverses. Accumulators include the current bits. Inactive scratch cells have no semantic meaning. A read of live data must follow its initialization and all required register copies.

## Fixed program

[AirConfig](../crates/air/src/lib.rs) constructs 38 known columns of period 65536. Interpolate each on the order-65536 group and evaluate at X^N. The prover uses coset shift 7^N for this smaller table. These values never come from the proof.

| Fixed indices | Meaning |
| --- | --- |
| 0–5 | Initial, full, partial, padding interior, block end, slot start |
| 6–9 | Next H_msg block 0 through 3 |
| 10–18 | Decode enable and weights for low/high halves, low 60, low 36, tree pieces from lanes 2 and 3, and two leaf bits |
| 19–21 | Pop from the selected FORS queue |
| 22–27 | First leaf, save even root, update sponge, FORS parent, T_13, final T_13 |
| 28–33 | WOTS message, ascend, first pair-machine block, subsequent work, hypertree parent, first parent |
| 34–37 | Static ADRS contribution, finish, enter padding, require index 13 bits zero |

Each slot has 2048 blocks. Blocks 0–3 absorb H_msg. Blocks 4–179 execute thirteen leaf hashes, twelve parents per leaf and seven T_13 permutations. Absorb after each odd tree and after tree 12. Layer L begins at block 180 + 266 L for L = 0 through 6. Each layer has a message hash, 256 WOTS work blocks and nine parents. Block 2041 ends at row 65343. The six remaining blocks have zero P8 state. The fixed schedule selects each instruction and its static counters independently of the witness.

## Constraints

1. **Permutation.** Row 0 holds the input of each live block. Apply the initial external matrix there, full rounds on rows 1–4 and 27–30, and partial rounds on rows 5–26. Row 31 contains the output. Compute full constants by Horner evaluation of eight degree-7 interpolants at Y = X^(n/32), and the partial constant with one degree-21 interpolant. The interpolation points are root(32)^row for the corresponding rounds. Concatenate ascending coefficients in lane order, then partial coefficients, as BE u64s. Their Keccak digest is `034e21c85030895970f9aa68741b1bc498b99d39096b3675ef4d2a1fd1a1c6e6`. Use the scheme matrices and seventh powers.
2. **Addresses.** Each F or H input starts with seed and two ADRS elements. For T the same four elements initialize capacity. The second address element equals the current tree. The first is tag·2^56 + layer·2^48 + key·2^32 + chain·2^16 + step. Fixed instructions supply layer, tags, FORS tree and heights. FORS adds height·4096 + node index in the step field. A hypertree parent replaces key with the parent index. WOTS message uses chain 65535, WOTS chains use twice the pair index plus the B flag, and T uses tag 4 or 1. Each path step enforces old index = 2·parent + parity with boolean parity and selects the corresponding input child. The sibling is private.
3. **Canonical extraction.** Every decoded bit is boolean. Each base-4 component satisfies v(v−1)(v−2)(v−3) = 0. For a lane reconstructed as lo + 2^32 hi, enforce lo·(1 − (hi − 0xffffffff)·inv) = 0. The bounded halves therefore cannot represent p or above. H_msg uses the low 60 bits per lane as in the scheme. Tree bits are lane 2 bits 48–59 followed by lane 3 bits 0–41. Leaf bits are lane 3 bits 42–50.
4. **FORS+C.** Require lane 2 bits 36–47 to be zero. Every queue pop enforces old = index + 4096·new. All queues finish at zero. Each index reaches zero in exactly twelve shifts. The leaf uses a private secret and zero second node. Buffer the even root and add both nodes into the sponge rate after the odd root. The thirteenth root takes a zero partner. Copy all eight output lanes between absorptions.
5. **WOTS+C.** Hash the previous node with a private counter and zero. Each pair follows A* B* T. The first step equals its digit and successive steps increment by one. Hash steps range from 0 to 14 and a nonempty chain can exit only at 14. A skipped chain requires digit 15 and supplies its tip privately. The next step of a running chain must use the previous hash output. T absorbs the two tips and advances the pair counter. The four groups of four pairs cannot wrap. T appends 16·dA + dB to the selected word in base 256 and adds both digits to the sum. Require the sixteenth T, matching canonical digest lanes and sum 240 before the first parent. This leaves 256 − 16 = 240 chain hashes.
6. **Completion.** A nine-shift path starting at the keypair must finish at index zero. Between layers require tree = 512·next_tree + next_keypair. The last tree is zero, and the last output pair equals the public root. No instruction can skip to padding early.
7. **Public inputs and message.** At slot starts bind each public column to the degree-<N polynomial through the padded public values at root(N)^j. Off domain its value is (X^N−1)/N times the sum of value[j]·root(N)^j/(X−root(N)^j). Enforce continuity on every other edge within the slot. Start H_msg with private r, both seed lanes and capacity [7,0,0,0]. Add the root and words 0–1, then words 2–5, then words 6–7 with zero padding, always carrying the whole prior state.

## Degree and tests

The maximum witness degree is seven. Each round selector has degree below n and each S-box input has degree below n, so the selected transition has degree below 8n. The remaining equations, including fixed weights, also fit this bound. A valid composition vanishes on the trace subgroup. Its quotient by X^n−1 has degree below 7n and uses seven consecutive chunks of n coefficients. See [wire format](wire-format.md) for challenges and folding.

The [mutation suite](../crates/prover/src/tests.rs) changes the last sibling and recomputes all final rounds, then separately tests a wrong public word, wrong absorption, nonzero FORS index 13, wrong sum, address, partial round, digit range, missing final WOTS absorption, unfinished tree, sibling order and sponge capacity. Each case must fail the direct checker and the native verifier on a freshly committed, ground and opened proof built from the changed trace. The public proving API additionally validates signatures before trace generation.
