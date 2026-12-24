# Calendar-SHRINCS L0 AIR

**EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK**

The [v0.9.0 workspace crate](../crates/calendar-shrincs-air/) is a Goldilocks L0 STARK AIR for `Calendar-SHRINCS` envelope verification as implemented by the [benchmark crate](../crates/calendar-shrincs-bench/). `CalendarShrincsFastAir` proves the stateful fast path `0x01` and `CalendarShrincsFallbackAir` proves the stateless `leanSPHINCS-160` fallback path `0x02`. Both use K384 commitments and cubic extension challenges.

`Calendar-SHRINCS` is an unaudited research scheme. It is not a NIST standard and nothing here is certified. The geometry and timings below were verified live on Darwin arm64 (`Rust 1.100.1`, release mode, `16/16` tests, `clippy -D warnings`).

## Geometry

Both paths share one constraint system. They differ in the committed fixed program, the trace height and the transcript domain.

| Quantity | Fast `0x01` | Fallback `0x02` |
|---|---:|---:|
| Envelope bytes (witness) | 2,261 | 6,834 |
| Trace rows | 16,384 | 32,768 |
| Rows inside hash slots | 13,700 | 24,925 |
| Hash slots of 25 rows | 548 | 997 |
| Verifier Keccak-f[1600] permutations | 498 | 922 |
| Main / fixed / auxiliary columns | 2,590 / 82 / 0 | 2,590 / 82 / 0 |
| Shifted columns | 1,944 | 1,944 |
| Constraints per row | 4,706 | 4,706 |
| Maximum total degree | 7 | 7 |
| Main trace cells | 42,434,560 | 84,869,120 |

A slot is 24 Keccak-f[1600] round rows and one output row. The row before a slot carries the selectors that say what the slot absorbs. Rows after the last slot are idle.

The slot count exceeds the permutation count by 25 per WOTS+C proof. A WOTS+C proof hashes 225 chain steps, but their split over the 40 chains depends on the signature, so each proof owns 250 chain slots. A chain whose digit is 15 spends one slot without using its hash, and the remaining slots idle.

| Slots | Fast `0x01` | Fallback `0x02` |
|---|---:|---:|
| Fallback key hash, master commitment, message hash | 0 + 1 + 0 | 1 + 1 + 1 |
| FORS leaves and nodes, 17 trees of height 10 | 0 | 187 |
| FORS root compression | 0 | 3 |
| WOTS+C proofs: digit hash, 250 chain slots, 7 compression blocks | 2 × 258 | 3 × 258 |
| Merkle levels | 10 + 5 + 16 | 5 + 5 + 20 |
| Total | 548 | 997 |

The row counts match the projection in the benchmark crate. That projection assumed 3,618 main, 90 fixed and 9 auxiliary columns with 5,729 constraints. This AIR needs no auxiliary columns.

### Columns

| Main columns | Count |
|---|---:|
| Sponge state bits | 1,600 |
| Step register bits | 16 |
| Chain index bits and chain activity | 6 + 1 |
| Digit queue (WOTS+C digits or FORS leaf indices) | 40 |
| Node queue (40 nodes of six byte-aligned limbs) | 240 |
| Index bits, constant over the trace | 31 |
| Seed and root registers, 32-bit words | 5 + 5 |
| Column parity and theta correction bits | 320 + 320 |
| Chain-end flag | 1 |
| Coefficients of the nonzero checks | 5 |
| Total | 2,590 |

The first 1,944 columns, through the root register, are also read on the next row. The 82 fixed columns are the round selector, seven round constant bits, 73 program selectors and coefficients, and the mode byte.

### Constraints

| Group | Count |
|---|---:|
| Keccak parity, theta, transition and Boolean state | 320 + 320 + 1,600 + 1,600 |
| Register Booleans, holds, chain-end flag, constant registers | 119 |
| Keccak-256 padding of final blocks | 110 |
| Public seed prefix | 5 |
| Compressed address | 7 |
| Step register shift and load | 2 |
| WOTS+C chains and digit sum | 13 |
| Digit queue, node queue and the two compressions | 40 + 240 + 240 |
| Previous output, fixed tags and public digest inside a block | 45 |
| Hypertree index and profile bound | 30 |
| Outputs, seed binding, nonzero checks and mode | 15 |
| Total | 4,706 |

Chi under the round selector has degree seven. Every other constraint has degree five or less. The tests propagate symbolic degrees through the same code that the prover evaluates.

The [parameters](../crates/calendar-shrincs-air/src/lib.rs) use blowup 8, 100 independent query draws with replacement, zero grinding bits, FRI arity 4 and final length 8. The implementation uses the existing STARK protocol and its computational soundness assumptions. The argument below addresses satisfying traces. It gives no independent security rating for the proof system.

## Measured cost

Measured on Darwin arm64 with Rust 1.100.1 (`cargo test -p calendar-shrincs-air --release --offline -- --test-threads=1 --nocapture`, single-run isolated sample).

| Path | Run | Program setup (ms) | Prove (ms) | Verify (ms) | Proof bytes |
|---|---|---:|---:|---:|---:|
| Fast `0x01` | 1 | 163.054 | 34,867.190 | 24.635 | 2,853,912 |
| Fallback `0x02` | 1 | 318.646 | 70,151.342 | 25.592 | 2,897,112 |

Setup commits the fixed program once per path. Proving includes the reference verification of the envelope and trace generation. Verification uses the prepared key. Size is the length of `stark_core::Proof::to_bytes()`, excluding public inputs and the verifier key.

## Statement and public inputs

The verifier builds `Instance::new(mode, public_key, digest)` from the mode byte, the 40-byte key `p || R_master` and the 32-byte digest. It calls `Program::verify` and receives no signature. The 19 public words are `p` (5), `R_master` (5) and the digest (8) as little-endian 32-bit words, then the mode byte. `Instance::new` rejects an unknown mode and a zero `p` or `R_master`, as the reference verifier does.

A proof attests that some envelope of that mode makes `verify_envelope(p || R_master, digest, _)` accept. The envelope is a witness and the proof does not identify it.

## Why the trace implies verification

### Hashing

The [Keccak constraints](../crates/calendar-shrincs-air/src/keccak.rs) bind all 24 rounds of every slot at bit level, with every state bit Boolean. A fresh block clears the capacity and a continued block carries it. The [machine constraints](../crates/calendar-shrincs-air/src/constraints.rs) bind the absorbed rate block. Final blocks carry the `0x01` suffix at one of nine scheduled lengths, zeros after it and `0x80` in the last rate byte. Hashed blocks start with the seed register and a 22-byte compressed address. The layer and type are program constants. The tree, leaf and index words are program-weighted sums of five windows of the index bits, the chain index and the step register. Bytes that no constraint binds are signature bytes: counters, chain values, siblings, FORS secrets, the randomizer, and the calendar root or fallback key hash of the master commitment. The inputs of idle chain slots are also free, and nothing reads their outputs.

### WOTS+C

The digit hash absorbs the public digest in the first fast-path proof and the previous output elsewhere. Its 40 nibbles load the digit queue and must sum to 375. A chain slot hashes one step at an address that holds the chain index and the step. While a chain runs, the next slot must absorb the previous output and raise the step by one. At step 14, or at once for a digit of 15, the chain ends: the chain index rises, the digit queue advances, and the node queue takes the hash output as the tip. A digit of 15 takes a free value instead, because the verifier then uses the signature value itself. The proof must reach chain index 40 by the end of its 250 slots. Seven continued blocks then absorb the node queue, each limb in the block that holds it.

### Merkle climbs and FORS

A climb loads its leaf index from the index windows into the step register and shifts it once per level. The low bit of the register places the previous output left or right, and the shifted register is the node index of the address. The calendar, XMSS and hypertree climbs differ only in program constants.

On the fallback path the message hash output fixes the 20 index bits, and the ten bits above them must be zero, which is the standard profile bound. Seventeen big-endian 10-bit windows of the same output load the digit queue as FORS leaf indices. Each tree hashes its leaf and climbs ten levels. Its root enters the node queue, and three blocks compress the last 17 entries.

### Bindings

On the fast path the seed register equals the public `p`. The calendar root must be nonzero and differ from the disabled root, and the master commitment over it and a free fallback key hash must equal the public `R_master`. On the fallback path the seed and root registers hold the fallback key and must be nonzero. Their hash, with a nonzero free calendar root, must give the public `R_master`, and the last climb must end at the root register. The message hash absorbs the key, the fixed frame and tag, and the public digest. The mode byte is a fixed column that every row compares with the public mode word.

## What a proof does not show

- **Leaf reuse.** The fast path is stateful. The epoch, replica and leaf are witness bits, so a proof does not reveal which one-time leaf signed. A proof shows that one signature verifies. The signer and the consuming contract must still prevent reuse.
- **Envelope framing.** The inner tag and the zero padding of a fast envelope are not in the trace. The coordinate ranges hold by construction, since the index register has exactly 10, 5 and 16 bits.
- **The calendar seed on the fallback path.** The fallback verifier never hashes `p`. No constraint reads it there, and the transcript alone binds it.
- **Zero knowledge.** The trace is unblinded.
- **Review.** The argument above is by inspection of the constraints. It has not been audited, and it gives no security level for the hash-based scheme itself.

## Reproduction and checks

From the repository root, repeat the last two commands three times each for the timing table.

```sh
cargo fmt --all -- --check
cargo clippy -p calendar-shrincs-air --all-targets --locked --offline -- -D warnings
cargo test -p calendar-shrincs-air --release --locked --offline
cargo test -p calendar-shrincs-air --release --locked --offline measured_fast_proof -- --nocapture
cargo test -p calendar-shrincs-air --release --locked --offline measured_fallback_proof -- --nocapture
```

A fallback trace holds about 0.7 GB of field words before the prover's working copies, and the test binary runs several traces in parallel. Add `-- --test-threads=1` on a small machine.

The [tests](../crates/calendar-shrincs-air/src/tests.rs) sign real envelopes with the benchmark fixture signer.

- **Valid traces.** A fast envelope, a fallback envelope, the fast boundary coordinates and a fallback-only key with the disabled calendar root are evaluated against every constraint on every row. Each trace must spend exactly the permutations that the instrumented reference verifier counts.
- **Proofs.** `measured_fast_proof` and `measured_fallback_proof` prove and verify one envelope each. The proof must then fail under a modified digest, seed, master root or mode byte, and with a modified opening. The prover must refuse a modified envelope or statement.
- **Public inputs.** Each public word must break exactly its own constraint: the digest where it is absorbed, the master root at the commitment output, the fast-path seed on the last row and the mode on every row. On the fallback path a changed seed breaks nothing, as stated above.
- **Tampered envelopes.** One flipped bit in a WOTS+C counter or chain value, a Merkle path, a FORS leaf or path, the randomizer, the fallback key, the calendar root, the epoch or the leaf gives a trace that fails. The trace is built without the reference check, which must reject the same envelope. Where the flip sits above every later digit hash, only the output comparison fails.
- **Wrong digit sum.** Genuine chains signed under a counter with digit sum 374 or 376 fail exactly the digit sum constraint, and the STARK prover returns `Error::Constraint` for that trace.
- **Witness cells.** A changed state, parity, theta, register, queue, index, seed, root, flag or inverse cell breaks a constraint on its own row or the row before.
- **Witness builder.** `Program::trace` returns an error for a wrong mode byte, inner tag, padding, length or out-of-range coordinate, for a flipped bit in each signature section, for the envelope of the other path, and for a statement the envelope does not satisfy.
