# Recursive proof error budget

> **Legacy / P2SPX v2.** Superseded by the FIPS 205 Mainnet profile; see [SLH-DSA recursion](slh-recursion.md) and [v3 measurements](evidence-v3.md).

The [classical estimator](../crates/stark-core/src/security.rs) evaluates the finite Johnson-radius bound with list parameter four. It uses cubic challenges over the Goldilocks field and includes the proximity, DEEP and FRI terms. Only the query term receives the grinding factor. The figures below come from `cargo run --release -p xtask -- precomputed-recursive --check`.

| Layer | Commitment | Blowup | Queries | Grinding bits | Query sampling |
| --- | --- | ---: | ---: | ---: | --- |
| Four signatures | Poseidon2 width 12 | 16 | 46 | 23 | With replacement |
| Aggregation | Poseidon2 width 12 with K384 transcript | 64 | 28 | 24 | With replacement |
| Wrap | K384 | 512 | 17 | 29 | Distinct |

Each layer uses arity eight with a shorter final fold where required and 64 final coefficients. The outer verifier checks 17 distinct points even if some reduced FRI openings coincide. Sharing a Merkle sibling changes the encoding only.

| Signatures | Signature bits | Aggregation bits | Wrap bits | Combined classical bits |
| ---: | ---: | ---: | ---: | ---: |
| 5 (padded to 16) | 107.183305 | 103.242079 | 102.602516 | 101.747278 |
| 16 | 107.183305 | 103.242079 | 102.602516 | 101.747278 |
| 64 | 107.183305 | 103.241757 | 102.602516 | 101.394218 |
| 128 | 107.183305 | 103.240727 | 102.602516 | 101.027347 |

At each layer, the composition challenge combines the constraints as powers of one cubic field element. The estimator adds `(NUM_CONSTRAINTS - 1) / P^3` to that layer’s error before the union bound. The generator uses the larger of the constraint and opening counts for the proximity and DEEP batching factor. Aggregation has 247 constraints and 276 openings. Wrap has 114 constraints and 120 openings. The generator checks the result against `recursion::union_bits` for all capacities.

For `M` children and prime `P`, the reported error is `M * error0 + error1 + error2 + (36 * 8192 + 48) * M / P^3`. The final term covers the aggregation lookup and the public Horner check. The main commitment binds the absorbed words before K384 samples the second cubic challenge. A different sequence of `48 * M` public words gives a nonzero difference polynomial of degree at most `48 * M - 1`. Its collision probability is at most `(48 * M - 1) / P^3`, below `2^-181.4` at maximum capacity. The union bound permits reuse of the lookup challenge.

Bits are the negative binary logarithm of the total error. The bound assumes correct verification at each layer, including the [split identity checks](recursion.md). It excludes signature forgery, hash attacks, reduction losses and implementation errors.

## Quantum limits and scope

The classical figures cannot be applied directly in the quantum random oracle model. The generic collision estimates for a 384-bit output are 192 classical bits and 128 bits under the BHT quantum model. Quantum search can reduce the grinding exponent from `g` to `g/2`. The capacity-based quantum indifferentiability estimate for the inner sponge is `384/4 = 96` bits. These generic estimates assume ideal hash behavior. No end-to-end quantum security proof or independent review is claimed.

The aggregation verifier retries a cubic OOD sample whose last coefficient is zero. Its K384 query draws use a power-of-two mask directly. The fixed signature-proof schedule still requires first-try sampling. Under uniform field sampling, a zero top OOD coefficient or any of 46 rejected Poseidon2 draws has probability at most `47 / P` per child. This is a completeness limitation. The signature scheme and recursive proof system remain experimental.
