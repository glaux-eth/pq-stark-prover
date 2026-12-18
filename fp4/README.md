# Quartic Goldilocks v0.4.0

I provide a standalone, MIT-licensed `no_std` crate with no external dependencies.

- `Fp` holds canonical residues modulo `2^64 - 2^32 + 1`. I use widened arithmetic for base operations and reduce each product before accumulating quartic coefficients.
- `Fp4` uses the basis `(1, w, w², w³)` with `w⁴ = 7`. I compute inversion with three Frobenius conjugates and one base-field inversion. The 32-byte encoding stores four little-endian limbs in basis order and rejects limbs at or above the prime.
- `K384` matches the v0.3.1 Solidity digest format. I derive each quartic challenge from four successive digest transitions, taking the first big-endian word of each digest and retrying noncanonical words. For an out-of-domain challenge I retry the whole draw when its fourth coefficient is zero.
- `soundness_bits_johnson(&V040_LAYERS, V040_LOOKUP_NUMERATOR)` gives **130.423028 classical Johnson bits** for the projected 128-signature schedule. I round the error bound upward and include composition, proximity, DEEP, FRI, queries, grinding, and lookup terms. The budget covers the classical IOP model.

## Test & Mutation Matrix

From the crate directory I run `cargo test`.

| Area | Test coverage | Change detected |
| --- | --- | --- |
| Base field | Maximal residues, wraparound, inverses | Narrowed products or a changed modulus |
| Quartic field | Basis products, field axioms, 128 deterministic inverses, and Euler's criterion | Changed reduction constant or a bad inverse |
| Frobenius and norm | Comparison with exponentiation by the prime, four-step cycle, and conjugate products | Wrong conjugate sign or factor |
| Encoding | Fixed little-endian vector and invalid words at every position | Swapped byte order or acceptance of noncanonical limbs |
| K384 | Solidity digests, rate boundaries, transcript replay, and rejected words | Wrong hash domain, padding, word order, or retry rule |
| Soundness | Target and alternate schedules, lookup-only bound, and non-query ceiling | Wrong query schedule, lookup denominator, or grinding scope |
