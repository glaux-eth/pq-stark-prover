# Cubic STARK core

The verifier takes an application-selected AIR, a trusted `Key`, public field
elements and a typed `Proof`. Derive the key from the canonical fixed columns
with `PreprocessedCommit::new` and retain the commitment for subsequent proofs.
Keep the key and parameter selection independent of the proof. The generic
parameter checks enforce domain and shape requirements only. They permit small
query counts and zero grinding for tests.

## Trace and challenges

Supply columns in natural subgroup order. Each constraint emitted by
`Air::eval_constraints` must vanish on every trace row, including the cyclic
transition from the last row to the first. Encode boundary conditions with
selectors. Give each AIR a unique domain and include the degree contribution
of selectors and public polynomials in `MAX_DEGREE`.

The current frame concatenates main, fixed, then auxiliary columns. Entry
`j` of the next frame is the value of column `NEXT_COLS[j]` at the shifted
point. The transcript binds the ordered mask, shape, parameters, fixed root,
public inputs and main root. When auxiliary columns are present the prover
draws two cubic challenges, constructs the auxiliary trace and commits to it
before drawing the cubic challenge `alpha`. Successive powers of `alpha`,
starting at one, weight the constraints in emission order.

For a trace of length n and fixed period m, the repeated fixed polynomial is
evaluated at X^(n/m). The fixed tree therefore uses offset 7^(n/m) and
projects the query index modulo mB. The prover streams B cosets, retaining
coefficients and Merkle levels for later openings. Natural index i maps to
leaf (i mod B) n + floor(i/B) in a full trace or quotient tree.

## Quotient and FRI

The composition is divided by X^n − 1 and split into chunks of n coefficients.
After the quotient root the transcript samples z with a nonzero quadratic
coefficient. The verifier checks the composition identity at z. The prover
batches current and quotient columns at z and masked columns at gz with
successive powers of a single fresh challenge `rho`. The powers start at
one and continue across the two opening points. The prover performs two
synthetic divisions, adds the resulting polynomials and multiplies by a
random monic linear factor.

Each FRI leaf groups evaluations separated by the layer length divided by
the fold arity. An inverse transform of the group followed by evaluation at
the fold challenge divided by the coset representative implements the fold.
The supported FRI arities are 2, 4 and 8. The final fold uses a smaller
arity if needed to reach the terminal bound exactly. The transcript absorbs
the terminal coefficients before grinding and the nonce before drawing
query indices. Inner proofs use `dedup_queries: false` and retain repeated
indices so the recursive verifier consumes a fixed number of draws. With
`dedup_queries: true`, the verifier skips duplicates.

`Proof::to_bytes` measures a fixed layout with separate authentication paths
per query. The key and public inputs travel separately. Integers and limbs
use big-endian order. Cubic elements occupy 24 bytes in coefficient order.
The native verifier consumes the typed proof directly.

## Reproduction

Run from the workspace root.

```sh
cargo test --release -p stark-core --features std -- --include-ignored
cargo run --release -p xtask -- precomputed-v2 --check
cargo run --release -p xtask -- bench-v2 1
cargo run --release -p xtask -- bench-v2 4
```

Setup measures the fixed commitment. Proving includes witness construction,
grinding and query openings. The process peak includes setup, proving,
verification and serialization. The signature profile uses an exclusive
terminal degree bound of 64. The classical soundness calculator separates
the limiting Johnson radius, finite query budget and field errors. Its
estimates omit hash attacks, reduction losses and recursive composition.
