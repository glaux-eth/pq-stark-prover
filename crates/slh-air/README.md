# SLH-DSA signature AIR

Scheme 1 verifies Pure SLH-DSA-SHA2-128s with an empty context. Supply the
32-byte operation digest to both proof APIs. The AIR binds the leading two
zero bytes of the Pure message and the SHA-256 padding. The caller computes
the operation digest and checks the surrounding application statement.

The public words are the public key followed by the digest. Each 32-byte
input contributes five big-endian six-byte limbs and one big-endian two-byte
limb. Use `slh_public_words` for this encoding. The transcript uses the
workspace cubic extension with `u³ = 2` and Poseidon2W12.

## Trace and lookup conventions

* One SHA-256 round occupies each row. Slots 0–5 derive the seed midstate,
  hash the message and split the digest. Slots 6–191 verify FORS. Seven
  groups of 529 slots verify the hypertree. Slot 3895 compares the last
  XMSS root to the public root. The final slot recomputes the seed midstate
  to close the cyclic trace.
* Each round issues 65 table queries. Each seven-way helper needs affine
  denominators to stay within degree eight. On rounds 0 and 1, the otherwise
  idle message expansion columns carry constrained copies of the initial
  state and previous output, respectively. Their tags select the required
  ranges. Rounds 2–15 zero those columns. Rounds 16–63 use them for expansion.
* Memory supplies carry positive fan-out. Each read has weight −1. The
  high and low half-word ports can select different previous words because
  the 22-byte address ends halfway through a SHA-256 word.
* The WOTS pool checks both the chain number and its complement to 34
  as six-bit values on round zero. This keeps digit keys within their
  layer. A digit of 15 sends the signature element straight to the tip
  address. A final step of 14 sends the compression result from the next
  slot, including the first WOTS public-key block when the pool is full.
* The bus helper combines three terms. Dynamic keys have degree at most
  two and the start multiplicity has degree three, so the cleared
  identity has degree at most seven. The table helpers and serial decoder
  reach degree eight.

## Recursive interface

`SLH_PREP_ROOT` pins the fixed trace. `VK_DIGEST_SLH_L0` pins the transcript
immediately before the public words. `OPENINGS_SLH_L0` gives the base-field
word count and path depth of each opening in query order. Each proof has
400 cubic out-of-domain values.

A four-child verifier consumes 48 public words. With 16,384 rows per
child, keep the full row number for ALU addresses and use a separate
13-bit range column containing `row & 8191`. The four-layer budget test
projects the next verifier's size. Recompute it with the final constraint
and opening counts when that verifier is available.

## Release tests

```sh
cargo test --release -p slh-dsa -p slh-air -p stark-core
cargo test --release -p slh-air --test e2e_bench -- --ignored --nocapture
cargo test --release -p slh-air --features stark-core/negative-tests --test soundness_mutations -- --ignored --nocapture
```

The last command constructs a separate truncated-quotient proof for each
mutation at the full production parameters. The ordinary tests also check
all rows of a signed trace, synthetic WOTS boundary layers, the fixed root,
and the degree of every identity.
