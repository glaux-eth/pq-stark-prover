# EIP-8288 aggregation properties

The PR #12323 statement model takes direct dependencies and dependency lists
from children already verified by the caller. It forms their union, removes
the discard set, and sorts the surviving dependencies. An absent discard leaves
the result unchanged. A shared dependency is removed once by value. Any
remaining selected transaction that requires it causes exact coverage to fail.
The model compares typed tuples because the underlying draft leaves
`DEPS_HASH` unspecified.

| Property from PR #12323 | Required evidence |
| --- | --- |
| Bounded serialized proof size | A configured proof format and a byte bound valid across dependency counts |
| Bounded verification cost | A fixed verifier bound and measurements in consistent operation or time units |
| Bounded absorption cost | A bound for verifying and absorbing a child proof inside a recursive step |

`within_circuit_bounds` compares supplied measurements against supplied limits
for all three metrics and rejects an empty sample set. A finite sample suite
cannot establish a structural bound. The vectors exercise the set model and
sample comparison. The first-hop dependency charge described by the PR applies
when a dependency is established. Recursive absorption is a distinct metric.

Dependency reconstruction, sorting, deduplication, and statement construction
can grow with list size even if the child proof and recursion work are bounded.
Backend measurements should account for those costs independently of child
verification, recursive proving, and the final wrap.

The local Merge Tree handles ordered, disjoint intervals and has a
[profile-specific Compact wire bound](../quorum/docs/merge-tree-l2.md).
An Ethereum dependency union can overlap and discard members. The crate provides
a set model for those operations. Local Merge Tree proofs for arbitrary
overlaps or arbitrary discards and leanVM proof interoperability remain
outside the implemented adapter. PR #12784 mempool transport is outside this
profile. See the [wire formats](eip8288-wire-format.md) for proof-frame commitments.
