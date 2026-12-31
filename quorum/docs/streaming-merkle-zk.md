# Streaming Merkle commitments in quorum-zk

The blinded prover commits in physical order. Draw `i` maps to leaf
`(i % b) * n + i / b`. Each coset fills one reusable digest buffer with
one FFT per column. Pass two repeats this work once per distinct queried
coset, takes rows from the same evaluations, and checks the regenerated
root before returning paths in draw order. Periodic fixed columns use their
period for `n` and the existing shifted domain. FRI groups use consecutive
chunks of up to 4,096 leaves and replay from the retained field codewords.
Worker threads split the leaf hashes within each chunk in both passes.
Salt derivation and the transcript still use the original indices and roots.

Coset trees with blowup at most 64 and at most `2^24` leaves also retain the
levels above each 16-leaf group, about one sixteenth of the full tree. Pass two
still evaluates each touched coset, but it hashes and checks only the queried
groups. This covers L0, L1a, and L1b at capacities 16 and 64. The L2 profiles
below retain coset roots only. Roots, paths and proof bytes are the same
either way.

## Digest storage in bytes

The test measures the allocated upper slice with `retained_bytes()` at the
full profile sizes. It uses the production digest types and a test-only
pair operation that skips permutations. Separate parity tests run the real
hashes against full trees on smaller domains.

| Profile | n × b | Coset trees | Retained per coset tree | Retained including FRI | Largest scratch | Old peak | Streaming peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| Fp3 L2 | 32,768 × 512 | 2 | 49,104 | 154,128 | 1,572,864 | 3,450,863,376 | 1,726,992 |
| Fp4 L2 | 32,768 × 2,048 | 2 | 196,560 | 617,232 | 1,572,864 | 13,803,454,224 | 2,190,096 |
| Fp4Compact128 | 32,768 × 1,024 | 2 | 81,880 | 207,200 | 1,310,720 | 5,546,966,880 | 1,517,920 |
| SingleStatementL2 | 16,384 × 1,024 | 4 | 81,880 | 349,200 | 655,360 | 5,457,837,840 | 1,004,560 |

Both peaks are calculated for Merkle digest arrays only. For each tree with
`N` leaves, chunk length `C` and digest width `D`, the full tree held
`(2N − 1)D` bytes. Streaming retains `(2N/C − 1)D` bytes. The peak sums all
retained trees and adds one `max(C)D` scratch buffer because openings run
one tree at a time. This excludes proof outputs, allocator overhead, FFT
buffers, coefficients and FRI field data. Process RSS can still reach GiB.

For example, Fp4 L2 holds main and quotient trees of 67,108,864 leaves
each and FRI trees of 8,388,608, 1,048,576 and 131,072 leaves. With 48-byte
digests the peak falls from 12.855 GiB to 2.089 MiB. SingleStatementL2
also has full-period fixed and auxiliary trees. Both compact profiles use
40-byte digests.

## Reproduce offline from the repository root

```sh
export CARGO_NET_OFFLINE=true
cargo test --release --offline --manifest-path quorum/Cargo.toml -p quorum-zk --lib streaming_ -- --nocapture
cargo test --release --offline -p stark-core --features std --test merkle_stream
```
