# Balanced-FORS

Optional stateful signer for Keccak-256 leanSPHINCS-160. The only dependency is
the local [lean-sphincs-core](../../lean-sphincs/crates/lean-sphincs-core)
verifier. The signer expands secrets with SHAKE256.

**Experimental, unaudited research code.** The construction and this
implementation have had no independent review. The signer allocates and makes
no constant-time or secret-erasure guarantee. Do not use it for live keys.

## Signing

Create one `ReplicaSet` for a fresh 32-byte seed. Give each worker a distinct
signer through `take(id)`. A set rejects duplicate IDs, even after a worker
drops its signer. Workers share an immutable key and use separate bitmaps
and retry caches. Signing requires no lock between replicas.

```rust
use balanced_fors::{Cap, Error, Layout, Message, Profile, ReplicaSet, Signature};

fn sign_once(seed: [u8; 32], message: &Message) -> Result<Signature, Error> {
    let layout = Layout::new(Profile::Standard, Cap::One, 1)?;
    let mut keys = ReplicaSet::new(seed, layout);
    let mut signer = keys.take(0)?;
    let signed = signer.sign(message)?;
    assert!(lean_sphincs_core::verify(&keys.public_key(), message, &signed.signature));
    Ok(signed.signature)
}
```

Keep the signer alive across messages. The example uses a fresh key for one
message. State lives in memory. Recreating the set with the same seed,
changing the partition or losing a bitmap can reuse slots. Rotate to a fresh
key on state loss. The library provides no durable storage or coordination
between independently created sets.

A slot is a global hypertree index selecting a FORS key. Each shard stores
one or two bits per local slot, low bits first. On attempt `i`, the signer
derives `R_i = Keccak256(prf || P || FRAME || m || be32(i))[:20]` and uses
the leanSPHINCS digest to obtain the candidate index. The first index in the
shard with remaining capacity wins. The counter starts at zero and the
one-based attempt count is at most 2^32. Each attempt uses two single-block
Keccak-f[1600] permutations, one for the 116-byte PRF input and one for the
120-byte digest input.

`sign_hedged(message, rho)` inserts caller-supplied entropy `rho` between
`FRAME` and `m` in the PRF input. Use fresh entropy of a fixed length in
1–19 bytes, excluding 4. These lengths keep the PRF input within one Keccak
block and distinct in length from the deterministic PRF and the digest.
Invalid lengths return `Error::InvalidHedgeLength` before cache lookup.

The signer verifies a fresh signature before counting it. A hit in the
4,096-entry exact-message LRU returns the same signature with zero attempts,
even after rotation. Eviction ends retry idempotency. A full cache holds
about 28 MB per signer. `allocate_slot_only` consumes a use without signing
or populating the cache.

## Capacity

For `M` active slots, use a power-of-two replica count `R` up to 64 for
STANDARD or 65,536 for AUTOMATED. Each replica owns a contiguous interval of
`M / R` slots. At `L = floor(9 × (M / R) / 10)` distinct occupied slots it
rejects fresh allocations with `RotationRequired`. Only the first `L − 1`
slots can reach the cap. The exact ceiling per replica is
`(L − 1) × cap + 1`, hence **`2L − 1`** at cap two.
`Layout::allocation_bound()` sums this ceiling over replicas. It bounds the
number of signatures under one key. It is not a security estimate, and this
crate provides no security analysis.

The table uses one replica and compares allocation ceilings with vanilla
budgets of 130,687 and 33,981,680. Actual counts at cap two depend on
placement order. Bitmap sizes exclude the key and cache.

| Profile | Active slots | Cap | Bitmap | One epoch | Ratio | Four epochs, modeled ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| STANDARD | 2^20 | 1 | 128 KiB | 943,718 | 7.22× | 28.88× |
| STANDARD | 2^20 | 2 | 256 KiB | 1,887,435 | 14.44× | — |
| AUTOMATED | 2^30 | 1 | 128 MiB | 966,367,641 | 28.44× | 113.75× |
| AUTOMATED | 2^30 | 2 | 256 MiB | 1,932,735,281 | 56.88× | — |

The four-epoch column models three complete bitmap losses under the same key
at cap one. It counts up to four uses per slot. **113.75×** describes that
failure model only. The signer never resets occupancy automatically.

## Verifier compatibility

The wire signature contains the original 6,772 bytes, including the 20-byte
randomizer. Index and attempt count stay local. Vanilla and Balanced-FORS
signing can produce different valid signatures for the same key and message.
The unmodified leanSPHINCS-160 verifier accepts deterministic and hedged
signatures with the same schedule of 900 hashes and 920 Keccak-f[1600]
permutations. Actual gas can vary with signature contents.

From the repository root, run

```sh
cargo test --offline -p balanced-fors
cargo test --offline --workspace
cargo clippy --offline --all-targets -- -D warnings
cargo fmt --check
```
