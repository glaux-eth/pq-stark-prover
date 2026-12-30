# leanXMSS (Stateful Poseidon2) Recursive STARK (`L0 -> L1 -> Single-L2`) & ERC-8569 Verifier

> **Unaudited research benchmark.** Do not use any contract, prover, or key material described here to authorize real funds.
>
> **STATEFUL SIGNATURE WARNING.** `leanXMSS` is a stateful Target-Sum XMSS signature scheme. Every epoch of a secret key is a one-time signing key: signing two distinct messages at the same `(public_key, epoch)` breaks unforgeability. Neither the recursive STARK proof nor the on-chain `ERC-8569` verifier can detect off-chain state rollback, VM snapshot restoration, or duplicate epoch reuse across separate actions. Without durable write-before-sign hardware or consensus state, `leanXMSS` is unsuitable for multi-device personal self-custody.
>
> **Not zero-knowledge.** All three STARK layers (`L0`, `L1`, `L2`) use unblinded polynomial traces and transparent Merkle openings. Signer indices, public keys, and signing epochs are transmitted in the wire prefix.

## 1. Architecture Overview

[`crates/lean-xmss-recursion`](../../crates/lean-xmss-recursion/) aggregates up to `C = 16` distinct-key `leanXMSS` (`H = 32`, `GoldilocksPoseidon2W12` profile from [`crates/lean-xmss-poseidon`](../../crates/lean-xmss-poseidon/)) approvals into a single outer `K320` STARK proof verified on-chain through the `ERC-8569` (`IQuorumVerifier`, selector `0xcf61b5e4`) interface in [`quorum/examples/lean-xmss-stark-l2/`](../examples/lean-xmss-stark-l2/).

The existing Keccak-transcript L0 crate ([`crates/lean-xmss-air`](../../crates/lean-xmss-air/)) remains unchanged. For recursive aggregation, `lean-xmss-recursion` switches the inner L0 commitment and Fiat-Shamir transcript to `Poseidon2W12` with quartic Goldilocks extension challenges (`Fp4 = Fp[w] / (w^4 - 7)`, `p = 2^64 - 2^32 + 1`) and folds `16` L0 proofs through a 16-slot `Poseidon2W12` L1 aggregator into a single-statement `K320` outer L2 proof:

| Layer | Crate / Contract | Commitments & Transcript | Rows (`N`) | Columns (`Main / Fixed / Aux`) | Constraints (`Max Deg`) | FRI (`Blowup / Queries / Arity / Final / Grind`) |
| --- | --- | --- | ---: | ---: | ---: | --- |
| `L0` (`1` sig) | `LeanXmssL0Air` | `Poseidon2W12` + `Fp4` | `256` (`2^8`) | `244 / 10 / 0` (`73` next) | `261` (`deg 7`) | `B = 64`, `Q = 48` (no dedup), `arity = 4`, `final = 16`, `grind = 0` |
| `L1` (`16` L0 slots) | `LeanXmssL1Air` | `Poseidon2W12` + `Fp4` | `131,072` (`16 × 8,192`) | `185 / 57 / 7` (`32` next) | `242` (`deg 8`) | `B = 64`, `Q = 48` (no dedup), `arity = 8` (`4` on last fold), `final = 64`, `grind = 0` |
| `L2` (`1` L1 slot) | `LeanXmssL2Air` / `LeanXmssL2Verifier.sol` | `K320` (`40 B` roots, `48 B` `K384` FS state) + `Fp4` | `16,384` (`1 × 16,384`) | `185 / 58 / 7` (`32` next) | `242` (`deg 8`) | `B = 512`, `Q = 25` (dedup), `arity = 8` (`3` folds), `final = 32`, `grind = 22` |

Because `L2` verifies the entire `L1` proof inside its single `16,384`-row slot as a private witness, the on-chain wire omits `L1` commitments and OOD openings altogether and requires only two runtime contracts plus the `ERC-8569` adapter:

* `LeanXmssL2AirEval.sol`: deterministic codegen output (`cargo run --release -p lean-xmss-recursion --example generate_c16`, verified via `--check`) evaluating all `242` `LeanXmssL2Air` OOD equations in a compact register VM with specialized Poseidon2-W12 S-box precomputation.
* `LeanXmssL2Verifier.sol`: zero-storage, zero-`CLZ`, zero-`MODEXP` verifier (`<= 24,576 B` EIP-170 runtime, bit-identical on Prague and Osaka) that codehash-pins `LeanXmssL2AirEval`, authenticates the 128-leaf Keccak-256 roster and count-mode policy, reconstructs all `240` public `Fp` words, replays the `K320` Fiat-Shamir transcript (including the `0x0f` quartic domain transition before the four `0x05` limb draws and `22`-bit PoW grinding), authenticates all `7` deduplicated `K320` multiproof trees, and verifies `Fp4` DEEP and 3-round radix-8 FRI.
* `LeanXmssStarkErc8569Adapter.sol`: `IQuorumVerifier` (`0xcf61b5e4`) and `IERC165` (`0x01ffc9a7`) adapter with `SELF` delegatecall protection, `EXTCODEHASH` pinning, rejection of empty code and all `0xef`-prefixed bytecode, `PROGRAM_ID` constructor probe, and revert-isolated `staticcall`.

## 2. Statement Binding & Canonical `actionDigest` Packing

`PROGRAM_ID` is pinned to `keccak256("glaux.quorum.leanxmss.l2.v1")` (`0xda5398efa6b7c1a00ec7712cabf5533d69d620739d6c6d6625abba62312228bb`).

1. **Policy (`uint256`).** Version-1 count-mode quorum word (`(0x01000710 << 224) | (k << 160) | (policyEpoch << 96)`), enforcing `version = 1`, `mode = 0` (count mode), `tree_depth = 7` (`128` leaves), `capacity = 16`, `1 <= k <= 16`, `policyEpoch != 0`, and all reserved bits zero.
2. **Roster (`128`-leaf Keccak-256 tree).** Each of the `k` wire prefix records (`285 B` each) carries `uint8 index || bytes56 pk || bytes32[7] siblings || uint32 xmssEpoch`. The verifier requires `rosterRoot != 0`, strictly ascending `index < 128` (preventing `index + 128` path aliasing), canonical big-endian Goldilocks words (`< p`) on all `7` public-key limbs (`root[0..4] || parameter[0..3]`), pairwise distinct `keccak256(pk)` across all `k` signers (so a key enrolled at two indices still counts once), and Merkle authentication of `keccak256(0x00 || pk)` (`57 B` leaf preimage, disjoint from `64 B` internal nodes) up to `rosterRoot`.
3. **Canonical message packing.** The verifier never accepts message field elements from the prover. Both Rust (`lean_xmss_poseidon::message_words`) and Solidity (`LeanXmssL2Verifier.messageWords`) injectively unpack the 32-byte `actionDigest` into `5` little-endian Goldilocks words (`4 × 56-bit + 1 × 32-bit`, all strictly below `2^56 < p`) and assemble the `15` public words of each slot directly from the authenticated record:
   `[pk.root[0..4], pk.parameter[0..3], messageWords(actionDigest)[0..5], Fp(xmssEpoch), Fp(0x02640020), Fp(1)]` (repeat-last padded from `k` to `16` slots for `240` total `Fp` words).
4. **Outer transcript binding.** `LeanXmssL2Air::public_inputs_hash()` returns `statementHash = keccak256(PROGRAM_ID || rosterRoot || actionDigest || bytes32(policy) || (index_0 || pk_0 || epoch_0) || ... || (index_{k-1} || pk_{k-1} || epoch_{k-1}))`, which is absorbed into `K320Transcript` immediately after the pinned L2 verifier-key prefix and before the `240` public `Fp` words.

## 3. Finite Classical Johnson Soundness Budget

Soundness is accounted in [`crates/lean-xmss-recursion/src/soundness.rs`](../../crates/lean-xmss-recursion/src/soundness.rs) via `stark_core::security::{SoundnessReport, soundness_bits_johnson}` (`m = 4` finite list-size BCIKS20 Thm 1.5 / ethSTARK v1.2 §§5.10.2, 6.2 over `Fp4`, `|Fp4| = p^4 ≈ 2^256`), including the cleared-denominator degrees, LogUp denominator poles, and public Horner accumulators across `L1` and `L2` (`LOOKUP_NUMERATOR = 8,258,016`):

| Component | Codeword Domain | Proven Finite Johnson Bits | Conjectured Bits (informational only) |
| --- | ---: | ---: | ---: |
| Single `L0` proof (`Q = 48`, `B = 64`, `grind = 0`) | `2^14` (`16,384`) | `135.84` bits | `197.01` bits |
| `16 × L0` weighted batch (`16 · e_L0`) | `16 × 2^14` | `131.84` bits | `193.01` bits |
| `L1` 16-slot aggregator (`Q = 48`, `B = 64`, `grind = 0`) | `2^23` (`8,388,608`) | `135.84` bits | `179.22` bits |
| `L2` outer `K320` wrapper (`Q = 25`, `B = 512`, `grind = 22`) | `2^23` (`8,388,608`) | `130.25` bits | `174.71` bits |
| LogUp memory/range + Horner lookup union (`8,258,016 / p^4`) | `L1 + L2` | `233.01` bits | `233.01` bits |
| **3-layer finite classical union bound (`16·e_L0 + e_L1 + e_L2 + e_lookup`)** | — | **`129.82` bits** | — |

Hash collision/second-preimage resistance (`Poseidon2-W12` `6`-word digest on `L0`/`L1`, `320`-bit truncated twin Keccak `K320` on `L2` Merkle commitments, `256`-bit Keccak-256 on `statementHash` and roster) and `leanXMSS` signature security are accounted separately from the IOP Johnson bound.

## 4. Wire Size vs `128 KiB` Mempool Gossip Limit & Measured Benchmarks

At `k = 16` signers, the `ERC-8569` `proof` payload comprises:

* Signer prefix: `16 × 285 B = 4,560 B` (`4.45 KiB`).
* `L2` `K320` header: `10,520 B` (`3 × 40 B` trace roots + `289 × 32 B` `Fp4` OOD + `3 × 40 B` FRI roots + `32 × 32 B` `Fp4` final polynomial + `8 B` PoW nonce).
* `7` deduplicated `K320` multiproof trees (`25` unique `23`-bit queries): `183,680 B` (`main` `1,480 B`/leaf, `fixed` `464 B`/leaf, `aux` `224 B`/leaf, `quotient` `224 B`/leaf, `3 × fri` `256 B`/leaf, plus shared `40 B` `K320` authentication paths).
* **Total wire proof (`C = 16`)**: **`198,760 B` (`194.10 KiB`)**, which **exceeds the `128 KiB` (`131,072 B`) standard single-transaction `rlpx` public mempool gossip cap** by `67,688 B` (`66.10 KiB`) while remaining within the Prague/Osaka `EIP-7825` `16,777,216` per-transaction gas cap (`14,081,224` worst-case standard transaction gas over `198,948 B` ABI calldata, leaving `2,695,992` gas / `16.07%` `EIP-7825` headroom). Public P2P broadcast without private/RPC submission would require a dedicated degree-packing / high-blowup outer compression pass (`Compact128`-style `L2`) in future work.

### Benchmark Summary (Darwin arm64, `Rust 1.100.1 --release`, Foundry Prague & Osaka `--isolate`)

| Metric | Value |
| --- | --- |
| Distinct `H = 32` window keys (`C = 16`) | `16` independent seeds (`keygen_window`, `4`-epoch active windows, `101.9` ms keygen + sign) |
| `ProverContext` setup (`L0 + L1 + L2` fixed commitments) | `18,942.2` ms (`737.81` MiB `ru_maxrss`; `L1` ALU `[7,078, 7,092]`, `L2` ALU `[11,274, 11,336]`) |
| `L0` prove (`16` signatures, `Poseidon2W12` + `Fp4`) | `18,811.8` ms total (`1,175.74` ms/sig, `277,864` B internal proof/sig) |
| `L1` prove (`131,072` rows, `Poseidon2W12` + `Fp4`) | `187,358.7` ms (`516,952` B internal proof) |
| `L2` prove (`16,384` rows, `K320` + `Fp4`, `22`-bit grind) | `33,206.7` ms (`11.46` ms native Rust wire verify) |
| Peak prover RSS (`/usr/bin/time -l` `ru_maxrss`) | `3,880.12` MiB (`4,068,605,952` B) |
| Committed `C = 16` wire fixture bytes | `198,760` B (`194.10` KiB; `4,560` B prefix + `194,200` B `K320` `L2`) |
| `LeanXmssL2AirEval` runtime size (Prague == Osaka) | `14,271` B (`<= 24,576 B`, `0 CLZ`, `0` storage) |
| `LeanXmssL2Verifier` runtime size (Prague == Osaka) | `18,476` B (`<= 24,576 B`, `0 CLZ`, `0` storage) |
| `LeanXmssStarkErc8569Adapter` runtime size (Prague == Osaka) | `1,690` B (`<= 24,576 B`, `0 CLZ`, `0` storage) |
| Direct `verifyQuorumProof` execution gas (Prague == Osaka `--isolate`) | `10,759,679` gas |
| `ERC-8569` `verifyQuorum` execution gas (Prague == Osaka `--isolate`) | `10,877,056` gas |
| Worst-case transaction gas (`198,948 B` ABI calldata, `EIP-7623` / `EIP-7825`) | `14,081,224` gas standard (`7,978,920` `EIP-7623` floor; `2,695,992` gas / `16.07%` Osaka `EIP-7825` headroom) |

## 5. Offline Reproduction Commands

Run from the repository root:

```bash
# 1. Emit LeanXmssL2AirEval.sol and generate the real distinct-key C=16 (H=32) L2 fixture
CARGO_NET_OFFLINE=true cargo run --release --offline -p lean-xmss-recursion --example generate_c16

# 2. Verify deterministic Solidity codegen parity (--check), Rust test suites, and clippy
CARGO_NET_OFFLINE=true cargo run --release --offline -p lean-xmss-recursion --example generate_c16 -- --check
CARGO_NET_OFFLINE=true cargo test --release --offline -p lean-xmss-poseidon -p lean-xmss-air -p lean-xmss-recursion
CARGO_NET_OFFLINE=true cargo clippy --offline -p lean-xmss-air -p lean-xmss-recursion --all-targets -- -D warnings

# 3. Run Foundry Prague & Osaka --isolate verification, negative tampering tests, and gas benchmark
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/lean-xmss-stark-l2 \
  forge test --offline --isolate -vv \
  --out quorum/target/lean-xmss-stark-l2-out \
  --cache-path quorum/target/lean-xmss-stark-l2-cache \
  --match-path quorum/examples/lean-xmss-stark-l2/LeanXmssL2Verifier.t.sol

FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/lean-xmss-stark-l2 \
  forge test --offline --isolate -vv \
  --out quorum/target/lean-xmss-stark-l2-out-osaka \
  --cache-path quorum/target/lean-xmss-stark-l2-cache-osaka \
  --match-path quorum/examples/lean-xmss-stark-l2/LeanXmssL2Verifier.t.sol

# 4. Verify Prague/Osaka runtime bytecode parity, EIP-170 size (<= 24,576 B), 0 CLZ, and formatting
python3 -B quorum/scripts/check_example_runtime.py lean-xmss-stark-l2
FOUNDRY_CONFIG=quorum/foundry.toml forge fmt --check quorum/examples/lean-xmss-stark-l2/
```
