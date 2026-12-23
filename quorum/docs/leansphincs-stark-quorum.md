# leanSPHINCS-160 (`SCHEME_ID = 0x02`) L0->L1a Quorum Bridge & Comparative Benchmark

**Unaudited research engineering note.** Do not use any contract, prover, or key material described here to authorize real funds. `leanSPHINCS-160` tracks the non-NIST Ethereum lean-consensus specification (`ethereum/lean-sphincs` `b8baf1b` / `d06a1ad1`, `40 B` public key, `6,772 B` signature) and is not FIPS 205.

This document specifies the `lean-sphincs-quorum` L0->L1a bridge (`lean-sphincs/crates/lean-sphincs-quorum`) connecting `lean-sphincs-air` and `lean-sphincs-recursion` to the `Zero-DKG Quorum` (`ERC-8569`) pipeline, and provides a side-by-side comparison of **Direct `leanSPHINCS-160` (`ERC-8569`)**, **STARK-aggregated `leanSPHINCS-160` (`SCHEME_ID = 0x02`)**, and **STARK-aggregated `SLH-DSA-SHA2-128s` (`SCHEME_ID = 0x01`)**.

**Scope.** The bridge checks the roster, membership paths and policy threshold natively in Rust. The leanSPHINCS L1a and L1b AIRs expose only the ordered `(pk, msg)` words and do not prove those checks. This tree has no leanSPHINCS L2 wrapper, `Fp4` recursion or EVM verifier. On-chain verification of a `0x02` quorum therefore needs further circuits, and its on-chain figures below are projections.

## 1. Roster Leaf Domain Separation & L0->L1a Public-Input Bridge

`lean-sphincs-quorum` preserves the `leanSPHINCS-160` signature verification algorithm byte-for-byte (`20 B pk.seed || 20 B pk.root`, `40 B` message, `6,772 B` signature, `DomainPad::Keccak256` `0x01` or `DomainPad::Shake256` `0x1F`) and binds enrolled 40-byte keys into a fixed-depth (`TREE_DEPTH = 7`, `128` leaves) sorted Poseidon2-W12 Merkle roster.

To make cross-scheme roster replay between `SLH-DSA-SHA2-128s` (`SCHEME_ID = 0x01`, `32 B` keys) and `leanSPHINCS-160` (`SCHEME_ID = 0x02`, `40 B` keys) require a Poseidon2-W12 collision, every sponge call places a dedicated `0x514c020*` domain tag in the capacity. All objects except internal nodes also absorb `SCHEME_ID = 0x02` explicitly:

| Object | `SLH-DSA` (`0x01`) tag & input | `leanSPHINCS-160` (`0x02`) tag & input |
| --- | --- | --- |
| Key ID (`Hash = [Fp; 6]`) | `0x514b0201`, `w32(pk_32b)` (6 limbs) | `0x514c0201`, `[0x02, w40(pk_40b)]` (8 limbs) |
| Occupied leaf | `0x514b0202`, `[id[0..6], weight]` (7 limbs) | `0x514c0202`, `[0x02, id[0..6], weight]` (8 limbs) |
| Internal node | `0x514b0203`, `[left[0..6], right[0..6]]` (12 limbs) | `0x514c0203`, `[left[0..6], right[0..6]]` (12 limbs) |
| Empty leaf | `0x514b0204`, `[]` (0 limbs) | `0x514c0204`, `[0x02]` (1 limb) |
| L0->L1a signer claim | — | `0x514c0205`, `[0x02, pad, roster_root[6], action_words[7], policy_words[6], signer_index, weight, w40(pk_40b)[7]]` |
| L1a 4-slot group summary | — | `0x514c0206`, `[0x02, pad, group_idx, count, weight, roster_root[6], action_words[7], policy_words[6], min_id[6], max_id[6], l1a_public_words[56]]` |

Key invariants enforced by `LeanRoster`, `SignerBinding`, and `QuorumBridgeVerifier`:

1. **Exact L0 public-input alignment:** `w40` packs a 40-byte array into six big-endian 48-bit Goldilocks limbs plus one big-endian 32-bit limb (all `< 2^48 < P`). Every `SignerBinding` binds `(roster_root, action_digest, policy_word, signer_index, pk_40b)` directly to the exact 14-word `[Fp; 14]` public input array consumed by `lean_sphincs_air::public_words(&pk, &msg)`, where `msg = "CALSHR01" || action_digest` for canonical ERC-8569 actions (matching `DirectLeanSphincsQuorumErc8569Verifier`) or an explicit 8-byte domain prefix for raw 40-byte messages.
2. **Cross-scheme rejection:** `PublicKey40::from_scheme_and_slice`, `key_id_checked`, and `QuorumApproval::from_scheme_and_raw` reject `scheme_id != 0x02` and any key length other than 40 bytes (explicitly rejecting 32-byte SLH-DSA keys).
3. **Distinct enrolled signers & strict ordering:** `LeanRoster` sorts occupied leaves by unsigned 48-byte big-endian `key_id`, rejects duplicate keys, zero weights, zero IDs, and the reserved public `DUMMY_PK_40` padding key. `QuorumBridgeVerifier` rejects duplicate signer indices, duplicate keys, unenrolled keys, aliased indices (`>= 128`), and policy threshold violations, then partitions active signers into `M in {4, 16, 32}` 4-slot L1a groups (`56` public words each) with strictly increasing `key_id` across both slots and groups, matching `lean_sphincs_recursion::BatchStatement::padded_words::<M>()`.
4. **Live L0 STARK claim binding:** `QuorumBridgeVerifier` accepts either raw `6,772 B` `leanSPHINCS-160` signatures (verified via `lean_sphincs_core::verify_with_pad`) or real `lean-sphincs-air` L0 STARK proofs (verified via `LeanSphincsL0Transcript::replay_profile`, enforcing first-try OOD/query draws for L1a recursion). L0 proofs must use the 84-query `Profile::Recursive`. The bridge rejects the 72-query `Profile::Initial`, whose four-layer union is below 96 bits and which L1a cannot fold.
5. **Certificates are not authorization:** `verify_certificate` rechecks structure and digests only. A `QuorumCertificate` carries no signatures or proofs, so verify untrusted approvals with `build_and_verify`.

## 2. Side-by-Side Comparison

Figures come from measurements and pinned code in this repository (`lean-sphincs/`, `quorum/examples/README.md`, `quorum/docs/fp4-wire.md`, `quorum/docs/soundness-128bit-under-128kib.md`, and `docs/evidence-v3.md`), except where marked as projections. In the `0x02` STARK column, the L0 timing and the `Fp3` L0, L1a and L1b geometry come from implemented code. Every `Fp4` entry and every wire, calldata and gas entry is a **projection** that reuses the `0x01` L2 profile. The `Fp3` soundness row uses the transparent recursion parameters for `0x02` and the blinded parameters for `0x01`.

All transaction gas figures assume worst-case all-nonzero calldata under Prague/Osaka (`EIP-7623`: `max(21,000 + 16 * calldata + execution, 21,000 + 40 * calldata)`), `128 KiB` (`131,072 B`) signed Type-2 RLP gossip limit, and `EIP-7825` (`16,777,216`) gas cap. Direct-verifier standard gas also includes `2,500` gas for cold access to the signature verifier.

| Metric | Direct `leanSPHINCS-160` (`ERC-8569`) | STARK-aggregated `leanSPHINCS-160` (`0x02`) | STARK-aggregated `SLH-DSA-SHA2-128s` (`0x01`) |
| --- | --- | --- | --- |
| Signature standard & `SCHEME_ID` | Non-NIST EF `b8baf1b` (`0x02`) | Non-NIST EF `b8baf1b` (`0x02`) | NIST FIPS 205 SHA2-128s (`0x01`) |
| Public key size | `40 B` (`20 B seed \|\| 20 B root`) | `40 B` (`7` canonical `Fp` limbs) | `32 B` (`6` canonical `Fp` limbs) |
| Signed message size | `40 B` (`"CALSHR01" \|\| actionDigest`) | `40 B` (`7` canonical `Fp` limbs) | `32 B` (`6` canonical `Fp` limbs) |
| Signature size | `6,772 B` on-chain (`7,037 B` / record) | `6,772 B` witness only (off-chain) | `7,856 B` witness only (off-chain) |
| Roster commitment | 128-leaf Keccak-256 tree (`32 B` root) | 128-leaf Poseidon2-W12 (`48 B` root, `0x514c020*`) | 128-leaf Poseidon2-W12 (`48 B` root, `0x514b020*`) |
| Policy modes & signer privacy | Count mode only (`k <= 12`), public signers | Count & weighted (`C in {16, 64, 128}`), checked natively by the bridge, no blinded L2 yet | Count & weighted (`C in {16, 64, 128}`), blinded L2 live |
| L0 AIR rows | N/A (920 Keccak-f perms / sig on-chain) | `32,768` (`2^15`: 22,080 round + 2,145 sem + 8,543 pad) | `262,144` (`2^18`: 4,096 SHA-256 slots x 64 rounds) |
| L0 AIR width (main / fixed / aux) | N/A | `3,618` / `90` / `9` (`118.55M` main trace cells) | `216` / `66` / `12` (`56.62M` main trace cells) |
| L0 constraints / OOD / public words | N/A | `5,729` constraints / `5,362` OOD / `14` public | `282` constraints / `400` OOD / `12` public |
| L1a rows (`4` L0 slots) | N/A | `524,288` (`4 x 131,072`, `247` constraints) | `65,536` `Fp3` / `131,072` `Fp4` (`310` constraints) |
| L1b rows (`C = 16 / 64 / 128`) | N/A | `Fp3`: `32k / 131k / 262k`; `Fp4`: `65k / 262k / 524k` | `Fp3`: `32k / 131k / 262k`; `Fp4`: `65k / 262k / 524k` |
| L2 wrap rows & slots/query (`<= 256`) | N/A | `32,768` (`Fp3`: `198/226/234`; `Fp4`: `215/244/253` projected from `0x01`) | `32,768` (`Fp3`: `206/235/243`; `Fp4`: `215/244/253`) |
| 4-layer Johnson soundness (`Fp3`) | N/A (160-bit hash sig security) | `101.81 / 101.60 / 101.37` bits (`C16/C64/C128`) | `101.58 / 101.39 / 101.17` bits (`C16/C64/C128`) |
| 4-layer Johnson soundness (`Fp4`) | N/A | `162.39 / 161.93 / 161.47` bits (`C16/C64/C128`, projected) | `162.12 / 161.63 / 161.16` bits (`C16/C64/C128`) |
| Off-chain L0 prover cost (arm64 CPU) | `0` (signature only) | `161.88 s` / sig (`3,173,576 B` 84-query L0, `137.85 ms` bridge verify) | `115-164 s` / sig (`514,136 B` L0, `64-76 s` L1a, `33-46 s` L2, transparent v3 batch pipeline) |
| On-chain wire / calldata (`Fp3`) | `7,236 B` (`k=1`) to `63,556 B` (`k=9`) | Projected: `103,993 B` wire / `104,388 B` execute (`104,504 B` RLP) | `103,993 B` wire / `104,388 B` execute (`104,504 B` RLP) |
| On-chain wire / calldata (`Fp4` K384) | N/A | Projected: `180,305 B` tight wire / `180,708 B` execute (`180,824 B` RLP) | `180,305 B` tight wire / `180,708 B` execute (`180,824 B` RLP) |
| Execution gas (Prague & Osaka) | `103,361` (`k=1`), `204,431` (`k=2`), `407,383` (`k=4`), `920,029` (`k=9`) | Projected: `3,110,749` verify / `3,224,648` execute (`Fp3`, from `0x01`) | `3,110,749` verify / `3,224,648` execute (`Fp3` measured) |
| Worst-case tx gas (EIP-7623) | `310,440` (`k=1`), `592,040` (`k=2`), `1,155,240` (`k=4`), `2,563,240` (`k=9`) | Projected: `4,915,856` (`Fp3` execute) / `>= 7,249,320` (`Fp4` floor) | `4,915,856` (`Fp3` execute) / `>= 7,249,320` (`Fp4` floor) |
| Break-even `t*` vs direct scheme | Baseline (`MAX_THRESHOLD = 12`) | Projected `Fp3`: **`t*_cd = 15`**, **`t*_gas = 18`** (`17` verify-only); `Fp4`: **`26`** | `Fp3`: **`t*_cd = 14`**, **`t*_gas = 5`** vs raw SLH-DSA signatures (no keys, paths or ABI). With the full ABI of the direct contract, `t*_cd = 13` |
| Direct limit failures (unbounded `k`) | `k = 13` (contract cap), `k = 19` (`128 KiB`), `k = 60` (`EIP-7825`) | Projected `<= 128 KiB` (`Fp3`) through `C = 128` | Direct contract caps `k` at 4. Raw SLH-DSA signatures fail `128 KiB` at `k = 17`, `EIP-7825` at `k = 18` |

> **Architecture note on prover cost:** Although `LeanSphincsAir` uses **8x fewer rows** than `SlhAir` (`32,768` vs `262,144`), bit-unpacked Keccak-f[1600] requires **16.75x more main columns** (`3,618` vs `216`), **20.3x more constraints** (`5,729` vs `282`), and **13.4x more OOD openings** (`5,362` vs `400`). That yields `2.09x` more L0 trace cells (`118.55M` vs `56.62M`) and an **8x larger L1a trace** (`524,288` vs `65,536` rows) to verify the wider L0 openings. Thus `SLH-DSA-SHA2-128s` (`0x01`) remains cheaper to prove off-chain and carries NIST FIPS 205 standardization, while a completed `leanSPHINCS-160` (`0x02`) STARK pipeline would let a 40-byte lean-consensus key roster scale past `k = 12` (contract cap) and `k = 19` (`128 KiB` gossip limit) up to `C = 128`.

## 3. Break-Even `t*` on Prague/Osaka and Projected `EIP-8563` (`KECCAKF1600`)

### Prague & Osaka (`EIP-7623` calldata floor dominance)

Each `DirectLeanSphincsQuorumErc8569Verifier` record carries `7,037 B` (`1 B` index + `40 B` public key + `224 B` 7-sibling Keccak Merkle path + `6,772 B` signature), yielding full ABI calldata `164 + 32 * ceil((32 + 7,037 * k) / 32)` bytes. Measured Prague/Osaka execution gas is `~102,084` gas per additional signer (`~91,330` gas inside `LeanSphincs160Verifier.verify` plus wrapper Merkle/ABI overhead).

Because `~102k` execution gas per `7,037 B` record is strictly below `24 gas/byte` (`24 * 7,037 = 168,888`), **the `EIP-7623` calldata floor (`21,000 + 40 * calldata`) binds at every signer count `k >= 1`**:

| Signers `k` | Direct calldata (B) | Direct RLP tx (B) | Direct exec gas | Standard tx gas | EIP-7623 floor (binds) | Projected STARK `Fp3` total gas | Cheaper on-chain |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 7,236 | 7,350 | 103,361 | 242,637 | **310,440** | 4,915,856 | Direct |
| 4 | 28,356 | 28,470 | 407,383 | 884,579 | **1,155,240** | 4,915,856 | Direct |
| 9 | 63,556 | 63,670 | 920,029 | 1,960,425 | **2,563,240** | 4,915,856 | Direct |
| 12 (cap) | 84,644 | 84,760 | ~1,226,208 | ~2,604,012 | **3,406,760** | 4,915,856 | Direct (public, unweighted) |
| 15 (`t*_cd`) | 105,764 | 105,880 | ~1,532,460 | ~3,248,184 | **4,251,560** | 4,915,856 | Direct gas / STARK calldata |
| 18 (`t*_gas`) | 126,884 | 127,000 | ~1,838,712 | ~3,892,356 | **5,096,360** | **4,915,856** | **STARK `Fp3`** |
| 19 (>128 KiB) | 133,924 | 134,040 | ~1,940,796 | ~4,107,080 | **5,377,960** | **4,915,856** | **STARK `Fp3` (only valid <=128 KiB)** |
| 26 (`Fp4 t*`) | 183,172 | 183,288 | ~2,655,384 | ~5,609,636 | **7,347,880** | >= 7,249,320 (`Fp4` floor) | **STARK `Fp3` & `Fp4` floor** |
| 60 (>EIP-7825) | 422,436 | 422,552 | ~6,126,240 | ~12,908,716 | **16,918,440** (fails cap) | **4,915,856** | **STARK only** |

### Projected `EIP-8563` (`KECCAKF1600` opcode) impact

`EIP-8563` proposes exposing raw `Keccak-f[1600]` as an EVM opcode. Because each `leanSPHINCS-160` signature executes `920` `Keccak-f[1600]` permutations (`928` including the 8 wrapper Merkle hashes), a cheap native opcode could reduce direct execution gas. This repository has no `EIP-8563` price, so the prices here are hypothetical. Those hashes cost a modeled `39,876` gas per signer through `KECCAK256` today, or about `43 gas/perm`. Holding all other execution fixed, `k = 9` drops from `920,029` to `644,665` gas at `10 gas/perm` and `728,185` at `20 gas/perm`. At `43 gas/perm` or more, the opcode saves nothing.

However, **for `DirectLeanSphincsQuorumErc8569Verifier`, worst-case transaction gas under `EIP-7623` does not change by a single gas unit** at any opcode price (for example, `k = 9` stays pinned at `2,563,240` gas): calldata floor (`40 gas/B` over `7,037 B/record`) already dominates execution gas on Prague and Osaka. On the STARK L2 verifier side (`Fp3`), worst-case Merkle authentication runs `3,370` `Keccak-f[1600]` permutations (`174,024` `KECCAK256` gas, break-even `G* ≈ 51.6 gas/perm`, per `soundness-128bit-under-128kib.md`). At `20 gas/perm`, `EIP-8563` saves `~106,624` gas on STARK L2 verification (`~2.2%` of `4,915,856` total tx gas). The resulting `4,809,232` gas is just below the direct cost at `k = 17` (`4,814,760`), so **`t*_gas` falls from `18` to `17`**. In this model the shift holds up to `21 gas/perm`. Verify-only stays at `17`.

## 4. Live EF Vector Measurement & Offline Reproduction

Live end-to-end verification in `lean-sphincs-quorum` enrolls four real EF `PR #90` (`b8baf1b`) 40-byte public keys (`key0_0`, `key1_2`, `top_leaf_fffff`, `top_leaf_80000`) into a `SCHEME_ID = 0x02` `LeanRoster`, generates a real 84-query `Profile::Recursive` L0 STARK proof on `key0_0.bin`, verifies the proof through `QuorumBridgeVerifier` (`LeanSphincsL0Transcript::replay_profile`), and checks exact 14-word L0 and 56-word L1a public-input binding.

Observed release run on arm64 macOS (Rust 1.100.1, `--offline`):

| Metric (`key0_0.bin`, `Profile::Recursive`, `84` queries) | Measured value |
| --- | ---: |
| L0 recursive prove (`L0Statement::prove_recursive`) | `161.879 s` |
| L0->L1a quorum bridge verify (`QuorumBridgeVerifier::build_and_verify`) | `137.850 ms` |
| L0 recursive proof size (`Proof::to_bytes().len()`) | `3,173,576 B` (`3.03 MiB`) |
| `Fp4` 4-layer Johnson union (`C16 / C64 / C128`) | `162.392623 / 161.925062 / 161.471803 bits` |

Reproduce all checks and measurements offline from the repository root:

```sh
cargo fmt --manifest-path lean-sphincs/Cargo.toml --all -- --check
cargo clippy --manifest-path lean-sphincs/Cargo.toml --all-targets --offline -- -D warnings
cargo test --manifest-path lean-sphincs/Cargo.toml --release --offline -- --nocapture
```
