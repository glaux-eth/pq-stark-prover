# Unified 5-Scheme Post-Quantum Signature Comparison (`v0.7.0`)

> **Status & Scope.** Unaudited research engineering benchmark. Do not use any contract, prover, or signer described here to protect real funds.
> **`Calendar-SHRINCS` is EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK**: its fast path (`0x01`) consumes one-time WOTS+C leaves and requires durable write-before-sign storage, exclusive per-replica ownership, monotonic time, and crash/restore epoch quarantine; its fallback path (`0x02`) drops back to stateless `leanSPHINCS-160`.
> STARK AIRs are implemented for `SLH-DSA-SHA2-128s` (`SlhAir` + recursive L1a/L1b/L2 + Mainnet batch submission in block `26640928`), `leanSPHINCS-160` [L0 through C16 L2](../quorum/docs/leansphincs-stark-l2.md) (`LeanSphincsAir`), and, at L0 only, [`Falcon-512`](falcon-512-l0-air.md) and [`ML-DSA-65`](ml-dsa-65-l0-air.md) (**MEASURED**, no recursion or EVM verifier). The `Calendar-SHRINCS` L0 AIR is **Projected (unimplemented)**.
> All gas crossovers are **models** holding the measured blinded C=16 `Fp3` `SLH-DSA` controller transaction (`4,915,856` gas / `104,388 B`) fixed as a common yardstick. Quartic verifiers for the SLH quorum now exist too: [single-statement L2](../quorum/docs/single-statement-l2.md) (`8.35M–8.38M` gas per direct transaction) and [`Fp4Compact128`](../quorum/docs/wire-pack-l2-compact128.md) (`16.17M`). Those are direct verifier calls, not controller executions, and the crossovers below do not use them.
> **Imported figures.** The `Falcon-512` direct EVM verification gas, the `Calendar-SHRINCS` `validateUserOp` gas and the `996 B` EntryPoint framing constant come from companion suites that are **not checked into this repository**. They are marked *(imported)* where they enter the cost model and cannot be reproduced from this tree.

This document places all five post-quantum signature families evaluated in `v0.7.0` on identical measurement axes:

1. **`SLH-DSA-SHA2-128s`** — NIST FIPS 205 stateless hash-based baseline ([evidence](evidence-v3.md))
2. **`leanSPHINCS-160`** — Ethereum lean-consensus non-NIST Keccak stateless hash-based draft ([quorum bridge](../quorum/docs/leansphincs-stark-quorum.md))
3. **`ML-DSA-65`** — NIST FIPS 204 Category 3 module-lattice standard ([benchmark](ml-dsa-65-benchmark.md))
4. **`Falcon-512`** — Round-3 padded / draft FIPS 206 (`FN-DSA-512`) Category 1 NTRU lattice ([benchmark](falcon-512-benchmark.md))
5. **`Calendar-SHRINCS`** — **EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK** hybrid (`0x01` stateful XMSS+calendar fast path / `0x02` stateless `leanSPHINCS-160` fallback; [instrumented crate](../crates/calendar-shrincs-bench))

## 1. Unified 5-Scheme Comparison Table

Rust verification timings use optimized Rust `1.100.1` on Darwin arm64 (`10` warmups + `11` batches of `100` calls with `black_box`, reporting the median of batch averages). Direct single-user EVM gas uses Prague/Osaka `EIP-7623` worst-case all-nonzero calldata (`G(t) = 21,000 + t * max(16B + E, 40B)`) with packed `pk + sig` bytes `B` unless noted. Break-even `t*` is the smallest integer `t` where direct verification strictly exceeds the blinded C=16 `Zero-DKG Quorum` controller transaction (`4,915,856` gas / `104,388 B`).

| Scheme | Standard / Status | Security Assumption | PubKey (B) | Sig (B) | Measured Rust Verify (µs) | Exact Hash / NTT Ops | L0 STARK Rows *(Measured vs Projected)* | Direct Single-User EVM Gas *(Prague / Osaka)* | STARK Break-Even `t*` *(gas / calldata, `pk+sig`)* | Hardware-Wallet / Mobile Ergonomics | Best Use Case |
| --- | --- | --- | ---: | ---: | ---: | --- | --- | --- | --- | --- | --- |
| **`SLH-DSA-SHA2-128s`** | NIST FIPS 205 (standardized, stateless); **live L2 STARK on Mainnet** | Hash-only (SHA-256, Cat. 1 / 128-bit) | 32 | 7,856 *(7,888 packed)* | `688.665` *(range `686.1–701.7`)* | `2,124` SHA-256 blocks; `0` Keccak-f; `0` NTT | **`262,144`** *(MEASURED, implemented `SlhAir`, `66.06M` witness words)* | `856,821` verify exec / **`1,004,029`** 1-tx gas *(exec dominates)* | **`t*_gas = 5`** / **`t*_cd = 14`** *(`13` full direct ABI)* | Stateless, zero state-sync risk, small `32 B` key; slow signing (about two million hash calls, not timed here) & large `7.86 KiB` sig | **Sovereign cold recovery, NIST-mandated quorums, and STARK-aggregated batches (`38.3k` gas/sig at `N=128`)** |
| **`leanSPHINCS-160`** | Non-NIST EF draft (`b8baf1b` / `d06a1ad1`, stateless); L0–L2 and ERC-8569 implemented | Hash-only (Keccak-256, 160-bit) | 40 | 6,772 *(6,812 packed)* | `789.996` *(`lean-sphincs-core`)* | `920` Keccak-f[1600] (`900` calls); `0` SHA-256; `0` NTT | **`32,768`** *(MEASURED, implemented `LeanSphincsAir`, `119.44M` witness words)* | `91,330` verify exec / **`293,480`** 1-tx gas *(EIP-7623 floor binds; `310,440` full ABI)* | No measured crossover for the [scheme 2 C16 proof](../quorum/docs/leansphincs-stark-l2.md) | Stateless within a [budget of `130,687` signatures per key](../crates/balanced-fors/README.md#capacity) (standard profile), Keccak-only verifier, `40 B` key; large `6.77 KiB` sig approaches FOCIL `8 KiB` cap | **Direct EVM verification without STARKs for small-to-medium quorums (`k <= 12–17`) and stateless EVM accounts** |
| **`ML-DSA-65`** | NIST FIPS 204 (standardized, stateless); L0 AIR implemented, no EVM verifier here | Module lattices (`MLWE` + `SelfTargetMSIS`, Cat. 3) | 1,952 | 3,309 *(5,261 packed)* | `120.300` *(range `118.6–191.7`)* | `174` Keccak-f[1600] (`150` SHAKE128 + `24` SHAKE256); `12` fwd + `6` inv NTT (`18,432` butterflies, `29,184` mod-q products) | **`1,024`** *(MEASURED, implemented [`ml-dsa-65-air`](ml-dsa-65-l0-air.md), `4.92M` witness words)* | **Unmeasured** *(floor lower bound `231,440`; `355,176` at `E=250k`; `1,105,176` at `E=1M`)* | **`t*_gas <= 24`** *(floor; `15` at `250k`; `5` at `1M`)* / **`t*_cd = 20`** *(`32` sig-only)* | Fast integer-only signing/verify, no floating point; bulky `1,952 B` pubkey stresses hardware-wallet screens, QR codes, and roster DA | **Institutional FIPS-204 compliance, fast software/mobile signing when large public keys are acceptable** |
| **`Falcon-512`** | Round-3 padded / draft FIPS 206 (`FN-DSA-512`, stateless; BUFF delta pending); L0 AIR implemented, no EVM verifier here | NTRU lattices (Cat. 1 / 128-bit) | 897 *(1,024 NTT)* | 666 *(1,563 packed)* | `15.697` *(fixed input)* / `18.605` *(16-KAT median)* | `8–9` Keccak-f[1600] (SHAKE256); `2` fwd + `1` inv NTT (`6,912` butterflies, `7,936` mod-12289 products) | **`512`** *(MEASURED, implemented [`falcon-512-air`](falcon-512-l0-air.md), `1.56M` witness words)* | SHAKE256: `1,282k–1,366k` verify / **`1,411,701`** 1-tx *(Keccak variant: `569k` / `615,275`; verify gas imported)* | **`t*_gas = 4`** *(SHAKE; `9` Keccak)* / **`t*_cd = 67`** *(`157` sig-only)* | Tiny `666 B` sig & fast verify; **hardest signer**: 64-bit IEEE-754 floating-point Gaussian sampler + side-channel sensitivity on hardware wallets | **Bandwidth-constrained / DA-dominated rollups & future STARK aggregation once FIPS 206 finalizes and hardened signers mature** |
| **`Calendar-SHRINCS` Fast (`0x01`)** *(EXPERIMENTAL)* | **EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK** *(unaudited)* | Hash-only (Keccak-256, 160-bit) + **stateful one-time WOTS+C leaf discipline** | 40 | **2,261** *(2,301 packed; `3,268` v0.7 bundle)* | **`202.645`** *(range `201.9–217.1`, zero-alloc Keccak)* | **`498`** Keccak-f[1600] (`486` Keccak-256 calls, `0` SHAKE256); `0` SHA-256; `0` NTT | **`16,384`** *(PROJECTED, unimplemented AIR, `13,268` active, `59.72M` witness words; see hybrid caveat)* | **`84,926`** steady `validateUserOp` *(imported; warm `63,326`)*; 1-tx `142,742` packed *(`113,040` calldata floor)* | **`t*_gas = 41`** *(steady; `54` floor)* / **`t*_cd = 46`** *(`47` sig-only)* | Smallest hash-only sig (`39.9%` of FOCIL `8 KiB` cap) & fast mobile verify; **requires durable write-before-sign storage, exclusive replica lock, monotonic clock & crash quarantine** | **Experimental opt-in daily hot spending classes on single-device phones where write-before-sign state is acceptable** |
| **`Calendar-SHRINCS` Fallback (`0x02`)** *(EXPERIMENTAL)* | **EXPERIMENTAL / PROTOTYPE / NON-NIST** *(stateless `leanSPHINCS-160` fallback under same `R_master`)* | Hash-only (Keccak-256, 160-bit, stateless) | 40 *(embeds `40 B` fb pk)* | **6,834** *(6,874 packed; `7,844` v0.7 bundle)* | **`376.067`** *(range `372.9–437.6`, zero-alloc Keccak)* | **`922`** Keccak-f[1600] (`902` Keccak-256 calls, `0` SHAKE256); `0` SHA-256; `0` NTT | **`32,768`** *(PROJECTED, unimplemented AIR, `24,275` active, `119.44M` witness words)* | **`119,898`** steady `validateUserOp` *(imported)*; 1-tx `295,960` packed *(floor binds)* | **`t*_gas = 18`** / **`t*_cd = 16`** *(matches `leanSPHINCS-160`)* | Safe stateless recovery during epoch quarantine, clock uncertainty, or calendar exhaustion, within the same `130,687`-signature budget (`97.1%` of FOCIL `8 KiB` cap with this repository's `114 B` Type-2 envelope) | **Automatic stateless safety net for `Calendar-SHRINCS` when fast-path state is quarantined or exhausted** |

> **Note on Rust timing comparability:** `crates/calendar-shrincs-bench` runs at `~0.41 µs/permutation` (`202.645 µs` for `498` perms on fast path; `376.067 µs` for `922` perms on fallback path — time ratio `0.539`, close to `498 / 922 = 0.540`). The checked-in `lean-sphincs-core` crate runs at `~0.86 µs/permutation` (`789.996 µs` for `920` perms). Both verifiers are allocation-free, so the gap reflects different Keccak and trace-hook code, not a cheaper scheme. For implementation-independent comparison between Keccak hash-based schemes, compare the **exact Keccak-f[1600] permutation count** (`498` vs `920` vs `922`) rather than raw wall-clock microseconds alone.

## 2. Instrumented `Calendar-SHRINCS` Verification Breakdown

Measured directly by `verify_envelope_counted` in [`crates/calendar-shrincs-bench`](../crates/calendar-shrincs-bench/src/lib.rs) (zero external dependencies, `#![forbid(unsafe_code)]`). Its tests pin a deterministic `leanSPHINCS-160` key and signature fingerprint for the `ethereum/lean-sphincs@b8baf1b` standard profile. The upstream EVM fixtures themselves are checked by [`lean-sphincs-core`](../lean-sphincs/crates/lean-sphincs-core/tests/vectors/README.md). The companion `CalendarShrincsVerifier.sol` is not in this tree.

| Phase | Fast Path (`0x01`, `2,261 B` sig) | Fallback Path (`0x02`, `6,834 B` sig) | Input Width / Notes |
| --- | ---: | ---: | --- |
| Master commitment & key hash | `1` perm (`1` call) | `2` perms (`2` calls) | Fast: `master_commitment(60 B)`; Fallback: `hash(fallback_pk)(40 B)` + `master_commitment(60 B)` |
| Bottom WOTS+C (digits + 225 chains + pk compress) | `233` perms (`227` calls) | `0` | `1` (`78 B`) + `225` (`62 B`) + `7` (`842 B`, 7 × 136 B blocks) |
| Bottom Merkle climb (height 10) | `10` perms (`10` calls) | `0` | `10 × 82 B` parent hashes |
| Top WOTS+C (digits + 225 chains + pk compress) | `233` perms (`227` calls) | `0` | `1` (`66 B`) + `225` (`62 B`) + `7` (`842 B`) |
| Top Merkle climb (height 5) | `5` perms (`5` calls) | `0` | `5 × 82 B` parent hashes |
| Calendar Merkle climb (height 16) | `16` perms (`16` calls) | `0` | `16 × 82 B` parent hashes (`8,192` epochs × `8` replicas) |
| `leanSPHINCS-160` `H_msg` | `0` | `1` perm (`1` call) | `120 B` (`r \|\| pk \|\| FRAME \|\| "CALSHR01" \|\| digest`) |
| `leanSPHINCS-160` FORS (17 trees × height 10) | `0` | `187` perms (`187` calls) | `17 × (1 leaf + 10 parents)` |
| `leanSPHINCS-160` `FORS_ROOTS` | `0` | `3` perms (`1` call) | `382 B` (`3 × 136 B` blocks) |
| `leanSPHINCS-160` 3-layer hypertree WOTS+C | `0` | `699` perms (`681` calls) | `3 × 233` perms (`3 × 227` calls) |
| `leanSPHINCS-160` hypertree Merkle climbs | `0` | `30` perms (`30` calls) | Heights `5 + 5 + 20 = 30` parents |
| **Total Keccak-256 calls / Keccak-f[1600] perms** | **`486` calls / `498` perms** | **`902` calls / `922` perms** | **`0` SHAKE256 perms during verify** (SHAKE256 is keygen/sign-only) |
| **Measured Rust verify median (arm64)** | **`202.645 µs`** (`201.9–217.1 µs`) | **`376.067 µs`** (`372.9–437.6 µs`) | `10` warmups + `11 × 100` calls (`black_box`) |
| **EntryPoint v0.7 ERC-20 `handleOps` calldata** | **`3,268 B`** (`39.9%` FOCIL cap) | **`7,844 B`** (`95.8%` raw / `97.1%` RLP) | `996 + ceil_32(sig_len)`, `996` imported. Fast is `58.0%` smaller than a raw `6,772 B` `leanSPHINCS-160` signature in the same layout (`7,780 B`). RLP adds `114 B` |

## 3. Goldilocks L0 STARK Trace Geometry (Measured vs Projected)

Witness words count `rows × (main + 3 × auxiliary)` (cubic extension `Fp3` limbs per auxiliary column, excluding preprocessed fixed columns). Dense constraint slots count `rows × constraints`. Both are base-domain proxies that omit FRI blowup, constraint degree, commitment hashing, grinding, and recursive L1a/L1b/L2 overhead.

| Scheme | AIR Status | L0 Rows | Active Rows | Main / Fixed / Aux | Constraints | Witness Words | Dense Constraint Slots | Measured Off-Chain Prover / On-Chain Status |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **`SLH-DSA-SHA2-128s`** | **Implemented** (`SlhAir`) | `262,144` (`2^18`) | `135,936` *(`2,124` measured blocks × 64; capacity `4,096` slots × 64)* | `216 / 66 / 12` | `282` | `66,060,288` | `73,924,608` | **Measured**: `115–164 s` L0 arm64; live Mainnet L2 (`3,097,972` verify / `4,899,342` tx gas for `N=128`) |
| **`leanSPHINCS-160`** | **Implemented** (`LeanSphincsAir`) | `32,768` (`2^15`) | `24,225` *(`22,080` round + `2,145` sem)* | `3,618 / 90 / 9` | `5,729` | `119,439,360` | `187,727,872` | L0 took `177.39587325 s` on arm64 (84 queries, 3,173,576 B). L1a uses `524,288` rows. [C16 L2](../quorum/docs/leansphincs-stark-l2.md) with one active signer, 138,483 B wire and 10,042,734 gas via ERC-8569 |
| **`ML-DSA-65`** | **Implemented** L0 ([`ml-dsa-65-air`](ml-dsa-65-l0-air.md)) | `1,024` (`2^10`) | `666` *(last reset at row `665`)* | `4,761 / 272 / 15` | `6,814` | `4,921,344` | `6,977,536` | **Measured L0**: `25.131 s` prove / `64.91 ms` verify median arm64 (excluding setup), `5,394,464 B` proof; no recursion or EVM verifier |
| **`Falcon-512`** | **Implemented** L0 ([`falcon-512-air`](falcon-512-l0-air.md)) | `512` (`2^9`) | not reported *(`408` Keccak round transitions)* | `3,046 / 25 / 0` | `3,085` | `1,559,552` | `1,579,520` | **Measured L0**: `5.357 s` prove / `184.87 ms` verify median arm64, `2,914,680 B` proof; no recursion or EVM verifier |
| **`Calendar-SHRINCS` Fast (`0x01`)** *(EXPERIMENTAL)* | **Projected** *(unimplemented)* | `16,384` (`2^14`) | `13,268` *(`11,952` round + `1,316` sem)* | `3,618 / 90 / 9` | `5,729` | `59,719,680` | `93,863,936` | Unmeasured (projection reusing `LeanSphincsAir` width: `0.50×` `leanSPHINCS-160` rows & witness words, `0.90×` SLH witness words) |
| **`Calendar-SHRINCS` Fallback (`0x02`)** *(EXPERIMENTAL)* | **Projected** *(unimplemented)* | `32,768` (`2^15`) | `24,275` *(`22,128` round + `2,147` sem)* | `3,618 / 90 / 9` | `5,729` | `119,439,360` | `187,727,872` | Unmeasured (projection reusing `LeanSphincsAir` width; identical `2^15` height to `leanSPHINCS-160`) |

**Hybrid STARK caveat for `Calendar-SHRINCS`:** Because any signer in an epoch may need to drop from fast path (`0x01`) to stateless fallback (`0x02`) after a reboot or quarantine, a STARK aggregation pipeline supporting `Calendar-SHRINCS` faces an architectural trade-off:
- A **single unified L0 AIR** handling both modes must allocate the worst-case `32,768` (`2^15`) row height even for fast signatures (forfeiting the `2×` row reduction).
- A **two-VK L0 dispatch** at L1a (`16,384`-row fast L0 + `32,768`-row fallback L0) preserves the `2×` fast-path L0 saving at the cost of dual L0 verifying-key routing in L1a.
- Even more importantly, `Calendar-SHRINCS`'s direct on-chain cost is already so low (`113,040–142,742` gas per packed one-approval transaction / `2,261 B` sig) that STARK aggregation does not break even on gas until `t* = 41–54` approvals (`46` on calldata), well past typical personal or multisig thresholds.

## 4. Direct Prague/Osaka EVM Gas (`EIP-7623`) & STARK Break-Even (`t*`)

Under `EIP-7623` with all-nonzero calldata, `t` direct approvals of size `B` bytes and execution `E` gas cost `G(t) = 21,000 + t * max(16B + E, 40B)`. Whenever `E <= 24B`, the `40 gas/byte` calldata floor binds and execution optimizations (such as `EIP-8563` `KECCAKF1600`) cannot lower worst-case transaction gas.

| Direct Regime (`pk + sig`) | `B` (bytes) | `E` (verify gas) | `16B + E` vs `40B` | Floor Binds? | 1-Approval Tx Gas | Gas `t*` vs `4,915,856` | Calldata `t*` vs `104,388 B` |
| --- | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| `SLH-DSA-SHA2-128s` | 7,888 | 856,821 *(measured)* | `983,029` vs `315,520` | No | 1,004,029 | **5** | **14** |
| `leanSPHINCS-160` | 6,812 | 91,330 *(measured)* | `200,322` vs `272,480` | **Yes** | 293,480 | [C16 measured separately](../quorum/docs/leansphincs-stark-l2.md) | No measured crossover |
| `ML-DSA-65` *(floor lower bound)* | 5,261 | 0 *(assumed floor)* | `84,176` vs `210,440` | **Yes** | 231,440 | **24** *(upper bound)* | **20** |
| `ML-DSA-65` *(illustrative `E=250k`)* | 5,261 | 250,000 *(scenario)* | `334,176` vs `210,440` | No | 355,176 | **15** | **20** |
| `ML-DSA-65` *(illustrative `E=1.0M`)* | 5,261 | 1,000,000 *(scenario)* | `1,084,176` vs `210,440` | No | 1,105,176 | **5** | **20** |
| `Falcon-512` *(Round-3 SHAKE max)* | 1,563 | 1,365,693 *(imported)* | `1,390,701` vs `62,520` | No | 1,411,701 | **4** | **67** |
| `Falcon-512` *(Keccak variant max)* | 1,563 | 569,267 *(imported)* | `594,275` vs `62,520` | No | 615,275 | **9** | **67** |
| **`Calendar-SHRINCS` Fast (`0x01`, steady)** | **2,301** | **84,926** *(imported `validateUserOp`)* | `121,742` vs `92,040` | No | **142,742** | **41** | **46** |
| **`Calendar-SHRINCS` Fast (`0x01`, pure-verify floor)** | **2,301** | **49,437** *(unmeasured estimate, `91,330 × 498/920`)* | `86,253` vs `92,040` | **Yes** | **113,040** | **54** | **46** |
| **`Calendar-SHRINCS` Fallback (`0x02`, steady)** | **6,874** | **119,898** *(imported `validateUserOp`)* | `229,882` vs `274,960` | **Yes** | **295,960** | **18** | **16** |

> Thresholds `t* > 16` extrapolate past the measured C=16 blinded quorum fixture capacity (`104,388 B` / `4,915,856` gas) and exclude direct ABI framing, Merkle roster lookup, and replay/policy storage overhead on the raw paths (except the imported `Calendar-SHRINCS` `validateUserOp` rows, which already include leaf-bitmap storage and transfer-policy validation).

## 5. Honest Caveats & Decision Matrix

- **Why no single scheme dominates every axis:**
  - **`SLH-DSA-SHA2-128s`** is the only scheme with **NIST FIPS 205 final standardization**, minimal `32 B` keys, zero signer state, AND a **working, verified L0->L1a->L1b->L2 recursive STARK already demonstrated on Ethereum Mainnet**. Its weakness is high direct single-tx EVM gas (`~1.00M` gas) and large raw signatures (`7,856 B`).
  - **`leanSPHINCS-160`** cuts direct EVM execution gas by `9.4×` (`91.3k` vs `856.8k`) using native EVM `KECCAK256`, making direct verification practical up to `k = 12–17`. Its trade-offs are non-NIST status, a `130,687`-signature budget per standard-profile key, `6,772 B` signatures that remain EIP-7623 calldata-floor bound, and `2.09×` more L0 main trace cells (`8×` more L1a rows) than `SlhAir`.
  - **`ML-DSA-65`** brings NIST FIPS 204 Category 3 security and fast integer-only Rust verification (`120.3 µs`), with an implemented L0 AIR of `1,024` rows (`1/256` of `SlhAir`) and `4.92M` witness words (vs `66.06M`). Its trade-offs are lattice assumptions, a heavy `1,952 B` public key (`61×` SLH-DSA), a `5.39 MB` L0 proof, and no recursion or EVM verifier here.
  - **`Falcon-512`** achieves the smallest signature (`666 B`), fastest software verify (`15.7–18.6 µs`), and smallest implemented L0 STARK trace (`512` rows, `1.56M` witness words, with a `2.91 MB` proof and no recursion). Its trade-offs are NTRU lattice assumptions, **high direct EVM verification gas (`1.37M` gas for Round-3 SHAKE256)**, pending FIPS 206 (`FN-DSA`) wire/BUFF changes, and fragile floating-point Gaussian signing on constrained hardware wallets.
  - **`Calendar-SHRINCS`** *(EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK)* achieves the smallest hash-only signature (`2,261 B`, `3,268 B` EntryPoint v0.7 ERC-20 calldata = `39.9%` of FOCIL `8,192 B`), lowest direct single-user EVM gas (`84,926` steady funded `validateUserOp`, `142,742` packed 1-tx gas), and halves `leanSPHINCS-160` Keccak-f[1600] permutations (`498` vs `920`). **Its non-negotiable cost is statefulness on the fast path**: the signer must persist leaf reservations durably *before* computing a signature, forbid multi-writer cloning without exclusive replica assignment, maintain a monotonic clock, and quarantine epochs after untrusted restores or crashes (falling back to `6,834 B` stateless `leanSPHINCS-160`). It is strictly an experimental opt-in research design and never a drop-in replacement for stateless cold-storage keys.

## 6. Offline Reproduction

Run from the repository root with Rust `1.100.1`:

```sh
cargo fmt --all -- --check
cargo clippy -p calendar-shrincs-bench --all-targets --locked --offline -- -D warnings
cargo test -p calendar-shrincs-bench --release --locked --offline
cargo run -p calendar-shrincs-bench --release --locked --offline --example benchmark
```
