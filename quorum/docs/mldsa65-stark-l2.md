# ML-DSA-65 STARK L2 Quorum Aggregation on the EVM · v0.9.0

**Unaudited research software.** Local test bench and testnets only. Do not use this implementation to authorize real funds. The `C16` proof format is transparent: it exposes the active signer key commitments, roster indices, weights, `domainHash`, `actionHash`, and `policyWord` in calldata and provides no signer privacy.

## Architecture and trust boundary

[`crates/ml-dsa-65-recursion`](../../crates/ml-dsa-65-recursion/src/lib.rs) aggregates `1..=16` distinct pure FIPS 204 `ML-DSA-65` (`SCHEME_ID = 0x04`, empty context `0x00`) approvals through a four-layer Goldilocks STARK pipeline (`L0 -> L1a -> L1b<4> -> SingleSlot / MlDsa65WrapAir`) and verifies the outer `K384` multiproof on-chain through [`MlDsa65L2Verifier.sol`](../examples/mldsa65-stark-l2/MlDsa65L2Verifier.sol) and [`MlDsa65StarkErc8569Adapter.sol`](../examples/mldsa65-stark-l2/MlDsa65StarkErc8569Adapter.sol) (`IQuorumVerifier` `0xcf61b5e4` + `ERC-165` `0x01ffc9a7`).

### Why recursive L0 uses a constant verification key (`MlDsa65RecL0Air`)

The standalone single-signature [`crates/ml-dsa-65-air`](../../crates/ml-dsa-65-air/src/lib.rs) (`1,024` rows, `Keccak` backend) places the public key expansion, message digest, `z` coefficients, challenge polynomial, and hints inside `fixed` columns (`PREP_COLS = 272`), requiring the verifier itself to preprocess the public key and signature header. Accepting a prover-supplied `fixed_root` inside `L1a` would break soundness (an all-zero fixed trace trivially satisfies linear product constraints).

Instead, [`MlDsa65RecL0Air`](../../crates/ml-dsa-65-recursion/src/l0_air.rs) (`2,048` rows, `4,320` main columns, `102` fixed columns, `30` auxiliary columns, `7,024` constraints, `MAX_DEGREE = 8`, `Poseidon2W12` backend) places all witness-dependent objects in `main` columns under **one constant, statement-independent fixed commitment** (`l0_key()`), pinned into `L1a::new()`. Every L0 proof verifies in-circuit:

1. **Key commitment**: `Poseidon2W12` sponge (`MLDSA_KEY_ID_TAG = 0x514d_0401`) over all `9,216` `(A[i,j][m], -2^13 * t1[i][m])` coefficients followed by `[0x04, tr_words[0..16]]` equals `public[0..6]` (`key_id`).
2. **`tr` and `t1` binding**: `15`-block `Keccak-f[1600]` `SHAKE256(pk)` equals `tr_words`, and the `15,360`-bit `pk[32..1952]` stream equals the `10`-bit `t1` decomposition (`aux[21] == aux[22]`).
3. **Pure FIPS 204 `mu` digest**: `SHAKE256(tr || 0x00 || 0x00 || domainHash || actionHash)` equals `mu_words`, with `domainHash` bound to `public[6..12]` (`w32(domainHash)`) and `actionHash` bound to `public[12..18]` (`w32(actionHash)`).
4. **Lattice norm, hint, and negacyclic ring equations**: `z in [-524091, +524091]`, boolean `h` with total Hamming weight `<= 55`, degree-`511` integer polynomial identity `(A * z - 2^13 * c * t1)(X) = W(X) + q * K(X) + (X^256 + 1) * U(X)` (with `K` range-checked to `31` signed bits and `U` to `54`) across all `K = 6` rows with cross-block `saved_rhs` enforcement, and `UseHint` high-bit nibble stream matching the `7`-block `CHALLENGE` sponge (`SHAKE256(mu || w1Encode) == c_tilde`, `aux[23] == aux[24]`).
5. **`SampleInBall` challenge consistency**: `3`-squeeze `SHAKE256(c_tilde)` stream (`aux[25] == aux[26]`) and `400`-step in-circuit Fisher–Yates `SampleInBall` permutation (`TAU = 49`, sign polynomial `aux[27] == aux[28]`) equal `C(r)`.
6. **Scheme & active slot tags**: `public[18] == 0x04` and `public[19] == 1`.

**Enrollment assumption.** The circuit does not prove `A = ExpandA(rho)`. It uses the `A` committed by `key_id`. Whoever builds the roster must therefore recompute every `key_id` from the 1,952-byte public key with `key_id(&pk)` (as `MlDsaRoster::new` does) and must never accept a bare `key_id` from a signer: a `key_id` over a chosen `A` can be forgeable by anyone. This check happens off-chain. Neither the circuit nor `MlDsa65L2Verifier` repeats it.

**Domain assumption.** A signer's `ML-DSA-65` signature covers only `(domainHash, actionHash)` (item 3 above). `rosterRoot` and `policyWord` are bound by `actionDigestFor` and by the proof, not by the signature. An approval collected under one roster or one policy epoch therefore remains a valid approval of the same `(domainHash, actionHash)` under any later roster or policy that still enrolls the key, and anyone who holds the signatures can aggregate them into a new proof. To prevent this cross-epoch reuse, the relying application should derive `domainHash` from the chain, the host account, the roster root and the policy word including its epoch (or place the same fields in `actionHash`), so that a roster rotation or policy change invalidates outstanding approvals. The verifier treats `domainHash` as opaque and cannot enforce this.

### Evaluator code pin

The `MlDsa65L2Verifier` constructor requires `evaluator.codehash == keccak256(type(MlDsa65L2AirEval).runtimeCode)`, and `verifyProof` rechecks the same hash through the `airCodeHash` immutable. The compiler supplies the hash, as in `CalendarShrincsL2Verifier` and `LeanXmssL2Verifier`, so build and deploy both contracts with the same compiler settings. `evaluatorId()` is informational: any contract can return it, so it is not a trust check. Embedding the evaluator runtime enlarges the verifier's initcode by about `17,878 B`, but not its deployed runtime.

### Non-colliding scheme identifiers and domain separation

| Scheme ID | Algorithm | Key / wire separation |
| :---: | --- | --- |
| `0x01` | `SLH-DSA-SHA2-128s` | `0x514b_0201..0x514b_0204`, `glaux.quorum.stark.v1` |
| `0x02` | `leanSPHINCS-160` | `0x514c_0201..0x514c_0204`, `0x0201`, `glaux.leansphincs.stark.l2.v1` |
| `0x03` | `Falcon-512` | `glaux.quorum.falcon512.l2.v1` (shipped in-tree, Round-3 padded) |
| **`0x04`** | **FIPS 204 `ML-DSA-65`** | **`0x514d_0401..0x514d_0404`, `0x0400`, `glaux.mldsa65.stark.l2.v1`** |
| `0x05` | `Calendar-SHRINCS` (experimental) | `0x05` prefix + mode `0x01`/`0x02`, `glaux.quorum.calendar-shrincs.l2.v1` (shipped in-tree) |
| `0x06` | `leanXMSS` (stateful) | `0x0264_0020` param ID, `glaux.quorum.leanxmss.l2.v1` (shipped in-tree) |

- `PROGRAM_ID = keccak256("glaux.mldsa65.stark.l2.v1")` (also used as `VerifyL1b::DOMAIN` in the `K384` transcript prefix).
- `ACTION_TAG = keccak256("glaux.quorum.mldsa65.action.v1")`.
- `actionDigestFor(rosterRoot, policyWord, domainHash, actionHash) = keccak256(abi.encode(ACTION_TAG, PROGRAM_ID, rosterRoot, policyWord, domainHash, actionHash))`.
- On-chain depth-7 (`128`-leaf) sorted Keccak roster leaves commit `keccak256("glaux.mldsa65.roster.leaf.v1" || 0x04 || keyId_48B || weight_u32_be)`, empty leaves commit `keccak256("glaux.mldsa65.roster.empty.v1" || 0x04)`, and internal nodes commit `keccak256(0x01 || left || right)`.

## Wire layout and recursive parameters

All integers and field words are big-endian. Before the `K384` multiproof payload `p`, the wire header carries:

| Byte range | Bytes | Field |
| --- | ---: | --- |
| `0..2` | 2 | `SCHEME_MAGIC = 0x0400` (`SCHEME_ID = 0x04`, pure mode `0x00`) |
| `2..34` | 32 | `PROGRAM_ID` |
| `34..35` | 1 | `count` (`1 <= count <= 16`) |
| `35..67` | 32 | `rosterRoot` (`!= 0`) |
| `67..99` | 32 | `domainHash` |
| `99..131` | 32 | `actionHash` |
| `131..163` | 32 | `policyWord` (version-1 `C16` policy, `capacity == 16`) |
| `163..end` | `277 * count` | Strictly ascending signer records (`1 B index || 4 B weight || 48 B keyId || 224 B depth-7 siblings`) |
| `end..end+32` | 32 | `BatchStatement::public_inputs_hash()` (`"glaux.mldsa65.scheme4.batch.v1" || 0x0400 || uint64(count) || domainHash || actionHash || keyIds`) |

`K384` initializes from `Key.PREFIX`, absorbs `publicInputsHash = keccak256(proof[:end + 32])`, absorbs the `320` repeat-last padded public Goldilocks elements (`16 * 20` words), and replays FRI over `p = proof[end + 32:]` (`48 B Key.FIXED`, `144 B` trace/quotient roots, `6,648 B` OOD openings, `144 B` FRI roots, `384 B` final polynomial, `8 B` `29`-bit grinding nonce, and `7` `K384Multiproof` trees).

| Layer | Hasher | Rows | Blowup | Queries | Grinding | Final len | Public words |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `L0` (`MlDsa65RecL0Air`) | `Poseidon2W12` | 2,048 | 64 | 30 | 24 | 32 | 20 |
| `L1a` (`Engine<4, 56>`) | `Poseidon2W12` | 524,288 (`4 * 131,072`) | 64 | 30 | 24 | 64 | 80 |
| `L1b<4>` (`Engine<4, 55>`) | `Poseidon2W12` | 32,768 | 64 | 28 | 24 | 64 | 320 |
| `L2` (`MlDsa65WrapAir`) | `K384` | 8,192 | 512 | 17 distinct | 29 | 16 | 320 (+ `publicInputsHash`) |

## Measured `C16` results (Prague == Osaka)

Measured from `c16_mldsa65 --signers 4` (`4` distinct FIPS 204 `ML-DSA-65` signers at roster indices `[0, 2, 4, 6]` from a `7`-member roster, zero `--repeat`), `cargo test --release -p ml-dsa-65-recursion`, Forge Prague and Osaka (`MlDsa65L2Verifier.t.sol`), and `quorum/scripts/check_runtime.py`:

- **Fixture (`quorum/vectors/quorum/mldsa65-l2-c16.bin`)**: **`138,911 B`** wire proof (`keccak256 = 0x4e67e67f4b6c1b85d596371374d0272a6b4133c82eef80e8522c68287cbae32c`). Fits inside Osaka's `16,777,216` EIP-7825 per-transaction gas cap, while the wire proof alone exceeds Geth's default `128 KiB` (`131,072 B`) `txpool` limit by `7,839 B` (`+7.7 KiB`).
- **Classical Johnson union soundness (`C16`)**: **`101.676` bits** (`101.676195214042` bits across 16 `L0`, 4 `L1a`, 1 `L1b`, and 1 `L2` proof plus Phase-2 / lookup terms).
- **Contract runtime sizes (Prague == Osaka identical, `<= 24,576 B` EIP-170)**:
  - `MlDsa65L2Verifier`: **`15,652 B`** (`8,924 B` headroom)
  - `MlDsa65L2AirEval`: **`17,878 B`** (`6,698 B` headroom; `codegen --check`: `3,351` operations, `156` constants)
  - `MlDsa65StarkErc8569Adapter`: **`1,204 B`** (`23,372 B` headroom)
- **Parity & suite gates**: `check_runtime.py` reports `118 identical, 0 CLZ, 0 MODEXP, 0 storage in 17 verifiers, 1 guarded CALL`; Forge `MlDsa65L2Verifier.t.sol` passes `9/9` on Prague (`49.5 ms`) and `9/9` on Osaka (`39.0 ms`); `cargo test --release -p ml-dsa-65-recursion` passes `7/7` (`4/4` `bridge_and_l0` + `3/3` `single_l2`).

### On-chain EVM verification (`C16`, `4` distinct signers)

| Entry point | Execution gas | ABI calldata (B) | EIP-7623 tokens | EIP-7623 tx gas | Osaka headroom (`16,777,216`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct `MlDsa65L2Verifier.verifyProof` | **`7,845,387`** | `139,076` | `553,718` | **`10,081,259`** | **`+6,695,957`** |
| ERC-8569 `MlDsa65StarkErc8569Adapter.verifyQuorum` | **`7,909,676`** | `139,076` | `553,718` | **`10,145,548`** | **`+6,631,668`** |

Both entry points share the same 4-argument ABI signature (`0` calldata diff); the adapter adds **`+64,289`** execution gas.

### Off-chain proving timings (Apple Silicon `--release`, `c16_mldsa65 --signers 4`)

| Stage | Wall time | Artifact size / notes |
| --- | ---: | --- |
| `L0[1..4]` (roster indices `0, 2, 4, 6`) | `43.98 s`, `51.91 s`, `36.99 s`, `37.20 s` | `1,388,528 B` per proof |
| `L1a` preprocess | `28.44 s` | Constant `L1a` key |
| `L1a[1/1]` (active 4-slot group) | `552.19 s` | `358,256 B` |
| `L1a[pad]` (repeat-last pad group) | `542.61 s` | `358,256 B` |
| `L1b` witness | `0.33 s` | `L1b<4>` main trace |
| `L1b` prove (`Poseidon2W12`) | `50.30 s` | `256,648 B` |
| `L2` prove (`K384` + 29-bit grinding) | `42.44 s` | `138,911 B` wire (`nonce 484618092`) |

## Offline reproduction

Run from the repository root once CPU is free:

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true FOUNDRY_CONFIG=quorum/foundry.toml

# 1. Format, lint, and unit/integration tests for ml-dsa-65-recursion
cargo fmt --all -- --check
cargo clippy --offline --locked -p ml-dsa-65-recursion --all-targets -- -D warnings
cargo test --release --offline --locked -p ml-dsa-65-recursion

# 2. Generate and verify MlDsa65L2AirEval.sol
cargo run --release --offline --locked -p ml-dsa-65-recursion --example codegen
cargo run --release --offline --locked -p ml-dsa-65-recursion --example codegen -- --check
forge fmt --check quorum/examples/mldsa65-stark-l2/ quorum/contracts/test/MlDsa65L2Verifier.t.sol

# 3. Generate distinct-key C16 ML-DSA-65 fixture (4 distinct enrolled keys/signatures, zero --repeat)
cargo run --release --offline --locked -p ml-dsa-65-recursion --example c16_mldsa65

# 4. Build and test Prague + Osaka Solidity artifacts and runtime parity gates
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- generate --out-dir quorum/target/generated
for profile in default osaka
do
  FOUNDRY_PROFILE=$profile forge build --offline --force --build-info --ast --sizes
  FOUNDRY_PROFILE=$profile forge test --offline --isolate --match-path quorum/contracts/test/MlDsa65L2Verifier.t.sol -vv
done
python3 quorum/scripts/check_runtime.py
python3 -B -m unittest discover -s quorum/scripts -p 'test_*.py'
```
