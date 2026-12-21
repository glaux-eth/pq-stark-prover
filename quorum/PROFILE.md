# Zero-DKG STARK Quorum

**Unaudited research candidate for public signer-subset anonymity.** An independent audit of the recursive Fiat–Shamir simulator is still pending. There is **zero coordinator privacy**. A coordinator receiving raw SLH-DSA approvals or L0 proofs with keys knows who signed. There is **no receipt-freeness or coercion resistance**.

The L1b context publicly determines all 28 query indices. These refer to masked LDE codewords with salted witness leaves. Fixed preprocessing stays public. A uniquely qualifying subset (for example unanimity or dominant weights) has no anonymity set. Network timing, sender choice and target behavior can still reveal participants.

## Blinded proof parameters

The program and transcript prefix use `glaux.quorum.stark.zk.v1`. The prefix also absorbs the AIR domain, layer, randomizer count, chunk count, key parameters and fixed root where present. L0 uses 2,048 randomizer coefficients and 129 final coefficients. L1a uses 1,024 randomizers, L1b uses 512/2,048/4,096 by capacity and L2 uses 512. All recursive layers use 65 final coefficients.

Original trace rows feed the lookup argument. Each witness polynomial is independently masked by a multiple of `X^n − 1`. The prover evaluates the composition on a disjoint 16n coset and commits eight masked quotient chunks and a cubic FRI mask together. OOD openings contain the current columns, eight chunks and shifted columns. After absorbing these values the transcript draws `rho`, `linear` and nonzero `eta`. The first FRI input is `M(x) + eta × Deep(x)`.

## Roster

| Parameter | Value |
|---|---|
| Field | Goldilocks, modulus `0xffff_ffff_0000_0001` |
| Hash dependency | Poseidon2-W12 from `pq-hash` at baseline `7131cb2` |
| Sponge | Rate 6, domain in lane 6, final addition of 1 in the next rate lane |
| Output | All six sponge words (48 bytes), each serialized as a canonical big-endian uint64 |
| Word packing | `W32(x)` takes five consecutive big-endian 48-bit limbs and one big-endian 16-bit limb |
| Tree | 128 leaves, depth 7, siblings in leaf-to-root order, least significant index bit at the leaf level |

| Object | Domain | Input words |
|---|---|---|
| Key ID | `0x514b0201` | `W32(publicKey)` |
| Occupied leaf | `0x514b0202` | Six key ID words followed by the uint32 weight |
| Internal node | `0x514b0203` | Six left words followed by six right words |
| Empty leaf | `0x514b0204` | Empty input |

Sort occupied leaves by unsigned order of the encoded IDs, reject duplicate IDs, zero IDs, the dummy key ID and zero weights, then right-pad with empty leaves. A zero direction places the running digest on the left. All serialized hash words must be below the field modulus. The idealized output space has $p^6$ elements, just under 384 bits. This gives approximately 192 classical birthday bits and 128 quantum BHT collision bits for the roster. The 256-bit ERC-8569 commitment has a separate security bound. Proof-system soundness estimates exclude hash attacks, signature forgery and reduction losses.

Migration from earlier roster profiles reuses enrolled public keys and weights, recomputes IDs, roots and paths, and obtains fresh possession evidence and action signatures for the new program and controller domain.

## Statement and policy

The 112-byte statement is `R || D || P`. The first 48 bytes are six big-endian canonical field words. The action digest and policy each occupy 32 bytes. L1a reads the root directly from the first `OUTER` row. The wire decoder rejects out-of-range limbs before the transcript uses them. L1a exposes 36 field words.

```text
R[6], W32(D), W32(P), count, weight, min[6], max[6], 0, 0, 0, 0
```

The version-one policy has a big-endian uint32 threshold and uint64 epoch. Whole-word length is 256 bits.

| Byte range | Contents |
|---|---|
| 0–3 | Version 1, mode, depth 7, capacity |
| 4–7 | Zero |
| 8–11 | Positive threshold |
| 12–19 | Nonzero epoch |
| 20–31 | Zero |

Mode 0 requires unit weights and a threshold at most capacity. Mode 1 allows weights and thresholds through `2^32 − 1`. Capacity is 16, 64 or 128 counted approvals. Each active L1a slot binds the authenticated digest to `D`, derives its ID from the authenticated public key, and authenticates the weighted leaf to `R`. Active slots form a prefix with strictly increasing nonzero IDs. Each inactive slot contributes zero ID and weight and verifies a physical L0 proof for its own pair. The empty group has zero count, weight and endpoint IDs. A group can accumulate up to `4(2^32 − 1)` weight. Global threshold enforcement belongs to L1b.

## L1a trace and proof

| Parameter | Value |
|---|---|
| Child | Pinned `SlhAir` for Pure SLH-DSA-SHA2-128s, with 12 authenticated field words |
| Trace | 65,536 rows in four periods of 16,384 |
| Main, fixed, cubic auxiliary | 185, 62, 7 |
| Shifted openings, cubic OOD values | 38, 300 |
| Residuals, maximum degree | 310, 8 |
| Commitment and transcript | Poseidon2-W12, domain `glaux.quorum.fold.l1a.v2` |
| FRI | Blowup 64, 30 initial draws with replacement, 24 grinding bits, arity 8 with a shorter final round, final length 65 |

The child verifier occupies rows `[0, 11702)` in each period. Quorum ports occupy `[12288, 12563)` plus the last two rows. Hashing a key ID and an occupied leaf takes two permutations each. Each of seven internal nodes takes three. These 25 permutations and nine initial inputs occupy 34 rows. Strict ordering compares twelve uint32 limbs with a borrow chain over the full 48 bytes.

The eight carry columns `c[177..185]` hold `count + 256*closed`, cumulative weight and six last-ID words. Six `OUTER` rows bind the public tuple by forward Horner evaluation. In both folds, fixed column 8 selects either the first six carry words or the final two with four zeros on `FOLD_IN` rows. On `IDX` rows it selects the slot index or the two-word write at `PERIOD - 2`. `END` updates the first six words, checks the public accumulator and resets the carry at the cyclic boundary. The five-word tail of the 185-column child opening uses the previously unused fixed flag at control index 2 for sponge padding.

The pinned finite Johnson estimator gives 108.562954 classical bits for one L1a proof before lookup terms and child-proof multiplicity.

The tests reuse a pinned real L0 proof for the production transcript and padded traces. The four-key fixture checks independently generated SLH signatures and exercises the L1a fold with L0-shaped constant-polynomial proofs under a test key.

## L1b trace and proof

| Parameter | Value |
|---|---|
| Child | Pinned `QuorumFoldAir` with 36 authenticated field words |
| Trace | 8,192 rows per group, with 4, 16 or 32 groups |
| Main, fixed, cubic auxiliary | 185, 59, 7 |
| Shifted openings, cubic OOD values | 38, 297 |
| Residuals, maximum degree | 292, 8 |
| Commitment and transcript | Poseidon2-W12 commitments and K384 transcript, domain `glaux.quorum.fold.l1b.v2` |
| FRI | Blowup 64, 28 draws with replacement, 24 grinding bits, arities 8·8·8, 8·8·8·4 or 8·8·8·8 at capacities 16, 64 or 128, final length 65 |

The 18 public field words are `R[6], W32(D), W32(P)`. Each child must authenticate this same statement. L1b carries the cumulative count and weight, the maximum ID seen so far and the closed flag. For each pair of successive nonempty groups, the second group's minimum ID must exceed the first group's maximum. An empty or partial child closes the fold to further approvals. The final count must be between 1 and capacity, and the achieved count or weight must meet the policy threshold. The threshold difference uses four bytes plus a seven-bit high limb.

Verifier ports occupy rows `[0, 7002)` of each period. Quorum ports occupy rows [7168, 7363) and the final two rows, and row 8191 is `END`. The two arithmetic lanes fit within the period at all capacities.

## Dummy slots

The published SLH-DSA key generation inputs repeat byte `0x51` for `SK.seed`, `0x52` for `SK.prf` and `0x53` for `PK.seed`, 16 times each. The message is the Keccak-256 hash of the ASCII domain `glaux.quorum.dummy.l0.v1`. The roster builder excludes this publicly derivable key. Inactive slots contribute zero ID and weight. Each has a fresh L0 proof, and every group, including an empty one, has its own L1a proof. Only fixed preprocessing and the public dummy signature may be shared.

The capacity-16 wire test uses two L0 approvals for the same execute preimage. The fixtures repeat bytes 1, 2 and 3 for the first key generation and bytes 4, 5 and 6 for the second, with deterministic signing. Both fixtures are checked against the pinned L0 verifier.

## Outer proof and canonical wire

The program ID is Keccak-256 of `glaux.quorum.stark.zk.v1`. The external statement hash is Keccak-256 of `programId || rosterRoot || actionDigest || policyWord`. The wire begins with `rosterRoot || actionDigest || policyWord` (112 bytes), then a one-byte discriminant, the ABI preimage, the L1b context and the L2 proof.

| Discriminant | Bytes | ABI words |
|---|---:|---|
| 0 | 448 | Action tag, chain, controller, program, root hi, root lo, policy, nonce, target, value, gas, calldata hash, valid after, valid until |
| 1 | 288 | Cancel tag, chain, controller, program, root hi, root lo, policy, nonce, valid until |
| 2 | 416 | Rotate tag, chain, controller, program, old root hi, old root lo, old policy, rotation nonce, new root hi, new root lo, new policy, valid after, valid until |

In ABI preimages each root takes two words. The `bytes32` high part precedes a left-aligned `bytes16` low part with 16 required zero padding bytes. The packed statement omits this padding. The controller stores the high part in slot 0 and packs the low part, rotation nonce and lock in slot 1.

The ABI tags are Keccak-256 of `glaux.quorum.action.v1`, `glaux.quorum.cancel.v1` and `glaux.quorum.rotate.v1`, respectively. Each discriminant requires its own tag. The verifier checks the declared shape, statement hash, policy and ABI preimage in that order. Address and uint64 words use zero high bytes. Execute rejects target address 5. The preimage hash must match the statement's action digest.

For rotation, the current roster proves approval under the old policy and capacity. The 112-byte statement therefore retains the old root and policy. The signed digest commits to both configurations.

```solidity
bytes32 digest = keccak256(abi.encode(
    Wire.ROTATE_TAG, block.chainid, controller, Runtime.PROGRAM_ID,
    oldRootHi, oldRootLo, oldPolicy, rotationNonce, newRootHi, newRootLo, newPolicy, validAfter, validUntil
));
```

The [wire parser](contracts/src/QuorumWire.sol) and [controller](contracts/src/ZeroDkgQuorumController.sol) require a nonzero successor root with six canonical Goldilocks limbs, a valid successor policy with a strictly greater epoch, and an ordered uint64 window. The constructor enforces the same root format. Before signing, the coordinator must check key availability and use [`build_rotate_preimage`](crates/quorum-prover/src/wire.rs) to derive the successor root from its roster and check threshold reachability. For a weighted policy, the sum of the largest `capacity` weights bounds the weight achievable in one proof. The on-chain checks cannot establish successor key availability or threshold reachability from the root alone.

The controller also checks the current time against both inclusive bounds and requires the next sequential `rotationNonce`, starting at zero. Successful rotation increments this counter and installs the new root and policy. Execute and cancel share a separate nonce map that persists across rotations. Returning to a previous root requires a later epoch.

An epoch of `type(uint64).max` permanently freezes rotation. No higher epoch exists, so another otherwise valid rotation reverts with `InvalidEpoch()`. The current roster can still authorize `execute` and `cancelNonce`.

The [ERC-8569 adapter](examples/ZeroDkgQuorumVerifierAdapter.sol) verifies the statement through `IQuorumVerifier` (`0xcf61b5e4`). It requires at least 112 bytes, validates all six root limbs and checks `keccak256(proof[:48])` against the ERC-8569 root argument. It hashes the full 48 bytes with the program ID, expected digest and policy for the recursive verifier. Its caller must derive the expected digest and enforce time and replay checks.

All field elements use canonical eight-byte big-endian encodings. The L1b context occupies 9,032 bytes with offsets relative to the start of that context.

| Range | Contents |
|---|---|
| `0..144` | Main, auxiliary and quotient roots |
| `144..336` | Four FRI roots, with the fourth zero and omitted from absorption at capacity 16 |
| `336..7464` | 297 cubic OOD values |
| `7464..9024` | 65 cubic final polynomial coefficients |
| `9024..9032` | Unsigned 64-bit nonce |

The post-nonce L1b transcript state supplies twelve big-endian 32-bit public words for L2. The L1b transcript draws 28 queries with replacement. Each query opens the 185-column main, 59-column fixed, 21-word auxiliary and 27-word quotient commitments and the FRI commitments. L2 batches 259 current and quotient values and 38 shifted values for the L1b DEEP check. Each query fits in a 256-permutation segment, using 206, 235 or 243 slots at capacities 16, 64 or 128.

L2 uses the K384 transcript domain `glaux.quorum.wrap.l2.v2`. It absorbs the statement hash before the twelve L1b state words. Its 32,768-row AIR has 70 main columns, 45 shifted openings and maximum degree eight. The L2 proof has a 4,760-byte fixed header.

| Range | Contents |
|---|---|
| `0..96` | Main and quotient K384 roots |
| `96..3048` | 123 cubic OOD values |
| `3048..3192` | Three K384 FRI roots |
| `3192..4752` | 65 cubic final polynomial coefficients |
| `4752..4760` | Unsigned 64-bit nonce |
| `4760..end` | Main, quotient and three FRI multiproofs |

L2 uses blowup 512, 29 grinding bits and 17 distinct queries. Within each tree, the multiproof contains leaves at sorted unique projected indices, then the missing sibling digests in left-to-right order at each level. The verifier checks exact consumption, all FRI folds and both OOD identities.

Each K384 opening starts with 32 opaque salt bytes and a canonical field payload. Authenticated metadata binds the tree domain, projected position and width. The quotient payload ends with the three limbs of M after eight cubic chunks. The wrap tracks the unrotated projected index in column 69 and checks the masked FRI relation by cross multiplication.

With 17 distinct draws and no sibling sharing, the execute wire is at most
`561 + 9032 + 4760 + 17 × (592 + 248 + 3 × 224 + 48 × (24 + 24 + 21 + 18 + 15)) = 123,289` bytes.
For the fixture action, the selector, nine ABI head words, two lengths, one target-data word and padded proof give at most **123,684 bytes** of calldata, below 131,072. Larger target data adds its own padded length. The transaction envelope is separate.

## Solidity integration

Run the following commands from the repository root with Foundry and Solc 0.8.30 installed locally. Set `FOUNDRY_SOLC` to the absolute path of the compiler if it is outside Foundry's compiler cache. Generation stages the shared Solidity libraries under `quorum/target/solidity-deps`, changing only their compiler pragmas for the quorum build. Solc 0.8.30 can compile both EVM targets with the same optimizer and metadata settings.

```sh
cargo run --manifest-path quorum/Cargo.toml --offline -p quorum-prover -- \
  generate --out-dir quorum/contracts/src/generated
cargo run --manifest-path quorum/Cargo.toml --offline -p quorum-prover -- \
  generate --out-dir quorum/contracts/src/generated --check
export FOUNDRY_CONFIG=quorum/foundry.toml
FOUNDRY_PROFILE=default forge build --offline --force --build-info --ast
FOUNDRY_PROFILE=osaka forge build --offline --force --build-info --ast
python3 quorum/scripts/check_runtime.py --prague-out quorum/out \
  --osaka-out quorum/out-osaka --contracts-dir quorum/contracts
FOUNDRY_PROFILE=default forge test --offline --build-info --ast -vv
FOUNDRY_PROFILE=osaka forge test --offline --build-info --ast -vv
```

The Solidity controller fixture signs an action that sends one wei and calls the test target with `quorum`. The ignored Rust fixture test regenerates both L0 approvals and all three recursive layers and verifies the result before exporting it.

```sh
cargo test --release --manifest-path quorum/Cargo.toml --offline -p quorum-prover \
  --test quorum_e2e export_controller_fixture -- --exact --ignored --nocapture
```

## Classical soundness budget

| Capacity | L0 | L1a | L1b | L2 | Composed |
|---:|---:|---:|---:|---:|---:|
| 16 | 111.569186 | 108.562954 | 102.928932 | 102.413398 | 101.578338 |
| 64 | 111.569186 | 108.562954 | 102.928659 | 102.413398 | 101.386772 |
| 128 | 111.569186 | 108.562954 | 102.927786 | 102.413398 | 101.165310 |

These classical interactive estimates use the blinded rate `(n + r)/(n B)`. The masking allowance adds one proximity term and a collision term for a fresh nonzero cubic challenge. The union includes lookup errors, every physical L0 slot and each L1a group. This accounting excludes signature forgery, hash attacks and Fiat–Shamir reduction losses. It gives no privacy or QROM bound.

Recompute the table with `cargo run --manifest-path quorum/Cargo.toml --release --offline --locked -p quorum-prover -- security --all-capacities`.
