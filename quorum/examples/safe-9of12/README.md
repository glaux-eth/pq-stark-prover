# 9-of-12 post-quantum Security Council signer for Safe (ERC-1271)

**Unaudited research prototype. Do not use it to authorize real funds or upgrades.**

I wrote this example for L2 Security Council teams (Arbitrum-, Optimism- and Safe-style councils). It shows how a 9-of-12 council can control a Safe with `SLH-DSA-SHA2-128s` signatures and **one** Zero-DKG STARK proof instead of nine raw post-quantum signatures. The council is one Safe contract owner. The quorum threshold lives in the proof's policy word, not in the Safe's owner list.

| File | Role |
| --- | --- |
| [`Safe9of12QuorumSigner.sol`](Safe9of12QuorumSigner.sol) | `QuorumErc1271Core`, the shared verification path, and `Safe9of12QuorumSigner`, the Safe owner |
| [`Safe9of12QuorumSigner.t.sol`](Safe9of12QuorumSigner.t.sol) | Foundry tests (see the [matrix](#test--mutation-matrix)) |

## What the signer does

`isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4)` is the [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) entry point (selector `0x1626ba7e`).

1. It decodes the 16-byte big-endian `(validAfter, validUntil)` prefix from `signature`, verifies `signature.length >= 16` and `validUntil != 0 && validAfter <= block.timestamp <= validUntil`, and maps `(h, validAfter, validUntil)` to the signed action digest `d = actionDigest(h, validAfter, validUntil)` with `proof = signature[16:]`. Set `validUntil = type(uint64).max` for explicit non-expiring approvals.
2. It rechecks that `QUORUM_VERIFIER.codehash == QUORUM_VERIFIER_CODE_HASH`. A mismatch returns `0xffffffff`.
3. It computes `statementHash = keccak256(abi.encodePacked(Runtime.PROGRAM_ID, ROSTER_ROOT, d, POLICY_WORD))`, the same hash as `ZeroDkgQuorumController._authorize`.
4. It `STATICCALL`s [`QuorumRecursiveVerifier.verifyQuorumProof(bytes32 statementHash, uint256 policyWord, bytes calldata proof)`](../../contracts/src/QuorumRecursiveVerifier.sol) with `proof` (`signature[16:]`).
5. It returns `0x1626ba7e` only for a successful call inside the valid window that returns exactly 32 bytes equal to ABI `true`. Every other completed validation returns `0xffffffff` instead of reverting: an expired, not-yet-valid, zero-`validUntil`, inverted or short envelope, a revert, empty or noncanonical return data, out-of-gas in the verifier, or a malformed, truncated, padded or corrupted proof.

This return guarantee assumes the caller supplies enough gas for the signer to ABI-encode the proof and execute the `STATICCALL`. If gas runs out inside the signer before the `STATICCALL` (for example, while copying the ~100 KB proof into memory), the call reverts with out-of-gas as usual and returns nothing. Only out-of-gas *inside the verifier* becomes `0xffffffff`: the `STATICCALL` forwards `gas()`, [EIP-150](https://eips.ethereum.org/EIPS/eip-150) keeps 1/64 of it in the signer, and that remainder has to cover the few return-data checks and the return itself.

The constructor `Safe9of12QuorumSigner(address verifier, bytes32 rosterRoot, uint64 epoch)` follows `ZeroDkgQuorumController` on root and policy validation and widens the verifier delegation check to any delegation indicator beginning with `0xef01` (including 23-byte [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) `0xef0100 || address` indicators). It reverts with `InvalidVerifier()` for an account without code or a `0xef01`-prefixed indicator. It reverts with `InvalidRoster()` for a zero root and with `InvalidPolicy()` when `QuorumWire.capacity` rejects the policy, which happens for epoch 0. Everything is immutable, and `isValidSignature` refuses delegated execution (`address(this) != SELF`) as defense in depth (which disallows EIP-1167 clones). To rotate the roster, I deploy a new signer and swap the Safe owner through a council-approved Safe transaction.

### Policy word

`safe9of12Policy(epoch)` builds the version-1 [policy word](../../PROFILE.md#statement-and-policy) for **count mode, capacity `C = 16`, threshold `t = 9`**:

| Bytes | Value | Meaning |
| --- | --- | --- |
| 0–3 | `01 00 07 10` | Version 1, mode 0 (count), depth 7, capacity 16 |
| 4–7 | `00000000` | Zero |
| 8–11 | `00000009` | Threshold 9 |
| 12–19 | `epoch` | Nonzero uint64 epoch |
| 20–31 | zero | Zero |

For epoch 1: `0x0100071000000000000000090000000000000001000000000000000000000000`.

`C = 16` is the smallest capacity, and it holds up to 16 approvals, so 12 members fit. The contract cannot see the roster size. `COUNCIL_SIZE = 12` is documentation only. The 12 members, sorted by `keyId`, are committed in the 128-leaf Poseidon2 roster tree behind `ROSTER_ROOT`. I recompute that root from the 12 enrolled public keys before deployment.

### Safe transaction binding

A raw Safe hash can never be a valid action digest. [`QuorumWire`](../../contracts/src/QuorumWire.sol) requires the digest to be the Keccak-256 hash of a typed 416-byte execute preimage (wire discriminant `0`). `actionPreimage(h, validAfter, validUntil)` builds that preimage, and its hash is `actionDigest(h, validAfter, validUntil)`:

```solidity
abi.encode(
    Wire.ACTION_TAG, block.chainid, address(signer), Runtime.PROGRAM_ID, ROSTER_ROOT, POLICY_WORD,
    uint64(0), address(signer), uint256(0), uint64(0), h, validAfter, validUntil
)
```

The signer fills both address fields, `h` fills `calldataHash`, and `(validAfter, validUntil)` fill the trailing window words. `h` already commits to the chain, the Safe address and the Safe nonce, while the ERC-1271 signature envelope (`abi.encodePacked(validAfter, validUntil, proof)`) lets the signer enforce the committed expiry against `block.timestamp` before calling the stateless verifier. Safe consumes the nonce, so the signer is stateless. This encoding matches `ZeroDkgSafeTxSigner` in [`../SafeQuorumErc1271Signer.sol`](../SafeQuorumErc1271Signer.sol).

## Integration steps

1. **Deploy and check the verifier.** I deploy the [six-contract star verifier](../../README.md#six-contract-star-verifier-and-controller). The hub's constructor reverts unless all five helper code hashes match [`QuorumRuntime.sol`](../../contracts/src/generated/QuorumRuntime.sol). The hub embeds the helper addresses as immutables, so its own code hash is deployment-specific. I read `TRANSCRIPT()`, `WRAP_BINDING()`, `WRAP_AIR()`, `REC()` and `FOLD()` back and check each helper's code hash myself.
2. **Deploy and verify the signer.** I call `new Safe9of12QuorumSigner(hub, rosterRoot, epoch)` and check that `SELF() == address(signer)`, `signer.code` is non-empty and does not start with `0xef01`, `signer.code` matches the expected immutable runtime bytecode for that deployment address and constructor arguments (immutables, including `SELF`, are embedded in the bytecode, excluding upgradeable proxies and EIP-7702 delegated EOAs), and `QUORUM_VERIFIER()`, `QUORUM_VERIFIER_CODE_HASH()`, `ROSTER_ROOT()` and `POLICY_WORD()` match my expected values. `address(this) == SELF` blocks accidental delegation to a canonical signer, but cannot stop an EOA delegated to custom code or signing ECDSA/`v = 1` directly if added as an owner without checking its bytecode.
3. **Configure the Safe.** I use a Safe **1.5.0** with owners `[signer]`, threshold `1` and **no enabled modules**. Adding classical EOAs as extra owners would bring back the quantum-vulnerable keys this design removes. Council-only authorization through this sole ERC-1271 owner also requires that no module is enabled (`getModulesPaginated` returns an empty list). In Safe 1.5.0, `ModuleManager.execTransactionFromModule` lets any enabled module execute transactions without owner signatures, so it bypasses `checkSignatures` and this signer entirely. For an already-initialized Safe that has no modules, enabling one is itself a Safe transaction, so the council has to approve it, and I treat any such proposal as handing authority to that module. That scope matters: in Safe 1.5.0, `setupModules` can install modules during initialization, with no owner signature involved. So I check `getModulesPaginated` on the freshly deployed Safe before I trust it, and I do not assume that council approval gated the modules it already has.
4. **Approve a transaction.**
   - The coordinator computes `h = safe.getTransactionHash(...)`, chooses `(validAfter, validUntil)`, and publishes `actionPreimage(h, validAfter, validUntil)`.
   - Each member recomputes `h` from the transaction fields and checks both the preimage and validity window.
   - Each member signs `actionDigest(h, validAfter, validUntil)` with SLH-DSA.
5. **Prove.** The coordinator builds the wire proof with discriminant `0` and that preimage. At `0f58c497` I have no CLI for custom preimages. Proving goes through the `quorum_prover` library (`prove`, `prove_wrap`, `encode_quorum_proof`), as in [`bench.rs`](../../crates/quorum-prover/src/bench.rs).
6. **Submit.** Wrap `bytes memory sig = abi.encodePacked(validAfter, validUntil, proof);`, check `signer.isValidSignature(h, sig) == 0x1626ba7e`, then pass this as the Safe `signatures` field:

   ```solidity
   abi.encodePacked(bytes32(uint256(uint160(address(signer)))), uint256(65), uint8(0), uint256(sig.length), sig)
   ```

   The bytes are `r` = owner, `s` = offset 65 and `v = 0` (contract signature), then the length-prefixed `(validAfter, validUntil, proof)` envelope.

Signature validation does not execute anything. Safe does the execution and nonce handling. Arbitrum- and Optimism-style councils that go through a timelock or an upgrade executor keep those delays. This signer only replaces the classical owner signatures in front of them.

## Measured, calculated and projected

None of the numbers in this section comes from a 9-approval Safe transaction. I have not executed one.

**Measured** numbers come from the committed [controller fixture](../../vectors/quorum/controller-execute.bin), using [`QuorumFullE2E.t.sol`](../../contracts/test/QuorumFullE2E.t.sol) as reported in the [quorum README](../../README.md#measured-evm-gas-and-transaction-size). That fixture has **2 approvals at `C = 16` under a weighted policy** (`0x0101071000000000ffffffff0000000000000001…`). It is not a 9-of-12 proof, and it does not go through Safe.

| Measured on Prague and Osaka (2-approval weighted fixture, C = 16) | Value |
| --- | ---: |
| Wire proof | **100,177 B** |
| `verifyQuorumProof` execution | 2,966,675 gas |
| `ZeroDkgQuorumController.execute` execution | 3,095,101 gas |

**Calculated** transaction totals and sizes are not measured transaction receipts. The gas totals add intrinsic gas to the measured `execute` execution of the same 2-approval weighted fixture, as the quorum README derives them. The signed transaction size adds a modeled RLP envelope to the measured calldata.

| Calculated from the 2-approval weighted fixture (C = 16) | Value |
| --- | ---: |
| Signed Type 2 `execute` transaction size: 100,580 B calldata + modeled 116 B RLP envelope | `100,580 + 116` = **100,696 B** |
| Full `execute` transaction: measured execution + intrinsic gas for the actual calldata byte mix (1,077 zero, 99,503 nonzero bytes) − refund | `3,095,101 + 1,617,356 − 19,900` = **4,692,557 gas** |
| Full `execute` transaction, all calldata priced as nonzero, no refund | `3,095,101 + 21,000 + 16 × 100,580` = 4,725,381 gas |

**Projected** numbers are fixture-based arithmetic, not executions. They compare the calculated 2-approval controller totals above against a raw-signature cost model and estimate Safe encoding sizes. They assume that a 9-approval proof costs and weighs the same as the 2-approval fixture, and they ignore Safe overhead. Each raw signature costs 856,821 gas (from the quorum README's break-even model) plus 7,856 B of calldata priced as nonzero, so `t` signatures cost `21,000 + 982,517 × t` gas.

| Fixture-based projection for 9-of-12 (not a measured 9-approval Safe transaction) | Value |
| --- | ---: |
| Raw SLH-DSA, 9 signatures (cost model) | `21,000 + 982,517 × 9` = 8,863,653 ≈ **8.86M gas** |
| Quorum reference (calculated all-nonzero 2-approval total above) | 4,725,381 ≈ **4.73M gas** |
| Projected gas ratio | 8,863,653 / 4,725,381 = **1.88x** (1.89x against the calculated 4,692,557) |
| Raw signature bytes | 9 × 7,856 = 70,704 B (70,820 B signed transaction) |
| Estimated Safe `signatures` field, assuming the 100,177 B fixture proof + 16 B window prefix | 65 + 32 + 16 + 100,177 = 100,290 B |
| Estimated `execTransaction` calldata, empty `data`, same assumption | 4 + 10 × 32 + 32 + 32 + 100,320 = 100,708 B |

How I read these numbers:

- **Gas wins in projection, calldata does not.** By this fixture-based projection, the proof would save about 47% of gas against raw SLH-DSA at 9 signers. That figure is not measured on a 9-approval Safe transaction. The 100,177 B fixture proof is still larger than nine raw signatures (70,704 B). Calldata breaks even at 13 signers.
- **The Safe path is unmeasured.** Safe and this signer each copy the ~100 KB proof into memory. That adds memory-expansion and dispatch gas on top of the measured 2,966,675 gas verifier cost. `testRealStarkProofAcceptedThroughCore` prints the signer's own `isValidSignature` gas with `-vv`. I have not recorded that number here.
- **The 9-approval wire length is unmeasured on-chain.** The statement, preimage and context sizes are fixed. The final proof length can still change with the proof contents, and I have not committed a 9-approval fixture. `bench` reports `wire_bytes` for a Rust-verified 9-of-12 proof (see [Reproduce](#reproduce)).

## Honest limits

- **Unaudited prototype.** Neither the verifier stack nor this signer has been reviewed. Classical Johnson soundness at `C = 16` is 101.82 bits, below the 128-bit target. See the [soundness budget](../../README.md#classical-soundness-budget).
- **No ZK blinding yet.** The transparent profile gives no signer anonymity. The coordinator sees who signed, and proof openings depend on the witness.
- **No on-chain 9-of-12 proof.** The real-STARK test drives the 2-approval weighted fixture through `QuorumErc1271Core` with a direct-digest harness (`FixtureDigestSigner`). The Safe binding is tested with `SafeWireProbe`, which runs `QuorumWire.parse` and skips the STARK. Both use the same `_verify` code, but no test combines a Safe-bound preimage with a real STARK proof.
- **Safe 1.5.0 only.** [Safe 1.5.0](https://github.com/safe-global/safe-smart-account/blob/v1.5.0/contracts/Safe.sol#L244-L253) calls `isValidSignature(bytes32,bytes)` for `v = 0` owners. [Safe 1.4.1](https://github.com/safe-global/safe-smart-account/blob/v1.4.1/contracts/Safe.sol#L298) calls the legacy overload `isValidSignature(bytes,bytes)` and expects `0x20c13b0b`. This signer does not implement it, and a test pins its absence. A 1.4.1 Safe needs a separate bridge that hashes the legacy `data` argument.
- **The hash pin is trust on first use.** `QUORUM_VERIFIER_CODE_HASH` records whatever code sits at `verifier` during construction, as the controller does. A proxy verifier could change implementation without changing that hash, so I point the signer at the hub directly.
- **Any hash is signable.** `isValidSignature` also answers Safe message hashes (for example, through the compatibility fallback handler). Members must check the preimage of `h` before signing, exactly as with classical owners.
- **Outer ABI malformation reverts.** Bad *proof bytes* return `0xffffffff`. A call whose outer ABI encoding is malformed (bad offset or length for `signature`) reverts in Solidity's calldata decoder before my code runs. Safe always encodes this call correctly.
- **Gas and size headroom.** At the calculated 4.73M reference from the 2-approval fixture, the transaction would use about 28.2% of [EIP-7825's 16,777,216 gas cap](https://eips.ethereum.org/EIPS/eip-7825). The computed 100,708 B `execTransaction` calldata stays under the 128 KiB propagation limit. Safe overhead and the 9-approval proof length still need measurement.
- **No single-member withdrawal before expiry.** Once a member signs `(h, validAfter, validUntil)`, that member cannot retract their signature individually before `validUntil` expires; cancelling earlier requires the council to approve a competing Safe transaction at that nonce (for Safe transactions only; Safe message hashes signed through a fallback handler have no nonce, leaving expiry or signer rotation) or rotate the signer. Callers caching a positive `0x1626ba7e` result must revalidate after `validUntil`.

## Reproduce

I first follow the [offline reproduction steps](../../README.md#offline-reproduction) to generate `quorum/target/solidity-deps` and build both profiles. The tests sit outside the configured test directory, so I point `FOUNDRY_TEST` at this folder. `--out` keeps `quorum/out` and `quorum/out-osaka` clean for `check_runtime.py`, and `--match-path` excludes the base suite pulled in through `QuorumVerifierWire.t.sol`.

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/safe-9of12 \
  forge test --out quorum/target/safe-9of12-out --cache-path quorum/target/safe-9of12-cache \
  --match-path 'quorum/examples/safe-9of12/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/safe-9of12 \
  forge test --out quorum/target/safe-9of12-out-osaka --cache-path quorum/target/safe-9of12-cache-osaka \
  --match-path 'quorum/examples/safe-9of12/*.t.sol' -vv
```

The bench below proves and verifies a 9-of-12 count-mode proof (capacity 16, threshold 9, epoch 1) in Rust only. It uses deterministic public test keys and a synthetic execute preimage (chain 1, controller `0x11`), so its proof cannot feed this signer. I have not recorded its timings or RAM here.

```sh
cargo run --release --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  bench --capacity 16 --approvals 9 --roster-size 12 --json
```

## Test & Mutation Matrix

Tests live in `Safe9of12QuorumSigner.t.sol`. "STARK" means the real six-contract verifier checks the committed 100,177 B proof. "Wire" means `SafeWireProbe` (`QuorumWire.parse` only).

| Test | Verifier | What it checks |
| --- | --- | --- |
| `testCouncilPolicyWordIsNineOfSixteenCountMode` | – | Exact policy word, count mode, `t = 9`, `C = 16`, epoch, constants, pinned address and hash |
| `testSelectorsMatchCodebaseAndErc1271` | – | `0x1626ba7e`, `verifyQuorumProof(bytes32,uint256,bytes)` selector, legacy `0x20c13b0b` overload absent |
| `testConstructorRejectsEoaDelegatedVerifierRootAndEpoch` | – | EOA and `0xef0100` delegation revert, non-delegation 23-byte code accepted, zero root and epoch 0 revert |
| `testRealStarkProofAcceptedThroughCore` | STARK | Valid proof returns `0x1626ba7e`. Logs `isValidSignature` gas |
| `testMalformedAndEmptyProofsReturnInvalid` | STARK | Corrupted multiproof, trailing byte, truncation, empty, 1 B, missing or unknown discriminant and zero-filled proof return `0xffffffff` on both raw and windowed council inputs |
| `testWrongDigestRosterAndPolicyReturnInvalid` | STARK | Wrong digest, roster, epoch, weighted vs count mode and windowed Safe-bound fixture digest return `0xffffffff` |
| `testCodehashDriftReturnsInvalid` | STARK | Always-true or erased code at the pinned address returns `0xffffffff` (with a valid window envelope on council). Identical code restores acceptance |
| `testVerifierFailureModesReturnInvalid` | Etched | Positive control with always-true code returns `0x1626ba7e`; revert, revert carrying `true`, empty return, noncanonical bool, extra word and out-of-gas loop return `0xffffffff` |
| `testSafeActionPreimageMatchesIndependentEncoding` | Wire | 416 B preimage (including `validAfter` and `validUntil`) and digest match an independent encoding |
| `testSafeIsValidSignatureAcceptsBoundWire` | Wire | Safe hash accepted with 16 B window prefix. README packing passes a mimic of the Safe 1.5.0 `v = 0` branch (not Safe code) |
| `testSafeBindingRejectsOtherHashSignerAndChain` | Wire | Other hash, other signer instance and other chain ID return `0xffffffff` |
| `testSafeValidityWindowEnforcement` | Wire | Inclusive `validAfter`/`validUntil` boundaries accepted; out-of-window, tampered header, short/unprefixed envelope, zero `validUntil`, and inverted window return `0xffffffff`; `type(uint64).max` accepted |
| `testDelegatedExecutionReturnsInvalid` | STARK + Wire | EIP-7702 delegated execution returns `0xffffffff` on both real STARK and Safe-bound wire proofs |

I mapped each mutation below to its killing test by hand. I have not run a mutation tool on this example.

| Mutation in `Safe9of12QuorumSigner.sol` | Killed by |
| --- | --- |
| Remove the codehash recheck in `_verify` | `testCodehashDriftReturnsInvalid` (always-true code would return the magic value) |
| Ignore `staticcall` success | `testVerifierFailureModesReturnInvalid` (revert carrying `true`) |
| Drop the `returndatasize() == 32` or `== 1` checks | `testVerifierFailureModesReturnInvalid` (extra word, noncanonical bool) |
| Revert instead of returning `0xffffffff` | `testMalformedAndEmptyProofsReturnInvalid`, `testVerifierFailureModesReturnInvalid` |
| Drop the EOA or `0xef01` constructor check (exercised via `0xef0100` under revm) | `testConstructorRejectsEoaDelegatedVerifierRootAndEpoch` |
| Narrow `0xef01` to `size == 23 && 0xef0100` | Known surviving mutant in revm (`vm.etch` rejects non-`0x00` `0xef01` versions) |
| Drop the `address(this) == SELF` delegation guard | `testDelegatedExecutionReturnsInvalid` |
| Reject every 23-byte runtime | `testConstructorRejectsEoaDelegatedVerifierRootAndEpoch` |
| Drop the zero-root or policy validation | `testConstructorRejectsEoaDelegatedVerifierRootAndEpoch` |
| Change threshold, capacity, mode or epoch bits in `safe9of12Policy` | `testCouncilPolicyWordIsNineOfSixteenCountMode` |
| Reorder or alter the statement-hash preimage | `testRealStarkProofAcceptedThroughCore` |
| Use the raw Safe hash as the digest | `testSafeIsValidSignatureAcceptsBoundWire`, `testWrongDigestRosterAndPolicyReturnInvalid` |
| Drop `address(this)` or `block.chainid` from the preimage | `testSafeActionPreimageMatchesIndependentEncoding`, `testSafeBindingRejectsOtherHashSignerAndChain` |
| Move `h` out of the `calldataHash` slot | `testSafeActionPreimageMatchesIndependentEncoding` |
| Skip timestamp or `validUntil == 0` checks in `_prepare` | `testSafeValidityWindowEnforcement` |
| Omit `validAfter` or `validUntil` from `actionPreimage` | `testSafeActionPreimageMatchesIndependentEncoding`, `testSafeValidityWindowEnforcement` |
| Accept `(0, 0)` or inverted windows in `actionPreimage` | `testSafeValidityWindowEnforcement` |
| Add the legacy `isValidSignature(bytes,bytes)` overload | `testSelectorsMatchCodebaseAndErc1271` (a deliberate change must update this pin) |
