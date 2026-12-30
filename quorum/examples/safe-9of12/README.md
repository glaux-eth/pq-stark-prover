# 9-of-12 post-quantum Security Council signer for Safe (ERC-1271)

**Unaudited research prototype. Do not use it to authorize real funds or upgrades.**

A 9-of-12 council controls a Safe through one ERC-1271 contract owner. Nine members sign with `SLH-DSA-SHA2-128s`. The owner verifies one Zero-DKG STARK proof that enforces the council threshold in the policy word. The Safe itself has threshold one.

| File | Role |
| --- | --- |
| [`Safe9of12QuorumSigner.sol`](Safe9of12QuorumSigner.sol) | `QuorumErc1271Core`, the shared verification path, and `Safe9of12QuorumSigner`, the Safe owner |
| [`Safe9of12QuorumSigner.t.sol`](Safe9of12QuorumSigner.t.sol) | Foundry tests (see the [matrix](#test--mutation-matrix)) |
| [`Safe9of12E2E.t.sol`](Safe9of12E2E.t.sol) | Real Safe 1.5.0 proxy, ERC-1271, recursive verifier and controller tests |

## What the signer does

`isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4)` is the [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) entry point (selector `0x1626ba7e`).

1. It decodes the 16-byte big-endian `(validAfter, validUntil)` prefix from `signature`, verifies `signature.length >= 16` and `validUntil != 0 && validAfter <= block.timestamp <= validUntil`, and maps `(h, validAfter, validUntil)` to the signed action digest `d = actionDigest(h, validAfter, validUntil)` with `proof = signature[16:]`. Set `validUntil = type(uint64).max` for explicit non-expiring approvals.
2. It rejects a short proof prefix or a wire tag other than execute, then checks that `QUORUM_VERIFIER.codehash == QUORUM_VERIFIER_CODE_HASH`. A mismatch returns `0xffffffff`.
3. It calls `IQuorumVerifier.verifyQuorum(ROSTER_ROOT, d, POLICY_WORD, proof)` on the pinned draft [ERC-8569](https://github.com/ethereum/ERCs/pull/2400) adapter. `ROSTER_ROOT` is the Keccak-256 hash of the packed 48-byte root.
4. The [adapter](../ZeroDkgQuorumVerifierAdapter.sol) checks the commitment against the proof prefix and calls the pinned recursive verifier with `keccak256(abi.encodePacked(Runtime.PROGRAM_ID, proof[:48], d, POLICY_WORD))`.
5. It returns `0x1626ba7e` only for a successful call inside the valid window that returns exactly 32 bytes equal to ABI `true`. Every other completed validation returns `0xffffffff` instead of reverting: an expired, not-yet-valid, zero-`validUntil`, inverted or short envelope, a revert, empty or noncanonical return data, out-of-gas in the verifier, or a malformed, truncated, padded or corrupted proof.

This return guarantee assumes the caller supplies enough gas for the signer to ABI-encode the proof and execute the `STATICCALL`. If gas runs out inside the signer before the `STATICCALL` (for example, while copying the proof into memory), the call reverts with out-of-gas as usual and returns nothing. Only out-of-gas *inside the verifier* becomes `0xffffffff`: the `STATICCALL` forwards `gas()`, [EIP-150](https://eips.ethereum.org/EIPS/eip-150) keeps 1/64 of it in the signer, and that remainder has to cover the few return-data checks and the return itself.

The constructor `Safe9of12QuorumSigner(address verifier, bytes32 rosterRootHi, bytes16 rosterRootLo, uint64 epoch)` follows `ZeroDkgQuorumController` on root, policy, and verifier validation. It reverts with `InvalidVerifier()` for an account without code or with any `0xef`-prefixed bytecode, including 23-byte [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) `0xef0100 || address` indicators and future `0xef`-prefixed indicators. It reverts with `InvalidRoster()` for a zero or noncanonical root and with `InvalidPolicy()` when `QuorumWire.capacity` rejects the policy, which happens for epoch 0. Everything is immutable, and `isValidSignature` refuses delegated execution (`address(this) != SELF`) as defense in depth (which disallows EIP-1167 clones). To rotate the roster, deploy a new signer and swap the Safe owner through a council-approved Safe transaction.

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

`C = 16` is the smallest capacity, and it holds up to 16 approvals, so 12 members fit. The contract cannot see the roster size. `COUNCIL_SIZE = 12` is documentation only. The 12 members, sorted by `keyId`, are committed in the 128-leaf Poseidon2 roster tree behind `ROSTER_ROOT`. Recompute that root from the 12 enrolled public keys before deployment.

### Safe transaction binding

A raw Safe hash can never be a valid action digest. [`QuorumWire`](../../contracts/src/QuorumWire.sol) requires the digest to be the Keccak-256 hash of a typed 448-byte execute preimage (wire discriminant `0`). `actionPreimage(h, validAfter, validUntil)` builds that preimage, and its hash is `actionDigest(h, validAfter, validUntil)`:

```solidity
abi.encode(
    Wire.ACTION_TAG, block.chainid, address(signer), Runtime.PROGRAM_ID, ROSTER_ROOT_HI, ROSTER_ROOT_LO, POLICY_WORD,
    uint64(0), address(signer), uint256(0), uint64(0), h, validAfter, validUntil
)
```

The signer fills both address fields, `h` fills `calldataHash`, and `(validAfter, validUntil)` fill the trailing window words. `h` already commits to the chain, the Safe address and the Safe nonce, while the ERC-1271 signature envelope (`abi.encodePacked(validAfter, validUntil, proof)`) lets the signer enforce the committed expiry against `block.timestamp` before calling the stateless verifier. Safe consumes the nonce, so the signer is stateless. This encoding matches `ZeroDkgSafeTxSigner` in [`../SafeQuorumErc1271Signer.sol`](../SafeQuorumErc1271Signer.sol).

## Integration steps

1. **Deploy and check the verifier.** Deploy the [six-contract star verifier](../../README.md#six-contract-star-verifier-and-controller). The hub's constructor reverts unless all five helper code hashes match [`QuorumRuntime.sol`](../../contracts/src/generated/QuorumRuntime.sol). The hub embeds the helper addresses as immutables, so its own code hash is deployment-specific. Read `TRANSCRIPT()`, `WRAP_BINDING()`, `WRAP_AIR()`, `REC()` and `FOLD()` back and check each helper's code hash.
2. **Deploy and verify the signer.** Deploy the ERC-8569 adapter with the hub address, call `new Safe9of12QuorumSigner(adapter, rosterRootHi, rosterRootLo, epoch)` and check that `SELF() == address(signer)`, `signer.code` is non-empty and does not start with `0xef`, `signer.code` matches the expected immutable runtime bytecode for that deployment address and constructor arguments (immutables, including `SELF`, are embedded in the bytecode, excluding upgradeable proxies and EIP-7702 delegated EOAs), and `QUORUM_VERIFIER()`, `QUORUM_VERIFIER_CODE_HASH()`, `ROSTER_ROOT()` and `POLICY_WORD()` match the expected values. `address(this) == SELF` blocks accidental delegation to a canonical signer, but cannot stop an EOA delegated to custom code or signing ECDSA/`v = 1` directly if added as an owner without checking its bytecode.
3. **Configure the Safe.** Use a Safe **1.5.0** with owners `[signer]`, threshold `1` and **no enabled modules**. Adding classical EOAs as extra owners would bring back the quantum-vulnerable keys this design removes. Check that `getModulesPaginated` returns an empty list after setup. In Safe 1.5.0, `setupModules` can install modules during initialization without owner approval. Any enabled module can use `ModuleManager.execTransactionFromModule` to bypass owner signatures. Treat approval of a new module as granting it execution authority.
4. **Approve a transaction.**
   - The coordinator computes `h = safe.getTransactionHash(...)`, chooses `(validAfter, validUntil)`, and publishes `actionPreimage(h, validAfter, validUntil)`.
   - Each member recomputes `h` from the transaction fields and checks both the preimage and validity window.
   - Each member signs `actionDigest(h, validAfter, validUntil)` with SLH-DSA.
5. **Prove.** Use [`quorum-prover prove`](../../crates/quorum-prover/src/command.rs) as shown below. Check its `action_digest` against the signer before gathering approvals.
6. **Submit.** Wrap `bytes memory sig = abi.encodePacked(validAfter, validUntil, proof);`, check `signer.isValidSignature(h, sig) == 0x1626ba7e`, then pass this as the Safe `signatures` field:

   ```solidity
   abi.encodePacked(bytes32(uint256(uint160(address(signer)))), uint256(65), uint8(0), uint256(sig.length), sig)
   ```

   The bytes are `r` = owner, `s` = offset 65 and `v = 0` (contract signature), then the length-prefixed `(validAfter, validUntil, proof)` envelope.

Signature validation does not execute anything. Safe does the execution and nonce handling. Arbitrum- and Optimism-style councils that go through a timelock or an upgrade executor keep those delays. This signer only replaces the classical owner signatures in front of them.

## Custom Safe transaction

Run from the repository root. Supply the Safe's 32-byte `getTransactionHash` output as `--preimage` and the ERC-1271 owner's address as `--signer`. Both require a `0x` prefix. The CLI constructs the full 448-byte action preimage. Use unsigned decimal numbers for the chain ID and window (uint64).

```sh
safe_prover() {
  cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- \
    prove --preimage "$SAFE_TX_HASH" --signer "$SIGNER" --chain-id "$CHAIN_ID" \
    --valid-after "$AFTER" --valid-until "$UNTIL" --capacity 16 --threshold 9 \
    --epoch "$EPOCH" --blinded --roster roster.bin "$@"
}
safe_prover --inputs-only
# After independently checking the action and collecting nine approvals
safe_prover --signers 0,1,2,3,4,5,6,7,8 --signatures approvals.bin --out proof.bin
```

`roster.bin` concatenates twelve raw 32-byte SLH-DSA public keys. Indices start at zero in file order, before tree sorting. Each selected member signs the raw 32 bytes of `action_digest` using pure SLH-DSA-SHA2-128s with an empty context. Concatenate the 7,856-byte signatures in the specified index order. The CLI verifies the approvals before proving and checks the final wire proof locally. It prints JSON on stdout and progress on stderr. Omitting `--out` includes the proof as hex in the JSON.

## Measured Safe 1.5.0 transaction

[`Safe9of12E2E.t.sol`](Safe9of12E2E.t.sol) runs the committed nine-approval proof [`safe-9of12.bin`](../../vectors/quorum/safe-9of12.bin) through a Safe 1.5.0 proxy, this signer, the ERC-8569 adapter and the six-contract verifier. The Safe sends 1 wei and the calldata `quorum` to a test target. All five tests that use the Safe pass on Prague and Osaka with identical figures.

| Quantity | Value |
| --- | ---: |
| Wire proof | 102,937 B |
| `verifyQuorumProof` | 3,131,083 gas |
| `isValidSignature` | 3,222,008 gas |
| Safe `execTransaction` execution, including the target call | 3,687,642 gas |
| `execTransaction` calldata | 103,492 B (1,260 zero bytes) |
| **Total transaction** | **5,349,394 gas** |
| Worst case, all calldata priced as nonzero and no refund | 5,364,514 gas |

These are local Foundry measurements. The last two rows add 21,000 intrinsic gas and calldata gas to the measured execution. The refund is zero, and the EIP-7623 floor does not apply. The worst case uses **31.97%** of the EIP-7825 cap of 16,777,216 gas.

Nine raw `SLH-DSA-SHA2-128s` signatures cost [8,863,653 gas in the model](../../docs/security-council-profiles.md#modeled-transactions), or **1.65×** this worst case. The quorum figure includes the full Safe 1.5.0 proxy overhead. The raw figure excludes keys, ABI encoding and any Safe overhead.

**Pending:** the matching nine-approval controller proof, `controller-9of12.bin`, has not been generated or committed. `testControllerExecuteAndReplay` skips until it exists, and there are no nine-approval controller figures yet.

## Honest limits

- **Unaudited prototype.** Neither the verifier stack nor this signer has been reviewed. Classical Johnson soundness at `C = 16` is 101.58 bits, below the 128-bit target. See the [soundness budget](../../README.md#classical-soundness-budget).
- **Privacy limits.** The coordinator knows who signed. Public signer-subset anonymity under blinding awaits an independent recursive Fiat–Shamir simulator audit.
- **Safe 1.5.0 only.** [Safe 1.5.0](https://github.com/safe-global/safe-smart-account/blob/v1.5.0/contracts/Safe.sol#L244-L253) calls `isValidSignature(bytes32,bytes)` for `v = 0` owners. [Safe 1.4.1](https://github.com/safe-global/safe-smart-account/blob/v1.4.1/contracts/Safe.sol#L298) calls the legacy overload `isValidSignature(bytes,bytes)` and expects `0x20c13b0b`. This signer does not implement it, and a test pins its absence. A 1.4.1 Safe needs a separate bridge that hashes the legacy `data` argument.
- **The hash pin is trust on first use.** `QUORUM_VERIFIER_CODE_HASH` records whatever code sits at `verifier` during construction, as the controller does. A proxy verifier could change implementation without changing that hash, so use the immutable adapter and check its pinned hub.
- **Any hash is signable.** `isValidSignature` also answers Safe message hashes (for example, through the compatibility fallback handler). Members must check the preimage of `h` before signing, exactly as with classical owners.
- **Outer ABI malformation reverts.** Bad *proof bytes* return `0xffffffff`. A call whose outer ABI encoding is malformed (bad offset or length for `signature`) reverts in Solidity's calldata decoder before the signer runs. Safe always encodes this call correctly.
- **Gas and size.** The [measured figures](#measured-safe-150-transaction) cover one proof and one small target call. Proof length varies with multiproof sibling sharing. Measure the complete Safe transaction with the intended target data and proof before submission.
- **No single-member withdrawal before expiry.** Once a member signs `(h, validAfter, validUntil)`, that member cannot retract their signature individually before `validUntil` expires; cancelling earlier requires the council to approve a competing Safe transaction at that nonce (for Safe transactions only; Safe message hashes signed through a fallback handler have no nonce, leaving expiry or signer rotation) or rotate the signer. Callers caching a positive `0x1626ba7e` result must revalidate after `validUntil`.

## Reproduce

Follow the [offline reproduction steps](../../README.md#offline-reproduction) to generate `quorum/target/solidity-deps` and build both profiles. The tests sit outside the configured test directory, so point `FOUNDRY_TEST` at this folder. `--out` keeps `quorum/out` and `quorum/out-osaka` clean for `check_runtime.py`, and `--match-path` excludes the base suite imported by the example tests.

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/safe-9of12 \
  forge test --out quorum/target/safe-9of12-out --cache-path quorum/target/safe-9of12-cache \
  --match-path 'quorum/examples/safe-9of12/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/safe-9of12 \
  forge test --out quorum/target/safe-9of12-out-osaka --cache-path quorum/target/safe-9of12-cache-osaka \
  --match-path 'quorum/examples/safe-9of12/*.t.sol' -vv
```

### Regenerate the public fixtures

The first command reproduces the committed `safe-9of12.bin`. The second generates `controller-9of12.bin`, which is still pending, so its final `cmp` fails until that file is committed. Both commands generate twelve test keypairs and sign with the first nine. The test-only `fixtures` feature and `--deterministic` seed the blinded prover from the public statement hash. **These masks provide no privacy.** The CLI rejects deterministic mode for supplied rosters. Normal proving uses fresh OS randomness. Use a separate, initially empty checkpoint directory for each run. Reuse it only to resume the same proof.

```sh
fixture_prover() {
  cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover \
    --features fixtures -- prove --test-roster-size 12 --signers 0,1,2,3,4,5,6,7,8 \
    --capacity 16 --threshold 9 --epoch 1 --chain-id 1 --valid-after 1 --valid-until 3600 \
    --blinded --deterministic "$@"
}
fixture_prover --signer 0x79d9A6d750690dba4E2F862f38b712188E3E567D \
  --preimage 0xef40dc4e33e50f0d500d72412c44fa9bbe843d29ec2d72502f3ca55a36ea78b0 \
  --checkpoint-dir quorum/target/safe-checkpoints --out quorum/target/safe-9of12.bin
cmp quorum/target/safe-9of12.bin quorum/vectors/quorum/safe-9of12.bin

fixture_prover --controller 0x1d1499e622D69689cdf9004d05Ec547d650Ff211 \
  --nonce 1 --target 0x0000000000000000000000000000000000001000 --value 1 --gas-limit 100000 \
  --preimage 0x30e85ae205656781c1a951cba9f9f53f884833c049d377a2a7046eb5e6d14b26 \
  --checkpoint-dir quorum/target/controller-checkpoints --out quorum/target/controller-9of12.bin
cmp quorum/target/controller-9of12.bin quorum/vectors/quorum/controller-9of12.bin
```

## Test & Mutation Matrix

The table covers `Safe9of12QuorumSigner.t.sol`. Its "STARK" tests use the six-contract verifier and the separate [two-approval controller proof](../../vectors/quorum/controller-execute.bin) (103,993 B). "Wire" means `SafeWireProbe` (`QuorumWire.parse` only). The [Safe 1.5.0 measurements](#measured-safe-150-transaction) come from `Safe9of12E2E.t.sol`, which uses the nine-approval proof.

| Test | Verifier | What it checks |
| --- | --- | --- |
| `testCouncilPolicyWordIsNineOfSixteenCountMode` | – | Exact policy word, count mode, `t = 9`, `C = 16`, epoch, constants, pinned address and hash |
| `testSelectorsMatchCodebaseAndErc1271` | – | `0x1626ba7e`, `verifyQuorumProof(bytes32,uint256,bytes)` selector, legacy `0x20c13b0b` overload absent |
| `testConstructorRejectsEmptyAndEfPrefixedCodeAndInvalidConfig` | – | Empty and `0xef`-prefixed code reverts, 23-byte code starting with `0x00ef01` is accepted, and zero root and epoch 0 revert |
| `testRealStarkProofAcceptedThroughCore` | STARK | Valid proof returns `0x1626ba7e`. Logs `isValidSignature` gas |
| `testMalformedAndEmptyProofsReturnInvalid` | STARK | Corrupted multiproof, trailing byte, truncation, empty, 1 B, missing or unknown discriminant and zero-filled proof return `0xffffffff` on both raw and windowed council inputs |
| `testWrongDigestRosterAndPolicyReturnInvalid` | STARK | Wrong digest, roster, epoch, weighted vs count mode and windowed Safe-bound fixture digest return `0xffffffff` |
| `testCodehashDriftReturnsInvalid` | STARK | Always-true or erased code at the pinned address returns `0xffffffff` (with a valid window envelope on council). Identical code restores acceptance |
| `testRejectRotateEvenWithAcceptingVerifier` | Etched | A rotation tag fails even when the verifier returns true |
| `testVerifierFailureModesReturnInvalid` | Etched | Positive control with always-true code returns `0x1626ba7e`; revert, revert carrying `true`, empty return, noncanonical bool, extra word and out-of-gas loop return `0xffffffff` |
| `testSafeActionPreimageMatchesIndependentEncoding` | Wire | 448 B preimage (including `validAfter` and `validUntil`) and digest match an independent encoding |
| `testSafeIsValidSignatureAcceptsBoundWire` | Wire | Safe hash accepted with 16 B window prefix. README packing passes a mimic of the Safe 1.5.0 `v = 0` branch (not Safe code) |
| `testSafeBindingRejectsOtherHashSignerAndChain` | Wire | Other hash, other signer instance and other chain ID return `0xffffffff` |
| `testSafeValidityWindowEnforcement` | Wire | Inclusive `validAfter`/`validUntil` boundaries accepted; out-of-window, tampered header, short/unprefixed envelope, zero `validUntil`, and inverted window return `0xffffffff`; `type(uint64).max` accepted |
| `testDelegatedExecutionReturnsInvalid` | STARK + Wire | EIP-7702 delegated execution returns `0xffffffff` on both real STARK and Safe-bound wire proofs |

The mutation table is a manual mapping. No mutation tool was run.

| Mutation in `Safe9of12QuorumSigner.sol` | Killed by |
| --- | --- |
| Remove the codehash recheck in `_verify` | `testCodehashDriftReturnsInvalid` (always-true code would return the magic value) |
| Ignore `staticcall` success | `testVerifierFailureModesReturnInvalid` (revert carrying `true`) |
| Drop the `returndatasize() == 32` or `== 1` checks | `testVerifierFailureModesReturnInvalid` (extra word, noncanonical bool) |
| Revert instead of returning `0xffffffff` | `testMalformedAndEmptyProofsReturnInvalid`, `testVerifierFailureModesReturnInvalid` |
| Drop the empty-code or `0xef` constructor check | `testConstructorRejectsEmptyAndEfPrefixedCodeAndInvalidConfig` |
| Narrow the `0xef` check to `0xef01` or the 23-byte EIP-7702 designator | `testConstructorRejectsEmptyAndEfPrefixedCodeAndInvalidConfig` |
| Drop the `address(this) == SELF` delegation guard | `testDelegatedExecutionReturnsInvalid` |
| Reject every 23-byte runtime | `testConstructorRejectsEmptyAndEfPrefixedCodeAndInvalidConfig` |
| Drop the zero-root or policy validation | `testConstructorRejectsEmptyAndEfPrefixedCodeAndInvalidConfig` |
| Change threshold, capacity, mode or epoch bits in `safe9of12Policy` | `testCouncilPolicyWordIsNineOfSixteenCountMode` |
| Reorder or alter the statement-hash preimage | `testRealStarkProofAcceptedThroughCore` |
| Use the raw Safe hash as the digest | `testSafeIsValidSignatureAcceptsBoundWire`, `testWrongDigestRosterAndPolicyReturnInvalid` |
| Drop `address(this)` or `block.chainid` from the preimage | `testSafeActionPreimageMatchesIndependentEncoding`, `testSafeBindingRejectsOtherHashSignerAndChain` |
| Move `h` out of the `calldataHash` slot | `testSafeActionPreimageMatchesIndependentEncoding` |
| Skip timestamp or `validUntil == 0` checks in `_prepare` | `testSafeValidityWindowEnforcement` |
| Omit `validAfter` or `validUntil` from `actionPreimage` | `testSafeActionPreimageMatchesIndependentEncoding`, `testSafeValidityWindowEnforcement` |
| Accept `(0, 0)` or inverted windows in `actionPreimage` | `testSafeValidityWindowEnforcement` |
| Add the legacy `isValidSignature(bytes,bytes)` overload | `testSelectorsMatchCodebaseAndErc1271` (a deliberate change must update this pin) |
