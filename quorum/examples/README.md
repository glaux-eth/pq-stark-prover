# Quorum contract signatures

**Unaudited research example. Do not use it to authorize real funds or upgrades.**

Deploy the [six-contract verifier](../README.md#six-contract-star-verifier-and-controller),
then deploy `ZeroDkgQuorumVerifierAdapter` with the hub address. Check the deployed
code before configuring the signer. The adapter advertises `IQuorumVerifier`
(`0xcf61b5e4`) through [ERC-165](https://eips.ethereum.org/EIPS/eip-165).
Each wrapper pins its dependency's runtime
code hash at deployment and rejects empty code or `0xef01`-prefixed delegation
indicators (including EIP-7702 `0xef0100`). A proxy can change implementation
without changing that hash. Each adapter and signer also records
`SELF = address(this)` and refuses delegated execution (`address(this) != SELF`)
as defense in depth, which disallows EIP-1167 minimal clones.

Before configuring any signer as a Safe owner, verify that the address has
non-empty code, does not start with `0xef01`, and matches the expected immutable
runtime bytecode for that deployment address and constructor arguments
(immutables, including `SELF`, are embedded in the bytecode). An EOA delegated
via EIP-7702 retains ECDSA and sender authority on Safe (`v = 27/28`, `v > 30`,
`v = 1`) and can re-delegate to custom code, so `SELF` on the canonical signer
alone does not secure an unverified owner address. [`delegated-owner/`](delegated-owner/README.md)
tests each of these paths and the configuration check.

All three signers take `(adapter, rosterRootHi, rosterRootLo, policy)` as immutable configuration.
Use the full [policy word](../PROFILE.md#statement-and-policy), including the epoch. Rotate by
replacing the signer in the consuming account. A successful [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271)
check returns `0x1626ba7e`. Invalid proofs, failed verifier calls and expired or invalid validity
windows return `0xffffffff`. The signers also reject rotation proofs (discriminant `2`).
The ERC-8569 adapter still supports rotation for controller callers.

## Choosing direct or STARK verification

Two contracts implement `IQuorumVerifier`. [`DirectSlhQuorumErc8569Verifier`](DirectSlhQuorumErc8569Verifier.sol)
checks one to four signatures individually. `ZeroDkgQuorumVerifierAdapter` checks one STARK proof
and costs less from five signers.

| Signers `k` | Direct `verifyQuorum` execution gas (measured, FIPS 205) | Direct total tx gas (measured exec + worst-case calldata) | STARK `controller.execute`, worst-case total gas | Lower gas |
| ---: | ---: | ---: | ---: | --- |
| 1 | 842,676 | 993,484 | 4,915,856 | Direct |
| 2 | 1,665,193 | 1,945,809 | 4,915,856 | Direct |
| 3 | 2,513,628 | 2,924,052 | 4,915,856 | Direct |
| 4 | 3,338,992 | 3,879,224 | 4,915,856 | Direct |
| 5 | — (rejected; `MAX_THRESHOLD = 4`) | ~4,850,000+ | 4,915,856 | STARK (`t* = 5` crossover) |

The direct execution column is measured directly in
[`DirectSlhQuorum.t.sol`](direct-slh/DirectSlhQuorum.t.sol) against the pinned 2,058-byte
`GlauxSlhVerifier` runtime bytecode and four real OpenSSL 3.6.4 FIPS 205 `SLH-DSA-SHA2-128s`
signatures (Prague and Osaka identical). The direct total column adds `21,000 + k × 16 × 8,113`
for intrinsic base gas and worst-case non-zero calldata (`8,113` bytes per record), excluding the
outer consumer wrapper. The STARK column takes
the [two-approval capacity-16 fixture](../README.md#proof-and-transaction-size) as constant in `k` and
includes the controller. The direct contract rejects thresholds above four.

### Direct verifier

Deploy it with the address of an [`ISlhDsaVerifier`](ISlhDsaVerifier.sol) exposing
`verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)` for pure
FIPS 205 `SLH-DSA-SHA2-128s` (matching `GlauxSlhVerifier.sol`). The contract pins the runtime code
hash of that immediate dependency.

- **Policy.** The same version-1 [policy word](../PROFILE.md#statement-and-policy) in count mode, with
  threshold 1 to 4. Weighted policies return `false`.
- **Proof.** Exactly `k` records of 8,113 bytes with strictly increasing roster indices:
  `uint8 index || bytes32 publicKey || bytes32[7] siblings || signature`. Siblings run from leaf to root.
- **Roster.** `rosterRoot` is the root of a 128-leaf Keccak-256 tree. An occupied leaf is
  `keccak256(abi.encode(LEAF_TAG, publicKey))`, an empty leaf is zero and a node is `keccak256(left || right)`.
  **It differs from the STARK roster commitment**, so moving between the two verifiers needs a new root
  and fresh approvals. A key enrolled at two indices counts once per proof.
- **Message.** Each member signs the raw 32-byte `actionDigest`.
- **Window and replay.** `IQuorumVerifier` has no time or nonce input. The consumer must bind the chain,
  account, roster, policy, nonce and window in `actionDigest`, then enforce the window and consume the nonce.
- **Privacy.** The proof publishes who signed.

The signers below require the STARK wire format and a 48-byte Poseidon2 root, so they do not accept direct proofs.

The [tests](direct-slh/DirectSlhQuorum.t.sol) cover both stubbed quorum edge cases and real
end-to-end FIPS 205 verification (`k = 1..4`, bit-flip rejection, wrong-digest rejection) against
the 2,058-byte `GlauxSlhVerifier` runtime fixture under `direct-slh/fixtures/`. Follow the
[offline reproduction steps](../README.md#offline-reproduction) first, then run from the repository root.

```sh
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/direct-slh \
  forge test --offline --out quorum/target/direct-slh-out --cache-path quorum/target/direct-slh-cache \
  --match-path 'quorum/examples/direct-slh/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/direct-slh \
  forge test --offline --out quorum/target/direct-slh-out-osaka --cache-path quorum/target/direct-slh-cache-osaka \
  --match-path 'quorum/examples/direct-slh/*.t.sol' -vv
python3 quorum/scripts/check_example_runtime.py direct-slh
```

## Safe transactions

Use **`ZeroDkgSafeTxSigner`** as one contract owner on a Safe that calls
`isValidSignature(bytes32,bytes)`, such as [Safe 1.5.0](https://github.com/safe-global/safe-smart-account/blob/v1.5.0/contracts/Safe.sol#L244-L253).
[Safe 1.4.1](https://github.com/safe-global/safe-smart-account/blob/v1.4.1/contracts/Safe.sol#L298)
uses the legacy bytes overload and needs a separate bridge.

1. Get the Safe transaction hash `h` for the intended chain, Safe and nonce, and choose
   `(validAfter, validUntil)`. Zero `validUntil` is always rejected; set
   `validUntil = type(uint64).max` for explicit non-expiring approvals (such as pre-signed
   emergency actions).
2. Have members sign `owner.actionDigest(h, validAfter, validUntil)` (calling single-argument
   `actionDigest(bytes32)` reverts with `WindowRequired()`). Generate a fresh quorum proof
   with wire discriminant `0` and the following execute preimage. Its Keccak-256
   hash is the digest. The signer address fills both address fields.

   ```solidity
   abi.encode(
       Wire.ACTION_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, rosterRootHi, rosterRootLo, policy,
       uint64(0), address(owner), uint256(0), uint64(0), h, validAfter, validUntil
   )
   ```

3. Wrap the wire proof with the 16-byte big-endian window prefix:
   `bytes memory sig = abi.encodePacked(validAfter, validUntil, proof);`
   and check `owner.isValidSignature(h, sig)`. The signer verifies
   `validUntil != 0 && validAfter <= block.timestamp <= validUntil` and hashes
   `(validAfter, validUntil)` into the preimage so the window cannot be altered without
   re-signing. For a single contract signature, pack the Safe signatures field as
   `abi.encodePacked(bytes32(uint256(uint160(address(owner)))), uint256(65), uint8(0), uint256(sig.length), sig)`.
   With multiple owners, sort the static entries by owner address and adjust
   the offset to the signature length word from the start of the signatures data.

## Application digests

Use **`ZeroDkgErc1271DigestSigner`** for an application hash `h` that binds the
account, operation and nonce. Have members sign `owner.actionDigest(h, validAfter, validUntil)`
and call `owner.isValidSignature(h, abi.encodePacked(validAfter, validUntil, proof))`.
Use the Safe execute encoding above with the application signer in both address fields,
the same `(validAfter, validUntil)` fields, and replace the `calldataHash`
slot with `keccak256(abi.encode(ERC1271_DIGEST_TAG, h))`, where
`ERC1271_DIGEST_TAG = keccak256("glaux.quorum.erc1271.digest.v1")`.
The outer tag remains `Wire.ACTION_TAG` and the discriminant remains `0`.
The application enforces replay protection.

## Zodiac and L2 security councils

Use **`SafeQuorumErc1271Signer`** when an executor or module already computes
the canonical action digest (including its own validity window and nonce) and
forwards the raw wire proof as `signature`. Pass the digest directly as `hash`.
The adapter checks that the first 48 proof bytes hash to the configured ERC-8569 commitment and verifies
`keccak256(abi.encodePacked(Runtime.PROGRAM_ID, rosterRootHi, rosterRootLo, hash, policy))`.
[QuorumWire](../contracts/src/QuorumWire.sol) requires the matching execute
or cancel preimage. For a native transaction hash use the Safe binding above.

The adapter receives an opaque digest. The consumer must select the operation
and compute the expected digest independently of the proof, as the
[controller](../contracts/src/ZeroDkgQuorumController.sol) does. For the same
chain, controller, roster, policy and nonce, use these distinct encodings.

```solidity
// Execute (wire discriminant 0). action is the full Controller.Action struct.
bytes32 executeDigest = keccak256(abi.encode(
    Wire.ACTION_TAG, block.chainid, controller, Runtime.PROGRAM_ID, rosterRootHi, rosterRootLo, policy, action
));
// Cancel (wire discriminant 1).
bytes32 cancelDigest = keccak256(abi.encode(
    Wire.CANCEL_TAG, block.chainid, controller, Runtime.PROGRAM_ID, rosterRootHi, rosterRootLo, policy,
    action.nonce, action.validUntil
));
```

Enforce validity windows and consume the nonce in the executor.
Signature validation alone neither executes an action nor prevents replay.
Check the module's signature API, calldata limits and verification gas budget.
Note that `ZeroDkgSafeTxSigner` and `ZeroDkgErc1271DigestSigner` read `block.timestamp`,
which is disallowed under [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) `validateUserOp`
validation rules; ERC-4337 accounts should use `SafeQuorumErc1271Signer` (which stays
timestamp-free) and return packed validity bounds through `validationData`.

The [end-to-end test](../contracts/test/SafeQuorumErc1271Signer.t.sol) uses the
103,993-byte [controller proof](../vectors/quorum/controller-execute.bin) for
direct digest verification and rejects that proof for cancellation. Tests of
synthetic cancellation, Safe and application preimages use
`QuorumWire.parse` and skip the STARK verification step.
