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
alone does not secure an unverified owner address.

All three signers take `(adapter, rosterRoot, policy)` as immutable configuration.
Use the full [policy word](../PROFILE.md#statement-and-policy), including the epoch. Rotate by
replacing the signer in the consuming account. The [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271)
signature is the raw wire proof. A successful check returns `0x1626ba7e`.
Invalid proofs and failed verifier calls return `0xffffffff`.

## Safe transactions

Use **`ZeroDkgSafeTxSigner`** as one contract owner on a Safe that calls
`isValidSignature(bytes32,bytes)`, such as [Safe 1.5.0](https://github.com/safe-global/safe-smart-account/blob/v1.5.0/contracts/Safe.sol#L244-L253).
[Safe 1.4.1](https://github.com/safe-global/safe-smart-account/blob/v1.4.1/contracts/Safe.sol#L298)
uses the legacy bytes overload and needs a separate bridge.

1. Get the Safe transaction hash `h` for the intended chain, Safe and nonce.
2. Have members sign `owner.actionDigest(h)`. Generate a fresh quorum proof
   with wire discriminant `0` and the following execute preimage. Its Keccak-256
   hash is the digest. The signer address fills both address fields.

   ```solidity
   abi.encode(
       Wire.ACTION_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, rosterRoot, policy,
       uint64(0), address(owner), uint256(0), uint64(0), h, uint64(0), uint64(0)
   )
   ```

3. Check `owner.isValidSignature(h, proof)`. For a single contract signature,
   pack the Safe signatures field as
   `abi.encodePacked(bytes32(uint256(uint160(address(owner)))), uint256(65), uint8(0), uint256(proof.length), proof)`.
   With multiple owners, sort the static entries by owner address and adjust
   the offset to the proof length word from the start of the signatures data.

## Application digests

Use **`ZeroDkgErc1271DigestSigner`** for an application hash `h` that binds the
account, operation and nonce. Have members sign `owner.actionDigest(h)` and
call `owner.isValidSignature(h, proof)`. Use the Safe execute encoding above
with the application signer in both address fields and replace the `calldataHash`
slot with `keccak256(abi.encode(ERC1271_DIGEST_TAG, h))`, where
`ERC1271_DIGEST_TAG = keccak256("glaux.quorum.erc1271.digest.v1")`.
The outer tag remains `Wire.ACTION_TAG` and the discriminant remains `0`.
The application enforces replay protection.

## Zodiac and L2 security councils

Use **`SafeQuorumErc1271Signer`** when a module or council already computes
the canonical action digest. Pass it directly as `hash`. The adapter verifies
`keccak256(abi.encodePacked(Runtime.PROGRAM_ID, rosterRoot, hash, policy))`.
[QuorumWire](../contracts/src/QuorumWire.sol) requires the matching execute
or cancel preimage. For a native transaction hash use the Safe binding above.

The adapter receives an opaque digest. The consumer must select the operation
and compute the expected digest independently of the proof, as the
[controller](../contracts/src/ZeroDkgQuorumController.sol) does. For the same
chain, controller, roster, policy and nonce, use these distinct encodings.

```solidity
// Execute (wire discriminant 0). action is the full Controller.Action struct.
bytes32 executeDigest = keccak256(abi.encode(
    Wire.ACTION_TAG, block.chainid, controller, Runtime.PROGRAM_ID, rosterRoot, policy, action
));
// Cancel (wire discriminant 1).
bytes32 cancelDigest = keccak256(abi.encode(
    Wire.CANCEL_TAG, block.chainid, controller, Runtime.PROGRAM_ID, rosterRoot, policy,
    action.nonce, action.validUntil
));
```

Enforce validity windows and consume the nonce in the executor.
Signature validation alone neither executes an action nor prevents replay.
Check the module's signature API, calldata limits and verification gas budget.

The [end-to-end test](../contracts/test/SafeQuorumErc1271Signer.t.sol) uses the
100,177-byte [controller proof](../vectors/quorum/controller-execute.bin) for
direct digest verification and rejects that proof for cancellation. Tests of
synthetic cancellation, Safe and application preimages use
`QuorumWire.parse` and skip the STARK verification step.
