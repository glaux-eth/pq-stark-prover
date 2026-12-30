# Quorum contract signatures

**Unaudited research examples for local testing and testnets only.**

Deploy the [six-contract verifier](../README.md#six-contract-star-verifier-and-controller),
then deploy `ZeroDkgQuorumVerifierAdapter` with the hub address. Check the deployed
code before configuring the signer. The adapter advertises `IQuorumVerifier`
(`0xcf61b5e4`) through [ERC-165](https://eips.ethereum.org/EIPS/eip-165).
Each wrapper pins its dependency's runtime
code hash at deployment and rejects empty code and all `0xef`-prefixed bytecode,
including EIP-7702 `0xef0100` and future `0xef`-prefixed indicators. A proxy can change implementation
without changing that hash. Each adapter and signer also records
`SELF = address(this)` and refuses delegated execution (`address(this) != SELF`)
as defense in depth, which disallows EIP-1167 minimal clones.

Before configuring any signer as a Safe owner, verify that the address has
non-empty code, does not start with `0xef`, and matches the expected immutable
runtime bytecode for that deployment address and constructor arguments
(immutables, including `SELF`, are embedded in the bytecode). An EOA delegated
via EIP-7702 retains ECDSA and sender authority on Safe (`v = 27/28`, `v > 30`,
`v = 1`) and can re-delegate to custom code, so `SELF` on the canonical signer
alone does not secure an unverified owner address. [`delegated-owner/`](delegated-owner/README.md)
tests each of these paths and the configuration check.

All three signers take `(adapter, rosterRootHi, rosterRootLo, policy)` as immutable configuration.
Use the full [policy word](../PROFILE.md#statement-and-policy), including the epoch. Rotate by
replacing the signer in the consuming account. A successful [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271)
check returns `0x1626ba7e`. Invalid proofs and failed verifier calls return `0xffffffff`.
The signers also reject rotation proofs (discriminant `2`).
The ERC-8569 adapter still supports rotation for controller callers.

Only the two windowed signers, `ZeroDkgSafeTxSigner` and `ZeroDkgErc1271DigestSigner`, check
`validAfter` and `validUntil`. They return `0xffffffff` for expired, not-yet-valid or invalid windows.
**The raw `SafeQuorumErc1271Signer` ignores validity windows.** It keeps returning `0x1626ba7e`
for a valid proof after the `validUntil` in its preimage has passed, so its caller must enforce the window.

## Choosing direct or STARK verification

Six direct suites verify individual signatures through `IQuorumVerifier`.
[SLH-DSA-SHA2-128s](#direct-slh-dsa-sha2-128s-verifier) supports up to four signatures
and [leanSPHINCS-160](#direct-leansphincs-160-verifier) supports up to twelve.
The other in-tree suites cover [Falcon-512](direct-falcon512/README.md),
[ML-DSA-65](direct-mldsa65/README.md), [Calendar-SHRINCS](direct-calendar-shrincs/README.md)
and [leanXMSS](direct-lean-xmss/README.md).
`ZeroDkgQuorumVerifierAdapter` checks one STARK proof for the cubic SLH-DSA quorum.
The quartic profiles have their own adapters.
[Six-scheme comparison](../../docs/pq-signature-comparison.md) · [Quartic adapters](../README.md#cryptographic-assumptions)

### Direct SLH-DSA-SHA2-128s verifier

| Signers `k` | Direct `verifyQuorum` execution gas (measured, FIPS 205) | Direct fixture transaction gas (estimated) |
| ---: | ---: | ---: |
| 1 | 857,961 | 1,014,645 |
| 2 | 1,641,870 | 1,928,602 |
| 3 | 2,548,376 | 2,964,644 |
| 4 | 3,369,132 | 3,915,448 |

The direct execution column is measured directly in
[`DirectSlhQuorum.t.sol`](direct-slh/DirectSlhQuorum.t.sol) against the pinned 2,058-byte
`GlauxSlhVerifier` runtime bytecode. The fixture contains one action hash, four test public keys and
ten OpenSSL 3.6.4 FIPS 205 `SLH-DSA-SHA2-128s` signatures, grouped by the four threshold policies.
Prague and Osaka give identical measurements.

The direct transaction estimate uses the measured execution gas, 21,000 base gas, 2,500 gas for
cold access to the signature verifier, and 16 gas per byte of full ABI calldata. The calldata
length is `164 + 32 × ceil((32 + 8,113 × k) / 32)` bytes, including the selector, argument
head, proof length, proof header and padding. The estimate prices every calldata byte as nonzero
and covers a call to `verifyQuorum` itself. Consumer execution and signature-dependent gas vary.

The [two-approval capacity-16 STARK controller fixture](../contracts/test/QuorumFullE2E.t.sol)
measures 3,204,345 execution gas on this tree, including verification (`3,090,127` gas) and the
target call; pricing all 104,388 calldata bytes as nonzero with no refund gives 4,895,553 gas
(`4,880,021` gas with the actual calldata byte mix and 2,800-gas refund). The top-level
[README](../../README.md#zero-dkg-stark-quorum), [quorum README](../README.md#proof-and-transaction-size),
and [comparison script](../scripts/bench_quorum_comparison.py) hold the earlier `v0.5.1` baseline
fixed (`3,110,749` verify, `3,224,648` execute, `4,915,856` worst-case tx), before the
−20,622-gas verifier Horner optimization and +319-gas `TargetHasNoCode()` check. The direct
SLH-DSA contract caps the threshold at four.

Deploy [`DirectSlhQuorumErc8569Verifier`](DirectSlhQuorumErc8569Verifier.sol) with the address of a
stateless [`ISlhDsaVerifier`](ISlhDsaVerifier.sol) exposing
`verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)` for pure
FIPS 205 `SLH-DSA-SHA2-128s` (matching `GlauxSlhVerifier.sol`). The contract pins the runtime code
hash of that immediate dependency.

- **Policy.** The same version-1 [policy word](../PROFILE.md#statement-and-policy) in count mode, with
  threshold 1 to 4. Weighted policies return `false`.
- **Proof.** A 32-byte application `actionHash` followed by exactly `k` records of 8,113 bytes
  with strictly increasing roster indices. Each record encodes
  `uint8 index || bytes32 publicKey || bytes32[7] siblings || signature`. Siblings run from leaf to root.
- **Roster.** `rosterRoot` is the root of a 128-leaf Keccak-256 tree. An occupied leaf is
  `keccak256(0x00 || publicKey)`, an empty leaf is zero and a node is `keccak256(left || right)`.
  Leaf and internal-node preimages are 33 and 64 bytes, respectively.
  **It differs from the STARK roster commitment**, so moving between the two verifiers needs a new root
  and fresh approvals. A key enrolled at two indices counts once per proof.
- **Message.** Each member signs the raw 32-byte `actionDigest` returned by
  `actionDigestFor(rosterRoot, policy, actionHash)`. It commits to the roster, the full policy word
  (including its epoch and capacity), and the application action hash. The verifier checks the digest
  against the proof header before verifying signatures.
- **Window and replay.** The consumer derives `actionHash` from the intended action, chain,
  account, nonce and validity window. It enforces the window and consumes the nonce.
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

### Direct leanSPHINCS-160 verifier

**leanSPHINCS-160 is not FIPS 205.** Its keys, signatures and signed messages differ from
SLH-DSA-SHA2-128s. This unaudited example is for local tests and testnets only.

Deploy `LeanSphincs160Verifier` from
[glaux-eth/leansphincs-verifier v0.1.0](https://github.com/glaux-eth/leansphincs-verifier/tree/v0.1.0)
(commit [`0eb0606`](https://github.com/glaux-eth/leansphincs-verifier/tree/0eb0606e20996f516eb9a27f91c201432b1af5bf))
with its pinned Solidity 0.8.28 settings. Pass its address to
[`DirectLeanSphincsQuorumErc8569Verifier`](DirectLeanSphincsQuorumErc8569Verifier.sol).
The wrapper uses a [Solidity 0.8.30 interface](ILeanSphincsVerifier.sol) and pins the supplied
runtime code hash. Check that the supplied address has the expected code before deployment.

| Signers `k` | Proof bytes | Full ABI calldata bytes | Measured `verifyQuorum` execution gas | Worst-case transaction gas (EIP-7623) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 7,069 | 7,236 | 103,361 | 310,440 |
| 2 | 14,106 | 14,276 | 204,431 | 592,040 |
| 4 | 28,180 | 28,356 | 407,383 | 1,155,240 |
| 9 | 63,365 | 63,556 | 920,029 | 2,563,240 |

The [tests](direct-leansphincs/DirectLeanSphincsQuorum.t.sol) measure execution gas with a warm
signature verifier and 12 enrolled keys, excluding the transaction base cost and calldata.
The worst-case transaction gas column prices every byte of full ABI calldata
(`164 + 32 × ceil((32 + 7,037 × k) / 32)` bytes) as nonzero under
[EIP-7623](https://eips.ethereum.org/EIPS/eip-7623):
`max(21,000 + 2,500 + 16 × calldata + execution, 21,000 + 40 × calldata)`,
where 2,500 gas covers cold access to the signature verifier. Because leanSPHINCS-160 execution
is cheaper than 24 gas per calldata byte, the EIP-7623 floor (`21,000 + 40 × calldata`) binds
at every `k` above (versus 242,637; 456,347; 884,579; and 1,960,425 standard gas before the floor).
Consumer execution and zero-byte calldata savings vary.
Prague and Osaka give identical measurements and identical wrapper bytecode (3,421 bytes).
Both use the same pinned 5,692-byte signature verifier. Its Solidity 0.8.28 build targets
Prague in both profiles. The Solidity 0.8.30 wrapper targets each fork separately.

- The version-1 [policy word](../PROFILE.md#statement-and-policy) must select count mode and
  a threshold from 1 through 12.
- The proof starts with a 32-byte `actionHash` followed by exactly `k` records of 7,037 bytes.
  Each record packs a one-byte index, a 40-byte public key (public seed and hypertree root),
  seven 32-byte siblings from leaf to root and a 6,772-byte signature.
- The 128-leaf Keccak-256 tree uses zero for empty leaves, `keccak256(0x00 || publicKey)`
  for occupied leaves and `keccak256(left || right)` for internal nodes. The preimages are
  41 and 64 bytes respectively. The wrapper checks every path, strictly increasing indices
  in `0..127` and distinct public keys before calling the signature verifier.
- Compute `actionDigest = keccak256(abi.encode(ACTION_TAG, rosterRoot, policy, actionHash))`
  with `ACTION_TAG = keccak256("glaux.quorum.direct.leansphincs.action.v1")`.
  Each member signs the 40 bytes `"CALSHR01" || actionDigest`. Pass the 32-byte digest to
  `verifyQuorum`. The signature verifier supplies the prefix internally.
- The consumer binds the action, chain, account, nonce and validity window in `actionHash`,
  enforces the window and consumes the nonce. The proof reveals the signers.

The [fixtures](direct-leansphincs/fixtures/) use the verifier and test signer from
`glaux-eth/leansphincs-verifier` `v0.1.0`
([commit `0eb0606`](https://github.com/glaux-eth/leansphincs-verifier/tree/0eb0606e20996f516eb9a27f91c201432b1af5bf)).
The tests pin the runtime by Keccak-256 and check the upstream known-answer vector
(`pk || digest || sig` from `test/fixtures/upstream_leansphincs_kat.json`).
The quorum fixture contains `keccak256("example action hash")`, twelve public keys and
sixteen signatures grouped by `k = 1, 2, 4, 9`. For index `i` from 0 through 11, the release's
`LeanSphincsTestSigner.keygen` takes `keccak256(abi.encode("quorum fixture", uint256(i)))` and
`bytes20(uint160(i + 1))`. The first `k` keys sign each group's digest at capacity 16 and epoch 1.
These deterministic test keys are insecure. Never use them outside tests.

After the [offline preparation](../README.md#offline-reproduction), run both profiles from the repository root.

```sh
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/direct-leansphincs \
  forge test --offline --out quorum/target/direct-leansphincs-out --cache-path quorum/target/direct-leansphincs-cache \
  --match-path 'quorum/examples/direct-leansphincs/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/direct-leansphincs \
  forge test --offline --out quorum/target/direct-leansphincs-out-osaka --cache-path quorum/target/direct-leansphincs-cache-osaka \
  --match-path 'quorum/examples/direct-leansphincs/*.t.sol' -vv
python3 quorum/scripts/check_example_runtime.py direct-leansphincs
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
validation rules. ERC-4337 accounts should use `SafeQuorumErc1271Signer`, which stays
timestamp-free, and return the bounds committed in the signed digest through `validationData`.

The signed bounds are `uint64`, but `validationData` packs them as `uint48`. Check them before packing.

- **Reject `validUntil == 0`.** ERC-4337 reads zero as "never expires". The controller treats
  it as already expired.
- **Reject `validUntil > type(uint48).max`, or clamp it to `type(uint48).max`.** A bare
  `uint48` cast turns `1 << 48` into `0`, which makes the approval permanent.
- **Reject `validAfter > validUntil`.** With the checks above, this also keeps `validAfter`
  from being truncated to an earlier time.

```solidity
// uint64 validAfter and validUntil come from the signed action.
require(validUntil != 0 && validUntil <= type(uint48).max && validAfter <= validUntil, "invalid window");
validationData = (uint256(validAfter) << 208) | (uint256(validUntil) << 160) | (signatureValid ? 0 : 1);
```

**Public mempool limit.** STARK verification uses about 3.1M gas and a 104 KB proof, well above the
ERC-7562 limits on validation gas and UserOperation size. Do not expect public-mempool bundlers to accept
these operations. Use a private bundler that accepts these sizes, or call the controller or Safe directly.

The [end-to-end test](../contracts/test/SafeQuorumErc1271Signer.t.sol) uses the
103,993-byte [controller proof](../vectors/quorum/controller-execute.bin) for
direct digest verification and rejects that proof for cancellation. Tests of
synthetic cancellation, Safe and application preimages use
`QuorumWire.parse` and skip the STARK verification step.
