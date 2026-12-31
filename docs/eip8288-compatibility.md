# EIP-8288 draft compatibility

The adapter exposes four independent profiles. Each is tied to a revision in the
[upstream lock](../vectors/eip8288/upstream-lock.json).

| Profile | Status | Scope |
| --- | --- | --- |
| EIP-8288 master | Vector-tested | Mode 5 frame validation, 96-byte dependencies, zero-hash resolution, gas, and wrapper coverage |
| PR #13057 | Vector-tested | Proof and stripped frame encodings, EIP-8141 SSZ commitments, exact stripped coverage, and block commitments |
| PR #12667 | Vector-tested | Verification-key identifier from a 32-byte Lean program commitment |
| PR #12323 | Vector-tested model | Canonical union, discards, and sample checks against supplied circuit bounds |

Master reserves scheme `0x11` and leaves `DEPS_HASH` and `AGGREGATED_VK` open.
Its illustrative leanSTARK test case requires a future scheme definition. The
master frame requires an absent target. The separately pinned EIP-8141 proof
frame uses a 20-byte target and reserves different flag values. The adapter
handles the master fields directly and supplies SSZ commitments for the proof
frame profile. See the [wire format](eip8288-wire-format.md).

PR #13057 pins leanVM protocol version 18 and bindings `bindings-v0.27.1` at
`5ebc83c62aed819877eefaab43a8cb0d7f06f6cc`. The diff requires activation
conformance for the public key, signature parameters, and proof length. It
provides a stripped transaction fixture and dependency digest examples. These
vectors cover the wire and commitment layers. Signature and aggregate
acceptance against the pinned bindings still requires conformance testing.
The adapter's block verifier callback expects a backend that verifies the bare
aggregate against the exact claims supplied by the adapter.

## leanSPHINCS parameters

The [local core](../lean-sphincs/crates/lean-sphincs-core/src/lib.rs) follows
`ethereum/lean-sphincs` at `d06a1ad1`. Its 40-byte public key, 40-byte message,
and 6,772-byte signature have the widths required by PR #13057. The key is
`PK.seed[20] || PK.root[20]`. The core prepends
`FRAME = b"\x00\x12leanSPHINCS:160-v1"` to the message within its message-digest
preimage. The PR supplies claim and signature lengths and delegates parameter
agreement to activation conformance. The pinned EIP-8141 text refers to the
formal verifier at `27c690a43fef4df2077002ab50bbbd0fd5c79f49` and describes
Keccak-256. Width agreement and this reference are insufficient to establish
equivalent framing and signature acceptance.

The local `DomainPad::Keccak256` default uses suffix `0x01`.
`DomainPad::Shake256` selects `0x1f` for the local alternate profile.
The PR's SSZ layer uses SHAKE256/320 for transaction commitments. The leanSPHINCS
verifier's hash domain is a separate parameter.

[`QuorumStatement::new`](../lean-sphincs/crates/lean-sphincs-quorum/src/bridge.rs)
constructs the application message `"CALSHR01" || action_digest[32]`.
`QuorumStatement::from_message_40` copies message bytes `0..8` into
`message_prefix` and bytes `8..40` into `action_digest`, preserving all 40 bytes and
the caller's selected padding mode. For a PR #13057 zero-message claim, first
resolve the sentinel to the transaction's wide signature hash and pass that raw
40-byte message to the bridge. Application policy and roster binding still apply.

## Verification-key identity

The [local deployment manifest](../vectors/eip8288/committed-vk/local-manifest.json)
records Compact and Smoke deployment-key widths and file hashes. The
`program_commitment` and `eip8288_vk_hash` fields are null for these entries.
The PR #12667 API derives an identifier for an externally constructed Lean
commitment. Lean program construction, opening authentication and proof
verification require the pinned proof system.
