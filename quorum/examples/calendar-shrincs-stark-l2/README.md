# Calendar-SHRINCS C16 on ERC-8569

**EXPERIMENTAL / PROTOTYPE / NON-NIST.** This unaudited transparent profile exposes the keys, count and envelope modes. It has no zero-knowledge guarantee. Do not use it to authorize funds.

Every member of the exact roster must sign. The policy word is a big-endian uint256 from 1 through 16 equal to the roster size. Keys must be strictly increasing in raw byte order, and no two keys may share a master root: a fallback envelope verifies against the master root alone, so a shared root would let one fallback signature fill two slots. The proof repeats the last approval to fill the unused slots. Repeated slots add no votes. Weighted and subset voting are outside this profile.

The host account must supply the enrolled roster root, policy and intended action independently. Deploy with a domain hash that commits to the chain and host account. Include an account nonce and expiry in the action and enforce them on consumption. **Fast-path replay prevention and epoch tracking belong to the host account outside stateless ERC-8569.** The proof does not disclose the epoch, replica or leaf. An account needing leaf-level checks must arrange an independently authenticated state mechanism. Signers must prevent one-time key reuse.

## Statement and wire

All tags are literal ASCII without a terminator. H denotes Keccak-256 and concatenation uses no length prefixes.

```text
PROGRAM_ID       = H("glaux.quorum.calendar-shrincs.l2.v1")
key              = calendar_p[20] || R_master[20]
commitment       = H("glaux.calendar-shrincs.key.v1" || key)
rosterRoot       = H("glaux.calendar-shrincs.roster.v1" || 05 || count_u8 || commitments)
prefix           = 05 || PROGRAM_ID || domainHash || rosterRoot || actionDigest || policyWord
signedDigest     = H("glaux.calendar-shrincs.approval.v1" || prefix)
header           = prefix || keys || modes
publicInputsHash = H(header)
wire             = header || publicInputsHash || fixedRoot[48] || K384 multiproof
```

The 161-byte prefix contains the scheme byte and five 32-byte words. The keys occupy 40 bytes each, followed by one mode byte per key. Both fast (01) and fallback (02) bind the same enrollment commitment. The fallback signature verifier uses the master root, while the seed is bound through the roster, signed digest and public words. Changing modes changes the header and the public words.

The recursive L0 profile commits both fixed schedules with 32,768 rows, including idle rows for fast signatures. A Boolean selector derived from the mode chooses a complete schedule. Each slot contains the eighteen little-endian uint32 limbs of key and signed digest followed by mode and scheme. The recursive verifier checks the child transcript, quotient identity, authenticated openings, DEEP evaluations and FRI folds. L1a groups four approvals, L1b groups four L1a proofs and L2 verifies one L1b proof. K384 absorbs the domain in the key prefix, then publicInputsHash, the 320 field elements as big-endian uint64 values and the main root.

## Deployment

Deploy CalendarShrincsL2AirEval, then CalendarShrincsL2Verifier with the evaluator address, expected domain hash and trusted 192-byte deployment key, then CalendarShrincsStarkErc8569Adapter with the verifier. The FRI library is internal. The deployment key contains four 48-byte values in order, the K384 prefix, outer fixed root, L1b fixed root and L1b transcript prefix. The last two encode six big-endian Goldilocks limbs each. Derive this key independently with Verifier::preprocess and authenticate its Keccak-256 against keyHash before enrollment. An arbitrary deployer can choose another key or domain. Authenticate the verifier implementation as well. The adapter checks the program ID and pins the deployed verifier code hash including immutables. The verifier pins the evaluator runtime using the compiler's runtimeCode.

## Offline verification

Run from the repository root with the pinned Rust toolchain, Foundry and cached solc 0.8.30. The fixture run is CPU and memory intensive. It creates a mixed two-signer proof and deployment key under quorum/vectors/quorum. The second run independently recomputes preprocessing and verifies both files.

```sh
sh quorum/scripts/verify_calendar_shrincs_l2.sh
```

The [verification script](../../scripts/verify_calendar_shrincs_l2.sh) lists each command. To regenerate the Solidity evaluator, run `cargo run --locked --offline --release -p calendar-shrincs-recursion --example calendar_codegen`. This step requires no proving. The gas tests measure execution with vm.lastCallGas and report the larger of ordinary transaction gas and the EIP-7623 floor, plus remaining Osaka headroom. The target is below 16,770,000 gas. The runtime checker compares compiler artifacts across Prague and Osaka, enforces 24,576 bytes per runtime and rejects CLZ instructions.
