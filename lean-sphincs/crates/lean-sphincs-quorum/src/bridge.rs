//! Public-input bridge binding `(roster_root, action_digest, policy_word, signer_index, pk_40b)`
//! into `lean-sphincs-air` L0 public inputs (`[Fp; 14]`) and `lean-sphincs-recursion` L1a groups.

use alloc::{boxed::Box, vec::Vec};
use lean_sphincs_air::{
    DomainPad, LeanSphincsProof, PUBLIC_INPUTS_LEN, prove_lean_sphincs_l0, public_words,
};
use lean_sphincs_core::verify_with_pad;
use lean_sphincs_recursion::{
    BatchStatement, L0Statement, L1a, LeanSphincsL0Transcript, Pair, Profile, bridge_gate,
};
use pq_field::Fp;
use pq_hash::{keccak256, poseidon2_w12::Poseidon2W12Sponge};
use stark_core::Air;

use crate::{
    encoding::{
        DigestBytes, Hash, KeyEncodingError, LEAN_MSG_LEN, LEAN_PK_LEN, LEAN_SIG_LEN, Mode, Policy,
        PolicyError, PublicKey40, ROSTER_SIZE, SCHEME_ID_LEAN_SPHINCS, SIGNING_PREFIX, Word32,
        decode_hash, encode_hash, program_id, signing_message, w32, w40,
    },
    roster::{MembershipPath, dummy_key_id, key_id},
};

/// Poseidon2-W12 domain tag for a single signer's L0->L1a quorum bridge claim.
pub const LEAN_BRIDGE_CLAIM_TAG: u32 = 0x514c_0205;
/// Poseidon2-W12 domain tag for a 4-slot L1a quorum group summary.
pub const LEAN_GROUP_SUMMARY_TAG: u32 = 0x514c_0206;
/// Number of child slots folded by one `lean_sphincs_recursion::L1a` proof.
pub const L1A_SLOT_COUNT: usize = 4;
/// Public inputs exposed by one `lean_sphincs_recursion::L1a` proof (`4 * 14 = 56`).
pub const L1A_PUBLIC_INPUTS_LEN: usize = L1a::PUBLIC_INPUTS_LEN;

const _: () = assert!(L1A_PUBLIC_INPUTS_LEN == L1A_SLOT_COUNT * PUBLIC_INPUTS_LEN);

#[derive(Debug, Eq, PartialEq)]
pub enum QuorumError {
    KeyEncoding(KeyEncodingError),
    NoncanonicalRosterRoot,
    ZeroRosterRoot,
    InvalidPolicy(PolicyError),
    EmptyApprovals,
    ExceedsCapacity {
        approvals: usize,
        capacity: u8,
    },
    InvalidWeight {
        signer_index: u8,
        weight: u32,
    },
    DummyKeyRejected,
    ZeroKeyId,
    SignerIndexOutOfRange(u8),
    SignerIndexPathMismatch {
        expected: u8,
        path_index: u8,
    },
    UnenrolledSigner {
        signer_index: u8,
    },
    DuplicateSignerIndex(u8),
    DuplicateSignerKey,
    NonMonotonicKeyOrder,
    InvalidSignature {
        signer_index: u8,
    },
    L0ProofFailed {
        signer_index: u8,
        error: stark_core::Error,
    },
    /// The submitted L0 proof does not use `Profile::Recursive`.
    UnsupportedL0Profile {
        signer_index: u8,
        profile: Profile,
    },
    L0PublicInputsMismatch,
    BridgeDigestMismatch,
    ThresholdNotMet {
        achieved: u64,
        required: u64,
    },
    GroupCountMismatch {
        expected: usize,
        actual: usize,
    },
    GroupSummaryMismatch,
    BatchHashMismatch,
    CertificateDigestMismatch,
    WeightOverflow,
}

impl From<KeyEncodingError> for QuorumError {
    fn from(value: KeyEncodingError) -> Self {
        Self::KeyEncoding(value)
    }
}

impl From<PolicyError> for QuorumError {
    fn from(value: PolicyError) -> Self {
        Self::InvalidPolicy(value)
    }
}

/// Canonical `SCHEME_ID = 0x02` Zero-DKG Quorum statement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuorumStatement {
    /// 48-byte canonical six-limb Poseidon2-W12 `LeanRoster` root.
    pub roster_root: DigestBytes,
    /// 8-byte domain prefix prepended to `action_digest` to form the 40-byte
    /// `leanSPHINCS-160` message (canonical default: `b"CALSHR01"`).
    pub message_prefix: [u8; 8],
    /// 32-byte ERC-8569 quorum action digest.
    pub action_digest: Word32,
    /// 32-byte version-1 policy word.
    pub policy_word: Word32,
    /// Hash domain suffix (`Keccak256` `0x01` or `Shake256` `0x1F`).
    pub pad: DomainPad,
}

impl QuorumStatement {
    /// Construct a statement using the canonical `"CALSHR01"` 8-byte prefix.
    pub fn new(
        roster_root: DigestBytes,
        action_digest: Word32,
        policy_word: Word32,
        pad: DomainPad,
    ) -> Self {
        Self {
            roster_root,
            message_prefix: SIGNING_PREFIX,
            action_digest,
            policy_word,
            pad,
        }
    }

    /// Construct a statement with an explicit 8-byte message prefix.
    pub fn with_message_prefix(
        roster_root: DigestBytes,
        message_prefix: [u8; 8],
        action_digest: Word32,
        policy_word: Word32,
        pad: DomainPad,
    ) -> Self {
        Self {
            roster_root,
            message_prefix,
            action_digest,
            policy_word,
            pad,
        }
    }

    /// Construct a statement directly from a 40-byte `leanSPHINCS-160` message
    /// (e.g., an EF `PR #90` known-answer vector), splitting it into
    /// `(message[..8], message[8..40])` without altering any byte.
    pub fn from_message_40(
        roster_root: DigestBytes,
        message: &[u8; LEAN_MSG_LEN],
        policy_word: Word32,
        pad: DomainPad,
    ) -> Self {
        let mut message_prefix = [0u8; 8];
        let mut action_digest = [0u8; 32];
        message_prefix.copy_from_slice(&message[..8]);
        action_digest.copy_from_slice(&message[8..]);
        Self {
            roster_root,
            message_prefix,
            action_digest,
            policy_word,
            pad,
        }
    }

    /// Full 40-byte `leanSPHINCS-160` signed message (`message_prefix || action_digest`).
    pub fn signing_message(&self) -> [u8; LEAN_MSG_LEN] {
        signing_message(&self.message_prefix, &self.action_digest)
    }

    /// Seven canonical Goldilocks limbs matching `lean_sphincs_air::public_words()[7..14]`.
    pub fn action_words(&self) -> [Fp; 7] {
        w40(&self.signing_message())
    }

    /// Six canonical Goldilocks limbs matching `quorum-air::encoding::w32(policy_word)`.
    pub fn policy_words(&self) -> [Fp; 6] {
        w32(&self.policy_word)
    }

    /// Validate canonical root limbs (nonzero, each `< P`) and version-1 policy.
    pub fn validate(&self) -> Result<(Hash, Policy), QuorumError> {
        let root =
            decode_hash(&self.roster_root).map_err(|_| QuorumError::NoncanonicalRosterRoot)?;
        if root == [Fp::ZERO; 6] {
            return Err(QuorumError::ZeroRosterRoot);
        }
        let policy = Policy::from_bytes(&self.policy_word)?;
        Ok((root, policy))
    }

    /// External Keccak-256 commitment binding program ID, scheme ID, hash suffix,
    /// roster root, message prefix, action digest, and policy word.
    pub fn public_inputs_hash(&self) -> Word32 {
        let mut preimage = Vec::with_capacity(32 + 2 + 48 + 8 + 32 + 32);
        preimage.extend_from_slice(&program_id());
        preimage.push(SCHEME_ID_LEAN_SPHINCS);
        preimage.push(self.pad as u8);
        preimage.extend_from_slice(&self.roster_root);
        preimage.extend_from_slice(&self.message_prefix);
        preimage.extend_from_slice(&self.action_digest);
        preimage.extend_from_slice(&self.policy_word);
        keccak256(&preimage)
    }
}

fn compute_signer_bridge_digest(
    statement: &QuorumStatement,
    roster_root: Hash,
    signer_index: u8,
    weight: u32,
    public_key: &[u8; LEAN_PK_LEN],
) -> Hash {
    let mut sponge = Poseidon2W12Sponge::new(LEAN_BRIDGE_CLAIM_TAG);
    sponge.absorb(&[
        Fp::from(u32::from(SCHEME_ID_LEAN_SPHINCS)),
        Fp::from(statement.pad as u32),
    ]);
    sponge.absorb(&roster_root);
    sponge.absorb(&statement.action_words());
    sponge.absorb(&statement.policy_words());
    sponge.absorb(&[Fp::from(u32::from(signer_index)), Fp::from(weight)]);
    sponge.absorb(&w40(public_key));
    sponge.finish()
}

/// Exact public-input binding connecting one enrolled `leanSPHINCS-160` signer
/// `(roster_root, action_digest, policy_word, signer_index, pk_40b)` to its
/// `lean-sphincs-air` L0 public inputs (`[Fp; 14]`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignerBinding {
    pub signer_index: u8,
    pub public_key: [u8; LEAN_PK_LEN],
    pub weight: u32,
    pub key_id: Hash,
    pub path: MembershipPath,
    pub l0_statement: L0Statement,
    pub l0_public_words: [Fp; PUBLIC_INPUTS_LEN],
    pub bridge_digest: Hash,
}

impl SignerBinding {
    /// Authenticate a signer against `statement` and construct its exact L0
    /// public-input bridge binding.
    pub fn bind(
        statement: &QuorumStatement,
        signer_index: u8,
        public_key: [u8; LEAN_PK_LEN],
        weight: u32,
        path: MembershipPath,
    ) -> Result<Self, QuorumError> {
        let (root, policy) = statement.validate()?;
        if usize::from(signer_index) >= ROSTER_SIZE {
            return Err(QuorumError::SignerIndexOutOfRange(signer_index));
        }
        if path.index != signer_index {
            return Err(QuorumError::SignerIndexPathMismatch {
                expected: signer_index,
                path_index: path.index,
            });
        }
        if !policy.accepts_weight(weight) {
            return Err(QuorumError::InvalidWeight {
                signer_index,
                weight,
            });
        }
        let id = key_id(&public_key);
        if id == [Fp::ZERO; 6] {
            return Err(QuorumError::ZeroKeyId);
        }
        if id == dummy_key_id() {
            return Err(QuorumError::DummyKeyRejected);
        }
        if !path.verify(root, id, weight) {
            return Err(QuorumError::UnenrolledSigner { signer_index });
        }
        let msg = statement.signing_message();
        let l0_statement = L0Statement {
            pk: public_key,
            msg,
            pad: statement.pad,
        };
        let l0_public_words = public_words(&public_key, &msg);
        debug_assert_eq!(l0_public_words, l0_statement.public_words());
        let bridge_digest =
            compute_signer_bridge_digest(statement, root, signer_index, weight, &public_key);
        Ok(Self {
            signer_index,
            public_key,
            weight,
            key_id: id,
            path,
            l0_statement,
            l0_public_words,
            bridge_digest,
        })
    }

    /// Independently re-verify all statement, roster, L0 public-input, and
    /// bridge-digest invariants on this binding.
    pub fn verify(&self, statement: &QuorumStatement) -> Result<(), QuorumError> {
        let expected = Self::bind(
            statement,
            self.signer_index,
            self.public_key,
            self.weight,
            self.path,
        )?;
        if self.key_id != expected.key_id {
            return Err(QuorumError::UnenrolledSigner {
                signer_index: self.signer_index,
            });
        }
        if self.l0_statement != expected.l0_statement
            || self.l0_public_words != expected.l0_public_words
        {
            return Err(QuorumError::L0PublicInputsMismatch);
        }
        if self.bridge_digest != expected.bridge_digest {
            return Err(QuorumError::BridgeDigestMismatch);
        }
        Ok(())
    }

    /// Generate a real `lean-sphincs-air` L0 STARK proof for this bound signer
    /// (`Profile::Initial` 72 queries or `Profile::Recursive` 84 queries).
    ///
    /// `QuorumBridgeVerifier` accepts only `Profile::Recursive`. The initial
    /// profile is for standalone L0 measurements.
    pub fn prove_l0(
        &self,
        signature: &[u8; LEAN_SIG_LEN],
        profile: Profile,
    ) -> Result<LeanSphincsProof, QuorumError> {
        if !verify_with_pad(
            &self.l0_statement.pk,
            &self.l0_statement.msg,
            signature,
            self.l0_statement.pad,
        ) {
            return Err(QuorumError::InvalidSignature {
                signer_index: self.signer_index,
            });
        }
        let proof = match profile {
            Profile::Initial => prove_lean_sphincs_l0(
                &self.l0_statement.pk,
                &self.l0_statement.msg,
                signature,
                self.l0_statement.pad,
            ),
            Profile::Recursive => self.l0_statement.prove_recursive(signature),
        };
        proof.map_err(|error| QuorumError::L0ProofFailed {
            signer_index: self.signer_index,
            error,
        })
    }

    pub fn encoded_key_id(&self) -> DigestBytes {
        encode_hash(self.key_id)
    }

    pub fn pair(&self) -> Pair {
        (self.l0_statement.pk, self.l0_statement.msg)
    }
}

/// Cryptographic approval claim supplied by one enrolled signer.
#[derive(Clone, Debug)]
pub enum SignatureClaim {
    /// Raw 6,772-byte `leanSPHINCS-160` signature verified via `lean-sphincs-core`.
    RawSignature(Box<[u8; LEAN_SIG_LEN]>),
    /// Real `lean-sphincs-air` L0 STARK proof verified via `LeanSphincsL0Transcript::replay_profile`.
    /// The submitter declares `profile`, so the verifier rejects anything but
    /// `Profile::Recursive`, the only profile `L1a` can fold.
    L0Proof {
        profile: Profile,
        proof: Box<LeanSphincsProof>,
    },
}

/// One member's quorum approval submitted to the L0->L1a bridge verifier.
#[derive(Clone, Debug)]
pub struct QuorumApproval {
    pub signer_index: u8,
    pub public_key: [u8; LEAN_PK_LEN],
    pub weight: u32,
    pub path: MembershipPath,
    pub claim: SignatureClaim,
}

impl QuorumApproval {
    pub fn from_raw(
        signer_index: u8,
        public_key: [u8; LEAN_PK_LEN],
        weight: u32,
        path: MembershipPath,
        signature: [u8; LEAN_SIG_LEN],
    ) -> Self {
        Self {
            signer_index,
            public_key,
            weight,
            path,
            claim: SignatureClaim::RawSignature(Box::new(signature)),
        }
    }

    /// Checked constructor rejecting non-`0x02` scheme IDs and non-40-byte keys
    /// (such as 32-byte SLH-DSA keys).
    pub fn from_scheme_and_raw(
        scheme_id: u8,
        signer_index: u8,
        public_key: &[u8],
        weight: u32,
        path: MembershipPath,
        signature: [u8; LEAN_SIG_LEN],
    ) -> Result<Self, QuorumError> {
        let pk = PublicKey40::from_scheme_and_slice(scheme_id, public_key)?;
        Ok(Self::from_raw(
            signer_index,
            *pk.as_bytes(),
            weight,
            path,
            signature,
        ))
    }

    pub fn from_l0_proof(
        signer_index: u8,
        public_key: [u8; LEAN_PK_LEN],
        weight: u32,
        path: MembershipPath,
        profile: Profile,
        proof: LeanSphincsProof,
    ) -> Self {
        Self {
            signer_index,
            public_key,
            weight,
            path,
            claim: SignatureClaim::L0Proof {
                profile,
                proof: Box::new(proof),
            },
        }
    }
}

/// Four-slot L1a group summary matching `lean_sphincs_recursion::L1a`'s
/// 56-word public input boundary and `Zero-DKG Quorum`'s strict key-order fold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct L1aGroupSummary {
    pub group_index: usize,
    pub active_count: u8,
    pub total_weight: u64,
    pub min_key_id: Hash,
    pub max_key_id: Hash,
    pub l1a_public_words: [Fp; L1A_PUBLIC_INPUTS_LEN],
    pub group_bridge_digest: Hash,
}

fn compute_group_digest(
    statement: &QuorumStatement,
    roster_root: Hash,
    group_index: usize,
    active_count: u8,
    total_weight: u64,
    key_bounds: (Hash, Hash),
    l1a_public_words: &[Fp; L1A_PUBLIC_INPUTS_LEN],
) -> Result<Hash, QuorumError> {
    let (min_key_id, max_key_id) = key_bounds;
    let weight_fp = Fp::from_canonical_checked(total_weight).ok_or(QuorumError::WeightOverflow)?;
    let mut sponge = Poseidon2W12Sponge::new(LEAN_GROUP_SUMMARY_TAG);
    sponge.absorb(&[
        Fp::from(u32::from(SCHEME_ID_LEAN_SPHINCS)),
        Fp::from(statement.pad as u32),
        Fp::from(group_index as u32),
        Fp::from(u32::from(active_count)),
        weight_fp,
    ]);
    sponge.absorb(&roster_root);
    sponge.absorb(&statement.action_words());
    sponge.absorb(&statement.policy_words());
    sponge.absorb(&min_key_id);
    sponge.absorb(&max_key_id);
    sponge.absorb(l1a_public_words);
    Ok(sponge.finish())
}

fn compute_certificate_digest(
    statement: &QuorumStatement,
    batch_public_inputs_hash: &Word32,
    total_approvals: u32,
    total_weight: u64,
    groups: &[L1aGroupSummary],
) -> Word32 {
    let mut preimage = Vec::with_capacity(32 + 32 + 4 + 8 + groups.len() * 48);
    preimage.extend_from_slice(&statement.public_inputs_hash());
    preimage.extend_from_slice(batch_public_inputs_hash);
    preimage.extend_from_slice(&total_approvals.to_be_bytes());
    preimage.extend_from_slice(&total_weight.to_be_bytes());
    for group in groups {
        preimage.extend_from_slice(&encode_hash(group.group_bridge_digest));
    }
    keccak256(&preimage)
}

/// Verified `leanSPHINCS-160` (`SCHEME_ID = 0x02`) L0->L1a quorum certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumCertificate {
    pub statement: QuorumStatement,
    /// Distinct enrolled signers in strictly ascending canonical `key_id` order.
    pub bindings: Vec<SignerBinding>,
    /// Fixed `M = policy.capacity() / 4` L1a group summaries (`M in {4, 16, 32}`).
    pub groups: Vec<L1aGroupSummary>,
    pub total_approvals: u32,
    pub total_weight: u64,
    /// Matches `lean_sphincs_recursion::BatchStatement::public_inputs_hash()` over
    /// the ordered `(pk, msg)` pairs of `bindings`.
    pub batch_public_inputs_hash: Word32,
    /// Keccak-256 digest committing statement, batch hash, totals, and all L1a groups.
    pub certificate_digest: Word32,
}

impl QuorumCertificate {
    /// Export the repeat-last padded `56 * M` field words consumed by
    /// `lean_sphincs_recursion::L1b<M>` (`BatchStatement::padded_words`).
    pub fn padded_l1b_public_words(&self) -> Result<Vec<Fp>, QuorumError> {
        let (_, policy) = self.statement.validate()?;
        let pairs: Vec<Pair> = self.bindings.iter().map(SignerBinding::pair).collect();
        let batch = BatchStatement {
            pad: self.statement.pad,
            pairs: &pairs,
        };
        let words = match policy.groups() {
            4 => batch.padded_words::<4>(),
            16 => batch.padded_words::<16>(),
            32 => batch.padded_words::<32>(),
            _ => return Err(QuorumError::InvalidPolicy(PolicyError::Capacity)),
        };
        words.map_err(|error| QuorumError::L0ProofFailed {
            signer_index: 0,
            error,
        })
    }
}

/// Stateless verifier bridging `leanSPHINCS-160` L0 signatures/STARK proofs to
/// `Zero-DKG Quorum` L1a groups (`SCHEME_ID = 0x02`).
pub struct QuorumBridgeVerifier;

impl QuorumBridgeVerifier {
    /// Validate every approval, verify its `leanSPHINCS-160` signature or L0 STARK
    /// proof, enforce distinct enrolled signers and policy threshold, and build
    /// the canonical L0->L1a `QuorumCertificate`.
    pub fn build_and_verify(
        statement: QuorumStatement,
        approvals: &[QuorumApproval],
    ) -> Result<QuorumCertificate, QuorumError> {
        let (roster_root, policy) = statement.validate()?;
        if approvals.is_empty() {
            return Err(QuorumError::EmptyApprovals);
        }
        if approvals.len() > usize::from(policy.capacity()) {
            return Err(QuorumError::ExceedsCapacity {
                approvals: approvals.len(),
                capacity: policy.capacity(),
            });
        }

        let mut bindings = Vec::with_capacity(approvals.len());
        let mut seen_indices = [false; ROSTER_SIZE];
        let mut seen_keys: Vec<DigestBytes> = Vec::with_capacity(approvals.len());

        for approval in approvals {
            let binding = SignerBinding::bind(
                &statement,
                approval.signer_index,
                approval.public_key,
                approval.weight,
                approval.path,
            )?;
            let idx = usize::from(binding.signer_index);
            if seen_indices[idx] {
                return Err(QuorumError::DuplicateSignerIndex(binding.signer_index));
            }
            seen_indices[idx] = true;

            let encoded_id = binding.encoded_key_id();
            if seen_keys.contains(&encoded_id) {
                return Err(QuorumError::DuplicateSignerKey);
            }
            seen_keys.push(encoded_id);

            // Verify cryptographic claim (raw leanSPHINCS-160 signature or L0 STARK proof).
            match &approval.claim {
                SignatureClaim::RawSignature(sig) => {
                    if !verify_with_pad(
                        &binding.l0_statement.pk,
                        &binding.l0_statement.msg,
                        sig,
                        binding.l0_statement.pad,
                    ) {
                        return Err(QuorumError::InvalidSignature {
                            signer_index: binding.signer_index,
                        });
                    }
                }
                SignatureClaim::L0Proof { profile, proof } => {
                    // An untrusted submitter must not select the query budget.
                    // The 72-query initial profile gives a four-layer union
                    // below 96 bits, and L1a verifies only 84-query proofs.
                    if *profile != Profile::Recursive {
                        return Err(QuorumError::UnsupportedL0Profile {
                            signer_index: binding.signer_index,
                            profile: *profile,
                        });
                    }
                    LeanSphincsL0Transcript::replay_profile(*profile, &binding.l0_statement, proof)
                        .map_err(|error| QuorumError::L0ProofFailed {
                            signer_index: binding.signer_index,
                            error,
                        })?;
                }
            }
            bindings.push(binding);
        }

        // Sort into canonical strictly ascending `key_id` order matching `Zero-DKG Quorum`.
        bindings.sort_unstable_by_key(SignerBinding::encoded_key_id);
        for pair in bindings.windows(2) {
            if pair[0].encoded_key_id() >= pair[1].encoded_key_id() {
                return Err(QuorumError::DuplicateSignerKey);
            }
        }

        let total_approvals = bindings.len() as u32;
        let mut total_weight = 0u64;
        for b in &bindings {
            total_weight = total_weight
                .checked_add(u64::from(b.weight))
                .ok_or(QuorumError::WeightOverflow)?;
        }

        let achieved = match policy.mode() {
            Mode::Unweighted => u64::from(total_approvals),
            Mode::Weighted => total_weight,
        };
        if achieved < u64::from(policy.threshold()) {
            return Err(QuorumError::ThresholdNotMet {
                achieved,
                required: u64::from(policy.threshold()),
            });
        }

        let groups = build_l1a_groups(&statement, roster_root, policy, &bindings)?;
        let pairs: Vec<Pair> = bindings.iter().map(SignerBinding::pair).collect();
        let batch_public_inputs_hash = BatchStatement {
            pad: statement.pad,
            pairs: &pairs,
        }
        .public_inputs_hash();
        let certificate_digest = compute_certificate_digest(
            &statement,
            &batch_public_inputs_hash,
            total_approvals,
            total_weight,
            &groups,
        );

        let certificate = QuorumCertificate {
            statement,
            bindings,
            groups,
            total_approvals,
            total_weight,
            batch_public_inputs_hash,
            certificate_digest,
        };
        Self::verify_certificate(&certificate)?;
        Ok(certificate)
    }

    /// Re-verify all structural, membership, strict ordering, L1a group summary,
    /// threshold, and digest invariants of a `QuorumCertificate`.
    ///
    /// **This does not authorize anything.** A certificate carries no signatures
    /// or L0 proofs, and anyone who knows the roster can build one that passes.
    /// For an untrusted source, call [`Self::build_and_verify`] on the approvals.
    pub fn verify_certificate(certificate: &QuorumCertificate) -> Result<(), QuorumError> {
        let (roster_root, policy) = certificate.statement.validate()?;
        if certificate.bindings.is_empty() {
            return Err(QuorumError::EmptyApprovals);
        }
        if certificate.bindings.len() > usize::from(policy.capacity()) {
            return Err(QuorumError::ExceedsCapacity {
                approvals: certificate.bindings.len(),
                capacity: policy.capacity(),
            });
        }

        let mut seen_indices = [false; ROSTER_SIZE];
        let mut prev_id: Option<DigestBytes> = None;
        let mut total_weight = 0u64;
        for binding in &certificate.bindings {
            binding.verify(&certificate.statement)?;
            let idx = usize::from(binding.signer_index);
            if seen_indices[idx] {
                return Err(QuorumError::DuplicateSignerIndex(binding.signer_index));
            }
            seen_indices[idx] = true;

            let id_bytes = binding.encoded_key_id();
            if let Some(prev) = prev_id
                && id_bytes <= prev
            {
                return Err(QuorumError::NonMonotonicKeyOrder);
            }
            prev_id = Some(id_bytes);
            total_weight = total_weight
                .checked_add(u64::from(binding.weight))
                .ok_or(QuorumError::WeightOverflow)?;
        }

        let total_approvals = certificate.bindings.len() as u32;
        if certificate.total_approvals != total_approvals
            || certificate.total_weight != total_weight
        {
            return Err(QuorumError::GroupSummaryMismatch);
        }
        let achieved = match policy.mode() {
            Mode::Unweighted => u64::from(total_approvals),
            Mode::Weighted => total_weight,
        };
        if achieved < u64::from(policy.threshold()) {
            return Err(QuorumError::ThresholdNotMet {
                achieved,
                required: u64::from(policy.threshold()),
            });
        }

        let expected_groups = build_l1a_groups(
            &certificate.statement,
            roster_root,
            policy,
            &certificate.bindings,
        )?;
        if certificate.groups.len() != expected_groups.len() {
            return Err(QuorumError::GroupCountMismatch {
                expected: expected_groups.len(),
                actual: certificate.groups.len(),
            });
        }
        if certificate.groups != expected_groups {
            return Err(QuorumError::GroupSummaryMismatch);
        }

        // Cross-group strict monotonicity check (mirrors L1b fold invariant).
        let mut prev_max: Option<DigestBytes> = None;
        let mut closed = false;
        for group in &certificate.groups {
            if group.active_count == 0 {
                closed = true;
                continue;
            }
            if closed {
                return Err(QuorumError::GroupSummaryMismatch);
            }
            let min_bytes = encode_hash(group.min_key_id);
            let max_bytes = encode_hash(group.max_key_id);
            if let Some(prev) = prev_max
                && min_bytes <= prev
            {
                return Err(QuorumError::NonMonotonicKeyOrder);
            }
            prev_max = Some(max_bytes);
            if usize::from(group.active_count) < L1A_SLOT_COUNT {
                closed = true;
            }
        }

        let pairs: Vec<Pair> = certificate
            .bindings
            .iter()
            .map(SignerBinding::pair)
            .collect();
        let expected_batch = BatchStatement {
            pad: certificate.statement.pad,
            pairs: &pairs,
        }
        .public_inputs_hash();
        if certificate.batch_public_inputs_hash != expected_batch {
            return Err(QuorumError::BatchHashMismatch);
        }

        let expected_digest = compute_certificate_digest(
            &certificate.statement,
            &expected_batch,
            total_approvals,
            total_weight,
            &expected_groups,
        );
        if certificate.certificate_digest != expected_digest {
            return Err(QuorumError::CertificateDigestMismatch);
        }
        Ok(())
    }
}

fn build_l1a_groups(
    statement: &QuorumStatement,
    roster_root: Hash,
    policy: Policy,
    bindings: &[SignerBinding],
) -> Result<Vec<L1aGroupSummary>, QuorumError> {
    let group_count = policy.groups();
    let last_words = bindings
        .last()
        .ok_or(QuorumError::EmptyApprovals)?
        .l0_public_words;
    let mut groups = Vec::with_capacity(group_count);

    for group_index in 0..group_count {
        let start = group_index * L1A_SLOT_COUNT;
        let slice = if start < bindings.len() {
            let end = (start + L1A_SLOT_COUNT).min(bindings.len());
            &bindings[start..end]
        } else {
            &[]
        };

        let mut l1a_public_words = [Fp::ZERO; L1A_PUBLIC_INPUTS_LEN];
        for slot in 0..L1A_SLOT_COUNT {
            let words = slice
                .get(slot)
                .map(|b| b.l0_public_words)
                .unwrap_or(last_words);
            l1a_public_words[slot * PUBLIC_INPUTS_LEN..(slot + 1) * PUBLIC_INPUTS_LEN]
                .copy_from_slice(&words);
        }

        let active_count = slice.len() as u8;
        let mut total_weight = 0u64;
        for b in slice {
            total_weight = total_weight
                .checked_add(u64::from(b.weight))
                .ok_or(QuorumError::WeightOverflow)?;
        }
        let (min_key_id, max_key_id) = match (slice.first(), slice.last()) {
            (Some(first), Some(last)) => (first.key_id, last.key_id),
            _ => ([Fp::ZERO; 6], [Fp::ZERO; 6]),
        };

        let group_bridge_digest = compute_group_digest(
            statement,
            roster_root,
            group_index,
            active_count,
            total_weight,
            (min_key_id, max_key_id),
            &l1a_public_words,
        )?;

        groups.push(L1aGroupSummary {
            group_index,
            active_count,
            total_weight,
            min_key_id,
            max_key_id,
            l1a_public_words,
            group_bridge_digest,
        });
    }
    Ok(groups)
}

/// Map eight verified `SCHEME_ID = 0x02` signer bindings into the exact
/// `lean_sphincs_recursion::bridge_gate::Leaf` array consumed by `BridgeAir`.
pub fn to_bridge_gate_leaves(
    bindings: &[SignerBinding; bridge_gate::N],
) -> [bridge_gate::Leaf; bridge_gate::N] {
    core::array::from_fn(|i| bridge_gate::Leaf {
        scheme_id: SCHEME_ID_LEAN_SPHINCS,
        pk_hash: keccak256(&bindings[i].l0_statement.pk),
        msg_hash: keccak256(&bindings[i].l0_statement.msg),
    })
}
