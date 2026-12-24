//! `ML-DSA-65` (`SCHEME_ID = 0x04`) L0 -> L1a -> L1b -> L2 Zero-DKG Quorum bridge
//! binding `(roster_root, domain_hash, action_hash, policy_word, signer_index, pk_1952)`
//! into `MlDsa65RecL0Air` public inputs (`[Fp; 20]`), `L1a` 4-slot groups (`[Fp; 80]`),
//! `L1b` batches, and `MlDsa65WrapAir` EVM L2 proofs.

use pq_field::Fp;
use pq_hash::{keccak256, poseidon2_w12::Poseidon2W12Sponge};
use stark_core::Air;

use crate::{
    encoding::{
        DigestBytes, Hash, KeyEncodingError, MLDSA_PK_LEN, MLDSA_PURE_MODE, MLDSA_SIG_LEN, Mode,
        Policy, PolicyError, PublicKey1952, ROSTER_SIZE, SCHEME_ID_ML_DSA_65, Word32,
        action_digest_for, decode_hash, encode_hash, program_id, signing_message, w32,
    },
    engine::L1a,
    l0_air::{MlDsa65L0Proof, PUBLIC_INPUTS_LEN, public_words},
    roster::{KeccakMembershipPath, MembershipPath, dummy_key_id, key_id},
    single::WireSignerRecord,
    statement::{BatchStatement, L0Statement, MlDsa65L0Transcript},
};

/// Poseidon2-W12 domain tag for a single `SCHEME_ID = 0x04` signer's L0->L1a quorum claim.
pub const MLDSA_BRIDGE_CLAIM_TAG: u32 = 0x514d_0405;
/// Poseidon2-W12 domain tag for a 4-slot `SCHEME_ID = 0x04` L1a group summary.
pub const MLDSA_GROUP_SUMMARY_TAG: u32 = 0x514d_0406;
/// Number of child slots folded by one `L1a` proof.
pub const L1A_SLOT_COUNT: usize = 4;
/// Public inputs exposed by one `L1a` proof (`4 * 20 = 80`).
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

/// Canonical `SCHEME_ID = 0x04` Zero-DKG Quorum statement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuorumStatement {
    /// 48-byte canonical six-limb Poseidon2-W12 `MlDsaRoster` root.
    pub poseidon_roster_root: DigestBytes,
    /// 32-byte on-chain ERC-8569 Keccak-256 `MlDsaRoster` root.
    pub erc8569_roster_root: Word32,
    /// 32-byte application/chain/contract domain hash verified in-circuit.
    pub domain_hash: Word32,
    /// 32-byte application action hash verified in-circuit.
    pub action_hash: Word32,
    /// 32-byte version-1 quorum policy word.
    pub policy_word: Word32,
}

impl QuorumStatement {
    pub fn new(
        poseidon_roster_root: DigestBytes,
        erc8569_roster_root: Word32,
        domain_hash: Word32,
        action_hash: Word32,
        policy_word: Word32,
    ) -> Self {
        Self {
            poseidon_roster_root,
            erc8569_roster_root,
            domain_hash,
            action_hash,
            policy_word,
        }
    }

    pub fn signing_message(&self) -> [u8; 64] {
        signing_message(&self.domain_hash, &self.action_hash)
    }

    pub fn domain_words(&self) -> [Fp; 6] {
        w32(&self.domain_hash)
    }

    pub fn action_words(&self) -> [Fp; 6] {
        w32(&self.action_hash)
    }

    pub fn policy_words(&self) -> [Fp; 6] {
        w32(&self.policy_word)
    }

    /// ERC-8569 `actionDigest` matching `MlDsa65L2Verifier.actionDigestFor(...)`.
    pub fn erc8569_action_digest(&self) -> Word32 {
        action_digest_for(
            &self.erc8569_roster_root,
            &self.policy_word,
            &self.domain_hash,
            &self.action_hash,
        )
    }

    pub fn validate(&self) -> Result<(Hash, Policy), QuorumError> {
        let root = decode_hash(&self.poseidon_roster_root)
            .map_err(|_| QuorumError::NoncanonicalRosterRoot)?;
        if root == [Fp::ZERO; 6] || self.erc8569_roster_root == [0u8; 32] {
            return Err(QuorumError::ZeroRosterRoot);
        }
        let policy = Policy::from_bytes(&self.policy_word)?;
        Ok((root, policy))
    }

    /// External Keccak-256 commitment binding program ID, scheme ID, mode byte,
    /// both roster roots, domain hash, action hash, and policy word.
    pub fn public_inputs_hash(&self) -> Word32 {
        let mut preimage = Vec::with_capacity(32 + 2 + 48 + 32 + 32 + 32 + 32);
        preimage.extend_from_slice(&program_id());
        preimage.push(SCHEME_ID_ML_DSA_65);
        preimage.push(MLDSA_PURE_MODE);
        preimage.extend_from_slice(&self.poseidon_roster_root);
        preimage.extend_from_slice(&self.erc8569_roster_root);
        preimage.extend_from_slice(&self.domain_hash);
        preimage.extend_from_slice(&self.action_hash);
        preimage.extend_from_slice(&self.policy_word);
        keccak256(&preimage)
    }
}

fn compute_signer_bridge_digest(
    statement: &QuorumStatement,
    roster_root: Hash,
    signer_index: u8,
    weight: u32,
    signer_key_id: Hash,
) -> Hash {
    let mut sponge = Poseidon2W12Sponge::new(MLDSA_BRIDGE_CLAIM_TAG);
    sponge.absorb(&[
        Fp::from(u32::from(SCHEME_ID_ML_DSA_65)),
        Fp::from(u32::from(MLDSA_PURE_MODE)),
    ]);
    sponge.absorb(&roster_root);
    sponge.absorb(&statement.domain_words());
    sponge.absorb(&statement.action_words());
    sponge.absorb(&statement.policy_words());
    sponge.absorb(&[Fp::from(u32::from(signer_index)), Fp::from(weight)]);
    sponge.absorb(&signer_key_id);
    sponge.finish()
}

/// Bound `ML-DSA-65` signer connecting `(roster_root, domain_hash, action_hash, policy_word)`
/// to `MlDsa65RecL0Air`'s 20 Goldilocks public words.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerBinding {
    pub signer_index: u8,
    pub public_key: Box<[u8; MLDSA_PK_LEN]>,
    pub weight: u32,
    pub key_id: Hash,
    pub poseidon_path: MembershipPath,
    pub keccak_path: KeccakMembershipPath,
    pub l0_statement: L0Statement,
    pub l0_public_words: [Fp; PUBLIC_INPUTS_LEN],
    pub bridge_digest: Hash,
}

impl SignerBinding {
    pub fn bind(
        statement: &QuorumStatement,
        signer_index: u8,
        public_key: &[u8; MLDSA_PK_LEN],
        weight: u32,
        poseidon_path: MembershipPath,
        keccak_path: KeccakMembershipPath,
    ) -> Result<Self, QuorumError> {
        let (root, policy) = statement.validate()?;
        if usize::from(signer_index) >= ROSTER_SIZE {
            return Err(QuorumError::SignerIndexOutOfRange(signer_index));
        }
        if poseidon_path.index != signer_index {
            return Err(QuorumError::SignerIndexPathMismatch {
                expected: signer_index,
                path_index: poseidon_path.index,
            });
        }
        if keccak_path.index != signer_index {
            return Err(QuorumError::SignerIndexPathMismatch {
                expected: signer_index,
                path_index: keccak_path.index,
            });
        }
        if !policy.accepts_weight(weight) {
            return Err(QuorumError::InvalidWeight {
                signer_index,
                weight,
            });
        }
        let id = key_id(public_key);
        if id == [Fp::ZERO; 6] {
            return Err(QuorumError::ZeroKeyId);
        }
        if id == dummy_key_id() {
            return Err(QuorumError::DummyKeyRejected);
        }
        let id_bytes = encode_hash(id);
        if !poseidon_path.verify(root, id, weight)
            || !keccak_path.verify(&statement.erc8569_roster_root, &id_bytes, weight)
        {
            return Err(QuorumError::UnenrolledSigner { signer_index });
        }
        let l0_statement = L0Statement {
            key_id: id,
            domain_hash: statement.domain_hash,
            action_hash: statement.action_hash,
        };
        let l0_public_words = public_words(id, &statement.domain_hash, &statement.action_hash);
        debug_assert_eq!(l0_public_words, l0_statement.public_words());
        let bridge_digest = compute_signer_bridge_digest(statement, root, signer_index, weight, id);
        Ok(Self {
            signer_index,
            public_key: Box::new(*public_key),
            weight,
            key_id: id,
            poseidon_path,
            keccak_path,
            l0_statement,
            l0_public_words,
            bridge_digest,
        })
    }

    pub fn verify(&self, statement: &QuorumStatement) -> Result<(), QuorumError> {
        let expected = Self::bind(
            statement,
            self.signer_index,
            &self.public_key,
            self.weight,
            self.poseidon_path,
            self.keccak_path,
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

    pub fn prove_l0(&self, signature: &[u8; MLDSA_SIG_LEN]) -> Result<MlDsa65L0Proof, QuorumError> {
        if !ml_dsa_65::verify(
            &*self.public_key,
            &self.l0_statement.signing_message(),
            b"",
            signature,
        ) {
            return Err(QuorumError::InvalidSignature {
                signer_index: self.signer_index,
            });
        }
        self.l0_statement
            .prove(&self.public_key, signature)
            .map_err(|error| QuorumError::L0ProofFailed {
                signer_index: self.signer_index,
                error,
            })
    }

    pub fn encoded_key_id(&self) -> DigestBytes {
        encode_hash(self.key_id)
    }

    pub fn wire_record(&self) -> WireSignerRecord {
        WireSignerRecord {
            path: self.keccak_path,
            weight: self.weight,
            key_id: self.key_id,
        }
    }
}

#[derive(Clone, Debug)]
pub enum SignatureClaim {
    RawSignature(Box<[u8; MLDSA_SIG_LEN]>),
    L0Proof(Box<MlDsa65L0Proof>),
}

#[derive(Clone, Debug)]
pub struct QuorumApproval {
    pub signer_index: u8,
    pub public_key: Box<[u8; MLDSA_PK_LEN]>,
    pub weight: u32,
    pub poseidon_path: MembershipPath,
    pub keccak_path: KeccakMembershipPath,
    pub claim: SignatureClaim,
}

impl QuorumApproval {
    pub fn from_raw(
        signer_index: u8,
        public_key: [u8; MLDSA_PK_LEN],
        weight: u32,
        poseidon_path: MembershipPath,
        keccak_path: KeccakMembershipPath,
        signature: [u8; MLDSA_SIG_LEN],
    ) -> Self {
        Self {
            signer_index,
            public_key: Box::new(public_key),
            weight,
            poseidon_path,
            keccak_path,
            claim: SignatureClaim::RawSignature(Box::new(signature)),
        }
    }

    pub fn from_scheme_and_raw(
        scheme_id: u8,
        signer_index: u8,
        public_key: &[u8],
        weight: u32,
        poseidon_path: MembershipPath,
        keccak_path: KeccakMembershipPath,
        signature: [u8; MLDSA_SIG_LEN],
    ) -> Result<Self, QuorumError> {
        let pk = PublicKey1952::from_scheme_and_slice(scheme_id, public_key)?;
        Ok(Self::from_raw(
            signer_index,
            *pk.as_bytes(),
            weight,
            poseidon_path,
            keccak_path,
            signature,
        ))
    }

    pub fn from_l0_proof(
        signer_index: u8,
        public_key: [u8; MLDSA_PK_LEN],
        weight: u32,
        poseidon_path: MembershipPath,
        keccak_path: KeccakMembershipPath,
        proof: MlDsa65L0Proof,
    ) -> Self {
        Self {
            signer_index,
            public_key: Box::new(public_key),
            weight,
            poseidon_path,
            keccak_path,
            claim: SignatureClaim::L0Proof(Box::new(proof)),
        }
    }
}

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
    let mut sponge = Poseidon2W12Sponge::new(MLDSA_GROUP_SUMMARY_TAG);
    sponge.absorb(&[
        Fp::from(u32::from(SCHEME_ID_ML_DSA_65)),
        Fp::from(u32::from(MLDSA_PURE_MODE)),
        Fp::from(group_index as u32),
        Fp::from(u32::from(active_count)),
        weight_fp,
    ]);
    sponge.absorb(&roster_root);
    sponge.absorb(&statement.domain_words());
    sponge.absorb(&statement.action_words());
    sponge.absorb(&statement.policy_words());
    sponge.absorb(&min_key_id);
    sponge.absorb(&max_key_id);
    sponge.absorb(l1a_public_words);
    Ok(sponge.finish())
}

fn build_l1a_groups(
    statement: &QuorumStatement,
    roster_root: Hash,
    policy: Policy,
    bindings: &[SignerBinding],
) -> Result<Vec<L1aGroupSummary>, QuorumError> {
    let m = policy.groups();
    let last_words = bindings.last().unwrap().l0_public_words;
    let mut groups = Vec::with_capacity(m);
    for group_index in 0..m {
        let start = group_index * L1A_SLOT_COUNT;
        let slice = if start < bindings.len() {
            let end = (start + L1A_SLOT_COUNT).min(bindings.len());
            &bindings[start..end]
        } else {
            &[]
        };
        let active_count = slice.len() as u8;
        let mut total_weight = 0u64;
        for b in slice {
            total_weight = total_weight
                .checked_add(u64::from(b.weight))
                .ok_or(QuorumError::WeightOverflow)?;
        }
        let (min_key_id, max_key_id) = if slice.is_empty() {
            ([Fp::ZERO; 6], [Fp::ZERO; 6])
        } else {
            (slice.first().unwrap().key_id, slice.last().unwrap().key_id)
        };
        let mut l1a_public_words = [Fp::ZERO; L1A_PUBLIC_INPUTS_LEN];
        for slot in 0..L1A_SLOT_COUNT {
            let words = slice.get(slot).map_or(last_words, |b| b.l0_public_words);
            l1a_public_words[slot * PUBLIC_INPUTS_LEN..(slot + 1) * PUBLIC_INPUTS_LEN]
                .copy_from_slice(&words);
        }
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumCertificate {
    pub statement: QuorumStatement,
    pub bindings: Vec<SignerBinding>,
    pub groups: Vec<L1aGroupSummary>,
    pub total_approvals: u32,
    pub total_weight: u64,
    pub batch_public_inputs_hash: Word32,
    pub certificate_digest: Word32,
}

impl QuorumCertificate {
    pub fn padded_l1b_public_words(&self) -> Result<Vec<Fp>, QuorumError> {
        let (_, policy) = self.statement.validate()?;
        let key_ids: Vec<Hash> = self.bindings.iter().map(|b| b.key_id).collect();
        let batch = BatchStatement {
            domain_hash: self.statement.domain_hash,
            action_hash: self.statement.action_hash,
            key_ids: &key_ids,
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

    pub fn wire_records(&self) -> Vec<WireSignerRecord> {
        self.bindings
            .iter()
            .map(SignerBinding::wire_record)
            .collect()
    }
}

pub struct QuorumBridgeVerifier;

impl QuorumBridgeVerifier {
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
                &approval.public_key,
                approval.weight,
                approval.poseidon_path,
                approval.keccak_path,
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

            match &approval.claim {
                SignatureClaim::RawSignature(sig) => {
                    if !ml_dsa_65::verify(
                        &*binding.public_key,
                        &binding.l0_statement.signing_message(),
                        b"",
                        &**sig,
                    ) {
                        return Err(QuorumError::InvalidSignature {
                            signer_index: binding.signer_index,
                        });
                    }
                }
                SignatureClaim::L0Proof(proof) => {
                    MlDsa65L0Transcript::replay(&binding.l0_statement, proof).map_err(|error| {
                        QuorumError::L0ProofFailed {
                            signer_index: binding.signer_index,
                            error,
                        }
                    })?;
                }
            }
            bindings.push(binding);
        }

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
        let key_ids: Vec<Hash> = bindings.iter().map(|b| b.key_id).collect();
        let batch_public_inputs_hash = BatchStatement {
            domain_hash: statement.domain_hash,
            action_hash: statement.action_hash,
            key_ids: &key_ids,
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

        let key_ids: Vec<Hash> = certificate.bindings.iter().map(|b| b.key_id).collect();
        let expected_batch = BatchStatement {
            domain_hash: certificate.statement.domain_hash,
            action_hash: certificate.statement.action_hash,
            key_ids: &key_ids,
        }
        .public_inputs_hash();
        if certificate.batch_public_inputs_hash != expected_batch {
            return Err(QuorumError::BatchHashMismatch);
        }

        let expected_cert_digest = compute_certificate_digest(
            &certificate.statement,
            &certificate.batch_public_inputs_hash,
            certificate.total_approvals,
            certificate.total_weight,
            &certificate.groups,
        );
        if certificate.certificate_digest != expected_cert_digest {
            return Err(QuorumError::CertificateDigestMismatch);
        }
        Ok(())
    }
}
