//! Single-statement `C16` L2 STARK wrapper over `K384` for `ML-DSA-65` (`SCHEME_ID = 0x04`).

use std::sync::OnceLock;

use pq_hash::{K384, k384::Digest384, keccak256};
use stark_core::Proof;

use super::*;
use crate::{
    encoding::{
        Hash, MLDSA_PURE_MODE, Mode, Policy, ROSTER_SIZE, SCHEME_ID_ML_DSA_65, Word32, encode_hash,
        program_id,
    },
    engine::check_key,
    roster::{KeccakMembershipPath, dummy_key_id},
};

pub struct VerifyL1b;
impl Spec for VerifyL1b {
    type Child = L1b<4>;
    type Hasher = K384;
    const DOMAIN: &'static [u8] = crate::encoding::PROGRAM_ID_DOMAIN;
    const PERIOD: usize = 8192;
    const PARAMS: Params = L1B_PARAMS;
    const ROWS: usize = L1b::<4>::ROWS;
    const CHILD_PERIOD: usize = L1B_PERIOD;
    const SINGLE_L2: bool = true;
}

pub type SingleSlot = Engine<1, 56, VerifyL1b>;

pub const SINGLE_PARAMS: Params = Params {
    final_len: 16,
    ..L2_PARAMS
};

static L2_KEY: OnceLock<Key<K384>> = OnceLock::new();

impl L1b<4> {
    pub fn preprocess_single(&self) -> Result<PreprocessedCommit<Poseidon2W12>> {
        self.commit(L1B_PARAMS)
    }
}

impl SingleSlot {
    pub fn child_key() -> Result<Key<Poseidon2W12>> {
        let Key {
            n,
            period,
            params,
            root,
        } = L1b::<4>::key()?;
        Ok(Key {
            n,
            period,
            params,
            root,
        })
    }

    pub fn new() -> Result<Self> {
        let key = Self::child_key()?;
        Self::compile(
            key.root.ok_or(Error::Parameters)?,
            key.prefix::<L1b<4>>()?.state(),
        )
    }

    pub fn preprocess(&self) -> Result<PreprocessedCommit<K384>> {
        self.commit(SINGLE_PARAMS)
    }
}

/// Deterministically derive and cache the `K384` verifier key for `MlDsa65WrapAir`.
pub fn l2_key() -> Result<Key<K384>> {
    if let Some(&k) = L2_KEY.get() {
        return Ok(k);
    }
    let slot = SingleSlot::new()?;
    let k = slot.preprocess()?.key();
    let _ = L2_KEY.set(k);
    Ok(k)
}

pub fn l2_fixed_root() -> Result<Digest384> {
    l2_key()?.root.ok_or(Error::Parameters)
}

/// One enrolled signer's public roster membership record encoded in the EVM L2 wire header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireSignerRecord {
    pub path: KeccakMembershipPath,
    pub weight: u32,
    pub key_id: Hash,
}

/// `C16` L2 STARK wrapper binding `(rosterRoot, domainHash, actionHash, policyWord)`,
/// `count` distinct enrolled `ML-DSA-65` signers, and `BatchStatement::public_inputs_hash()`
/// directly into the `K384` transcript via `Air::public_inputs_hash()`.
pub struct MlDsa65WrapAir {
    slot: SingleSlot,
    public: Vec<Fp>,
    header: Vec<u8>,
    hash: Word32,
}

impl MlDsa65WrapAir {
    pub fn new(
        roster_root: Word32,
        domain_hash: Word32,
        action_hash: Word32,
        policy_word: Word32,
        records: &[WireSignerRecord],
    ) -> Result<Self> {
        if roster_root == [0u8; 32] || records.is_empty() || records.len() > 16 {
            return Err(Error::Parameters);
        }
        let policy = Policy::from_bytes(&policy_word).map_err(|_| Error::Parameters)?;
        if policy.capacity() != 16 {
            return Err(Error::Parameters);
        }

        let dummy_id = dummy_key_id();
        let mut key_ids = Vec::with_capacity(records.len());
        let mut total_weight = 0u64;
        let mut prev_index: Option<u8> = None;
        let mut prev_bytes: Option<[u8; 48]> = None;

        for rec in records {
            if usize::from(rec.path.index) >= ROSTER_SIZE
                || !policy.accepts_weight(rec.weight)
                || rec.key_id == [Fp::ZERO; 6]
                || rec.key_id == dummy_id
            {
                return Err(Error::Parameters);
            }
            let id_bytes = encode_hash(rec.key_id);
            if let Some(pi) = prev_index
                && rec.path.index <= pi
            {
                return Err(Error::Parameters);
            }
            if let Some(pb) = prev_bytes
                && id_bytes <= pb
            {
                return Err(Error::Parameters);
            }
            if !rec.path.verify(&roster_root, &id_bytes, rec.weight) {
                return Err(Error::Parameters);
            }
            prev_index = Some(rec.path.index);
            prev_bytes = Some(id_bytes);
            total_weight = total_weight
                .checked_add(u64::from(rec.weight))
                .ok_or(Error::Parameters)?;
            key_ids.push(rec.key_id);
        }

        let achieved = match policy.mode() {
            Mode::Unweighted => records.len() as u64,
            Mode::Weighted => total_weight,
        };
        if achieved < u64::from(policy.threshold()) {
            return Err(Error::Parameters);
        }

        let batch = BatchStatement {
            domain_hash,
            action_hash,
            key_ids: &key_ids,
        };
        let public = batch.padded_words::<4>()?;
        let count = records.len() as u8;

        let mut header = Vec::with_capacity(163 + records.len() * 277 + 32 + 48);
        header.extend_from_slice(&[SCHEME_ID_ML_DSA_65, MLDSA_PURE_MODE]);
        header.extend_from_slice(&program_id());
        header.push(count);
        header.extend_from_slice(&roster_root);
        header.extend_from_slice(&domain_hash);
        header.extend_from_slice(&action_hash);
        header.extend_from_slice(&policy_word);
        for rec in records {
            header.push(rec.path.index);
            header.extend_from_slice(&rec.weight.to_be_bytes());
            header.extend_from_slice(&encode_hash(rec.key_id));
            for sib in &rec.path.siblings {
                header.extend_from_slice(sib);
            }
        }
        header.extend_from_slice(&batch.public_inputs_hash());
        let hash = keccak256(&header);
        header.extend_from_slice(&l2_fixed_root()?);

        Ok(Self {
            slot: SingleSlot::new()?,
            public,
            header,
            hash,
        })
    }

    pub fn key() -> Result<Key<K384>> {
        l2_key()
    }

    pub fn header(&self) -> &[u8] {
        &self.header
    }

    pub fn public_words(&self) -> &[Fp] {
        &self.public
    }

    pub fn statement_hash(&self) -> Word32 {
        self.hash
    }

    pub fn prove(&self, child: &Proof<Poseidon2W12>) -> Result<Proof<K384>> {
        let b = L1b::<4>::new(&L1a::key()?)?;
        stark_core::verify(&b, &SingleSlot::child_key()?, &self.public, child)?;
        let witness = self
            .slot
            .witness_words(core::array::from_ref(child), &self.public)?;
        let cache = self.slot.preprocess()?;
        check_key(&cache.key(), Self::key()?)?;
        stark_core::prove(self, &cache, &self.public, witness)
    }

    pub fn to_evm_wire(&self, proof: &Proof<K384>) -> Result<Vec<u8>> {
        let mut wire = self.header.clone();
        let key = Self::key()?;
        stark_core::verify(self, &key, &self.public, proof)?;
        wire.extend(proof.to_multiproof_bytes(self, &key, &self.public)?);
        Ok(wire)
    }

    pub fn from_evm_wire(&self, wire: &[u8]) -> Result<Proof<K384>> {
        let bytes = wire
            .strip_prefix(self.header.as_slice())
            .ok_or(Error::Shape)?;
        let key = Self::key()?;
        let proof = Proof::from_multiproof_bytes(self, &key, &self.public, bytes)?;
        stark_core::verify(self, &key, &self.public, &proof)?;
        Ok(proof)
    }
}

impl Air for MlDsa65WrapAir {
    const DOMAIN: &'static [u8] = SingleSlot::DOMAIN;
    const MAIN_COLS: usize = SingleSlot::MAIN_COLS;
    const PREP_COLS: usize = SingleSlot::PREP_COLS;
    const AUX_COLS: usize = SingleSlot::AUX_COLS;
    const NEXT_COLS: &'static [usize] = SingleSlot::NEXT_COLS;
    const MAX_DEGREE: usize = SingleSlot::MAX_DEGREE;
    const NUM_CONSTRAINTS: usize = SingleSlot::NUM_CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = SingleSlot::PUBLIC_INPUTS_LEN;

    fn public_inputs_hash(&self) -> Option<[u8; 32]> {
        Some(self.hash)
    }

    fn public_eval(&self, public: &[Fp], challenges: [Fp3; 2]) -> Fp3 {
        self.slot.public_eval(public, challenges)
    }

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        self.slot.eval_constraints(f, emit)
    }

    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        public: &[Fp],
        challenges: [Fp3; 2],
    ) -> Result<Columns<Fp3>> {
        self.slot.auxiliary(main, public, challenges)
    }
}
