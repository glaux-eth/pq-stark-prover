//! Single-statement transparent C16. The L1b AIR and fixed columns are
//! unchanged. Its transcript uses the same permutation as its trees.
use super::*;
use pq_hash::{K384, keccak256};
use stark_core::Proof;

pub struct VerifyL1b;
impl Spec for VerifyL1b {
    type Child = L1b<4>;
    type Hasher = K384;
    const DOMAIN: &'static [u8] = b"glaux.leansphincs.stark.l2.v1";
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
impl L1b<4> {
    pub fn preprocess_single(&self) -> Result<PreprocessedCommit<Poseidon2W12>> {
        self.commit(L1B_PARAMS)
    }
}

impl SingleSlot {
    /// Both hashers commit identical Poseidon2 leaves and paths. The
    /// transcript type determines how this key derives its challenges.
    pub fn child_key() -> Result<Key<Poseidon2W12>> {
        let Key {
            n,
            period,
            params,
            root,
        } = L1b::<4>::key(DomainPad::Keccak256)?;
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
            DomainPad::Keccak256,
            key.root.ok_or(Error::Parameters)?,
            key.prefix::<L1b<4>>()?.state(),
        )
    }
    pub fn preprocess(&self) -> Result<PreprocessedCommit<K384>> {
        self.commit(SINGLE_PARAMS)
    }
}

pub const L2_FIXED_ROOT: [u8; 48] = [
    71, 87, 147, 56, 127, 80, 18, 49, 125, 123, 39, 106, 29, 160, 14, 231, 229, 118, 66, 175, 229,
    139, 30, 19, 235, 251, 180, 179, 58, 54, 233, 58, 93, 218, 178, 121, 225, 234, 226, 25, 205,
    91, 195, 236, 157, 127, 196, 225,
];

/// Public exact-set policy. The first eight bytes of policy are the signed
/// message domain. The final byte is the required number of distinct keys.
pub struct LeanSphincsWrapAir {
    slot: SingleSlot,
    public: Vec<Fp>,
    header: Vec<u8>,
    hash: [u8; 32],
}

impl LeanSphincsWrapAir {
    pub fn new(batch: &BatchStatement<'_>) -> Result<Self> {
        let public = batch.padded_words::<4>()?;
        let pairs = batch.pairs;
        let msg = pairs[0].1;
        if batch.pad != DomainPad::Keccak256
            || pairs.iter().any(|(_, m)| *m != msg)
            || pairs.windows(2).any(|p| p[0].0 >= p[1].0)
        {
            return Err(Error::Parameters);
        }
        let count = pairs.len() as u8;
        let mut keys = Vec::with_capacity(40 * pairs.len());
        for (key, _) in pairs {
            keys.extend(key);
        }
        let roster = keccak256(
            &[
                b"glaux.leansphincs.roster.v1".as_slice(),
                &[SCHEME_ID_LEAN_SPHINCS, count],
                &keys,
            ]
            .concat(),
        );
        let mut header = vec![SCHEME_ID_LEAN_SPHINCS, batch.pad as u8];
        header.extend(keccak256(Self::DOMAIN));
        header.push(count);
        header.extend(roster);
        header.extend(&msg[8..]);
        header.extend(&msg[..8]);
        header.extend([0; 23]);
        header.push(count);
        header.extend(keys);
        header.extend(batch.public_inputs_hash());
        let hash = keccak256(&header);
        // Supply the pinned root to the shared K384 multiproof reader.
        header.extend(L2_FIXED_ROOT);
        Ok(Self {
            slot: SingleSlot::new()?,
            public,
            header,
            hash,
        })
    }

    pub fn key() -> Key<K384> {
        Key {
            n: SingleSlot::ROWS,
            period: SingleSlot::PERIOD,
            params: SINGLE_PARAMS,
            root: Some(L2_FIXED_ROOT),
        }
    }

    pub fn header(&self) -> &[u8] {
        &self.header
    }
    pub fn public_words(&self) -> &[Fp] {
        &self.public
    }

    pub fn prove(&self, child: &Proof<Poseidon2W12>) -> Result<Proof<K384>> {
        let pad = DomainPad::Keccak256;
        let b = L1b::<4>::new(pad, &L1a::key(pad))?;
        stark_core::verify(&b, &SingleSlot::child_key()?, &self.public, child)?;
        let witness = self
            .slot
            .witness_words(core::array::from_ref(child), &self.public)?;
        let cache = self.slot.preprocess()?;
        check_key(&cache.key(), Self::key())?;
        stark_core::prove(self, &cache, &self.public, witness)
    }

    pub fn to_evm_wire(&self, proof: &Proof<K384>) -> Result<Vec<u8>> {
        let mut wire = self.header.clone();
        let key = Self::key();
        stark_core::verify(self, &key, &self.public, proof)?;
        wire.extend(proof.to_multiproof_bytes(self, &key, &self.public)?);
        Ok(wire)
    }

    /// The caller constructs this AIR from the *expected* unpadded batch.
    /// Require exact framing and verify both Merkle openings and algebra.
    pub fn from_evm_wire(&self, wire: &[u8]) -> Result<Proof<K384>> {
        let bytes = wire
            .strip_prefix(self.header.as_slice())
            .ok_or(Error::Shape)?;
        let key = Self::key();
        let proof = Proof::from_multiproof_bytes(self, &key, &self.public, bytes)?;
        stark_core::verify(self, &key, &self.public, &proof)?;
        Ok(proof)
    }
}
impl Air for LeanSphincsWrapAir {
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
