use super::*;
use lean_sphincs_air::{
    PERIOD, ROWS, lean_sphincs_l0_key, public_words, vk_digest_lean_sphincs_l0,
};
use lean_sphincs_core::{MSG_LEN, PK_LEN};
use pq_hash::keccak256;

pub type Pair = ([u8; PK_LEN], [u8; MSG_LEN]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L0Statement {
    pub pk: [u8; PK_LEN],
    pub msg: [u8; MSG_LEN],
    pub pad: DomainPad,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Initial,
    Recursive,
}

impl Profile {
    pub const fn params(self) -> Params {
        match self {
            Self::Initial => lean_sphincs_air::PARAMS,
            Self::Recursive => RECURSIVE_L0_PARAMS,
        }
    }

    pub fn prefix(self, pad: DomainPad) -> Result<pq_hash::Poseidon2W12Transcript> {
        let t = self.key(pad).prefix::<LeanSphincsAir>()?;
        let expected = match self {
            Self::Initial => vk_digest_lean_sphincs_l0(pad),
            Self::Recursive => match pad {
                DomainPad::Keccak256 => [
                    12144023285048150555,
                    6003510975238255449,
                    3441412991333315721,
                    80645741178736217,
                    10888706233935123729,
                    4608613193607387924,
                ],
                DomainPad::Shake256 => [
                    8371612264017905909,
                    3616474157319618557,
                    7582047268548940827,
                    14003459414637750412,
                    16035888722004407107,
                    18275251829435497196,
                ],
            }
            .map(fp),
        };
        if t.state() != expected {
            return Err(Error::Parameters);
        }
        Ok(t)
    }

    pub fn key(self, pad: DomainPad) -> lean_sphincs_air::LeanSphincsKey {
        // Only the number of draws changes. The fixed LDE and root are identical.
        stark_core::Key {
            params: self.params(),
            ..lean_sphincs_l0_key(pad)
        }
    }
}

// Fixed-column commitments from preprocess(). The L1a fan-in is always
// four. L1b's evaluation coset depends on the number of child slots.
impl L1a {
    pub fn key(pad: DomainPad) -> Key<Poseidon2W12> {
        let root = match pad {
            DomainPad::Keccak256 => [
                13518640234720753232,
                6988615362445855511,
                1565551143734522245,
                10495855543879815489,
                7705646619058249085,
                12307807742764859980,
            ],
            DomainPad::Shake256 => [
                10188752450405085284,
                12666703736480002495,
                8043362848815691340,
                12759499921492070385,
                11716754706051514433,
                5380591785708424151,
            ],
        };
        Key {
            n: Self::ROWS,
            period: Self::PERIOD,
            params: L1A_PARAMS,
            root: Some(root.map(fp)),
        }
    }
}

impl<const M: usize> L1b<M> {
    pub fn key(pad: DomainPad) -> Result<Key<Poseidon2K384>> {
        let root = match (pad, M) {
            (DomainPad::Keccak256, 4) => [
                7611609630443951191,
                172248480863309775,
                12462296052533672473,
                17294338157948232470,
                11796219085796132213,
                13959516994141518265,
            ],
            (DomainPad::Shake256, 4) => [
                1036651801678081077,
                456690102212942662,
                2943478932756989255,
                2111779841375943334,
                13135422034763412160,
                7685022601516727054,
            ],
            (DomainPad::Keccak256, 16) => [
                17612207837772474532,
                8910397448616010305,
                13354970651427131493,
                17272969164013605322,
                3577956562393490447,
                16088588830740172050,
            ],
            (DomainPad::Shake256, 16) => [
                1310625553943669806,
                8682680519755932658,
                16683309725089699349,
                4798045671477861079,
                2773502916158895250,
                8905215702355985212,
            ],
            (DomainPad::Keccak256, 32) => [
                10901086310770589462,
                2995378919254100565,
                10731791240438655083,
                18251743995502227292,
                16662885377624744281,
                8502778767432960468,
            ],
            (DomainPad::Shake256, 32) => [
                8327745700948102376,
                1959735032887853132,
                1390708399920160175,
                15466927643594901420,
                14812375269851643032,
                16116271750866836206,
            ],
            _ => return Err(Error::Parameters),
        };
        Ok(Key {
            n: Self::ROWS,
            period: Self::PERIOD,
            params: L1B_PARAMS,
            root: Some(root.map(fp)),
        })
    }
}

pub(crate) fn check_key<H: pq_hash::StarkHasher>(key: &Key<H>, expected: Key<H>) -> Result<()> {
    if key.n != expected.n
        || key.period != expected.period
        || key.params != expected.params
        || key.root != expected.root
    {
        return Err(Error::Parameters);
    }
    Ok(())
}

impl L0Statement {
    pub fn public_words(&self) -> [Fp; PUBLIC_INPUTS_LEN] {
        public_words(&self.pk, &self.msg)
    }

    /// Produce the 84-query proof consumed by L1a.
    pub fn prove_recursive(
        &self,
        sig: &[u8; lean_sphincs_core::SIG_LEN],
    ) -> Result<LeanSphincsProof> {
        let main = lean_sphincs_air::build_trace(&self.pk, &self.msg, sig, self.pad)?;
        let cache = lean_sphincs_air::LeanSphincsCache::new::<LeanSphincsAir>(
            ROWS,
            RECURSIVE_L0_PARAMS,
            lean_sphincs_air::fixed_columns(self.pad),
        )?;
        if cache.key().root != Profile::Recursive.key(self.pad).root {
            return Err(Error::Parameters);
        }
        stark_core::prove(
            &LeanSphincsAir(self.pad),
            &cache,
            &self.public_words(),
            main,
        )
    }

    pub fn verify(&self, proof: &LeanSphincsProof) -> Result<()> {
        self.verify_profile(Profile::Initial, proof)
    }

    pub fn verify_profile(&self, profile: Profile, proof: &LeanSphincsProof) -> Result<()> {
        let params = profile.params();
        check_shape(
            proof,
            params,
            stark_core::ood_len::<LeanSphincsAir>(),
            &openings::<LeanSphincsAir>(ROWS, PERIOD, params)?,
        )?;
        stark_core::verify(
            &LeanSphincsAir(self.pad),
            &profile.key(self.pad),
            &self.public_words(),
            proof,
        )
    }
}

/// Scheme-specific batch header. The ordered commitments cover unpadded
/// pairs, so a repeated final pair cannot be mistaken for a shorter batch.
pub struct BatchStatement<'a> {
    pub pad: DomainPad,
    pub pairs: &'a [Pair],
}

impl BatchStatement<'_> {
    /// Fixed tag, scheme byte, suffix byte, u64 BE count, then 32-byte
    /// Keccak commitments to the fixed-width key and message, in order.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = b"glaux.lean_sphincs.scheme2.batch.v1".to_vec();
        bytes.extend([SCHEME_ID_LEAN_SPHINCS, self.pad as u8]);
        bytes.extend((self.pairs.len() as u64).to_be_bytes());
        for (pk, msg) in self.pairs {
            let mut input = [0; PK_LEN + MSG_LEN];
            input[..PK_LEN].copy_from_slice(pk);
            input[PK_LEN..].copy_from_slice(msg);
            bytes.extend(keccak256(&input));
        }
        bytes
    }

    pub fn public_inputs_hash(&self) -> [u8; 32] {
        keccak256(&self.encode())
    }

    pub fn padded_words<const M: usize>(&self) -> Result<Vec<Fp>> {
        if !matches!(M, 4 | 16 | 32) || self.pairs.is_empty() || self.pairs.len() > 4 * M {
            return Err(Error::Parameters);
        }
        Ok(self
            .pairs
            .iter()
            .chain(core::iter::repeat(self.pairs.last().unwrap()))
            .take(4 * M)
            .flat_map(|(pk, msg)| public_words(pk, msg))
            .collect())
    }
}

/// Verified Poseidon2W12 challenges and low-word decompositions in proof order.
#[derive(Debug)]
pub struct LeanSphincsL0Transcript {
    pub challenges: [Fp3; 2],
    pub alpha: Fp3,
    pub z: Fp3,
    pub rho: Fp3,
    pub linear: Fp3,
    pub betas: Vec<Fp3>,
    pub post_nonce: Digest,
    pub draws: Vec<Draw>,
}

impl LeanSphincsL0Transcript {
    pub fn replay(statement: &L0Statement, proof: &LeanSphincsProof) -> Result<Self> {
        Self::replay_profile(Profile::Initial, statement, proof)
    }
    pub fn replay_profile(
        profile: Profile,
        statement: &L0Statement,
        proof: &LeanSphincsProof,
    ) -> Result<Self> {
        statement.verify_profile(profile, proof)?;
        let key = profile.key(statement.pad);
        let mut t = profile.prefix(statement.pad)?;
        t.absorb_fp_slice(&statement.public_words());
        t.absorb_digest(proof.main);
        let challenges = [t.squeeze_fp3(), t.squeeze_fp3()];
        t.absorb_digest(proof.aux.ok_or(Error::Shape)?);
        let alpha = t.squeeze_fp3();
        t.absorb_digest(proof.quotient);
        let z = t.squeeze_fp3();
        // A static recursion slot can only represent first-try samples.
        if z.0[2] == Fp::ZERO {
            return Err(Error::Witness);
        }
        t.absorb_fp3_slice(&proof.ood);
        let rho = t.squeeze_fp3();
        let linear = t.squeeze_fp3();
        let betas = proof
            .fri
            .iter()
            .map(|&d| {
                t.absorb_digest(d);
                t.squeeze_fp3()
            })
            .collect();
        t.absorb_fp3_slice(&proof.final_poly);
        t.absorb_bytes(&proof.nonce.to_be_bytes());
        let post_nonce = t.state();
        let bits = query_bits(key.n, key.params.blowup)?;
        let mut draws = Vec::with_capacity(key.params.queries);
        for _ in &proof.queries {
            let mut first = pq_hash::Poseidon2W12Sponge::new(9);
            first.absorb(&t.state());
            first.absorb(&[Fp::from(u32::from(bits))]);
            if first.finish()[0].as_u64() == pq_field::P - 1 {
                return Err(Error::Witness);
            }
            let index = t.squeeze_bits(bits);
            let draw = Draw::from_word(t.state()[0].as_u64() as u32, bits)?;
            if draw.index != index {
                return Err(Error::Witness);
            }
            draws.push(draw);
        }
        Ok(Self {
            challenges,
            alpha,
            z,
            rho,
            linear,
            betas,
            post_nonce,
            draws,
        })
    }
}
