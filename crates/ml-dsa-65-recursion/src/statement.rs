//! L0 statements, Poseidon2-W12 transcript replay, and unpadded `SCHEME_ID = 0x04` batch commitments.

use pq_field::{Fp, Fp3};
use pq_hash::{Transcript, keccak256, poseidon2_w12::Digest};
use stark_core::{Error, Result};

use crate::{
    domain::{Draw, check_shape, openings, query_bits},
    encoding::{
        Hash, MLDSA_PK_LEN, MLDSA_PURE_MODE, MLDSA_SIG_LEN, SCHEME_ID_ML_DSA_65, Word32,
        encode_hash, signing_message,
    },
    l0_air::{
        L0_PARAMS, MlDsa65L0Proof, MlDsa65RecL0Air, PERIOD, PUBLIC_INPUTS_LEN, ROWS, l0_key,
        prove_mldsa65_l0, public_words, verify_mldsa65_l0,
    },
};

/// Bound `ML-DSA-65` L0 statement committed by `MlDsa65RecL0Air`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L0Statement {
    pub key_id: Hash,
    pub domain_hash: Word32,
    pub action_hash: Word32,
}

impl L0Statement {
    pub fn public_words(&self) -> [Fp; PUBLIC_INPUTS_LEN] {
        public_words(self.key_id, &self.domain_hash, &self.action_hash)
    }

    pub fn signing_message(&self) -> [u8; 64] {
        signing_message(&self.domain_hash, &self.action_hash)
    }

    /// Verify `(pk, sig)` with the reference FIPS 204 verifier, ensure `pk` expands
    /// to `self.key_id`, and generate a recursive `MlDsa65L0Proof`.
    pub fn prove(
        &self,
        pk: &[u8; MLDSA_PK_LEN],
        sig: &[u8; MLDSA_SIG_LEN],
    ) -> Result<MlDsa65L0Proof> {
        let msg = self.signing_message();
        if !ml_dsa_65::verify(pk, &msg, b"", sig) {
            return Err(Error::Witness);
        }
        let (computed_id, proof) = prove_mldsa65_l0(pk, &self.domain_hash, &self.action_hash, sig)?;
        if computed_id != self.key_id {
            return Err(Error::Witness);
        }
        Ok(proof)
    }

    pub fn verify(&self, proof: &MlDsa65L0Proof) -> Result<()> {
        check_shape(
            proof,
            L0_PARAMS,
            stark_core::ood_len::<MlDsa65RecL0Air>(),
            &openings::<MlDsa65RecL0Air>(ROWS, PERIOD, L0_PARAMS)?,
        )?;
        verify_mldsa65_l0(self.key_id, &self.domain_hash, &self.action_hash, proof)
    }
}

/// Ordered unpadded `SCHEME_ID = 0x04` batch commitment preventing repeat-last ambiguity.
pub struct BatchStatement<'a> {
    pub domain_hash: Word32,
    pub action_hash: Word32,
    pub key_ids: &'a [Hash],
}

impl BatchStatement<'_> {
    /// Fixed ASCII tag, `[0x04, 0x00]`, u64 BE active count, `domain_hash`,
    /// `action_hash`, then the ordered 48-byte canonical `key_id`s.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(30 + 2 + 8 + 32 + 32 + 48 * self.key_ids.len());
        bytes.extend_from_slice(b"glaux.mldsa65.scheme4.batch.v1");
        bytes.extend_from_slice(&[SCHEME_ID_ML_DSA_65, MLDSA_PURE_MODE]);
        bytes.extend_from_slice(&(self.key_ids.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&self.domain_hash);
        bytes.extend_from_slice(&self.action_hash);
        for &id in self.key_ids {
            bytes.extend_from_slice(&encode_hash(id));
        }
        bytes
    }

    pub fn public_inputs_hash(&self) -> Word32 {
        keccak256(&self.encode())
    }

    /// Expand the unpadded active signers to `4 * M` slots (`20 * 4 * M` words)
    /// via repeat-last padding, enforcing strictly ascending canonical `key_id`s.
    pub fn padded_words<const M: usize>(&self) -> Result<Vec<Fp>> {
        if !matches!(M, 4 | 16 | 32) || self.key_ids.is_empty() || self.key_ids.len() > 4 * M {
            return Err(Error::Parameters);
        }
        if self
            .key_ids
            .windows(2)
            .any(|pair| encode_hash(pair[0]) >= encode_hash(pair[1]))
        {
            return Err(Error::Parameters);
        }
        let last = *self.key_ids.last().unwrap();
        Ok(self
            .key_ids
            .iter()
            .copied()
            .chain(core::iter::repeat(last))
            .take(4 * M)
            .flat_map(|id| public_words(id, &self.domain_hash, &self.action_hash))
            .collect())
    }
}

/// Verified Poseidon2-W12 challenges and query decompositions for one `MlDsa65L0Proof`.
#[derive(Debug)]
pub struct MlDsa65L0Transcript {
    pub challenges: [Fp3; 2],
    pub alpha: Fp3,
    pub z: Fp3,
    pub rho: Fp3,
    pub linear: Fp3,
    pub betas: Vec<Fp3>,
    pub post_nonce: Digest,
    pub draws: Vec<Draw>,
}

impl MlDsa65L0Transcript {
    pub fn replay(statement: &L0Statement, proof: &MlDsa65L0Proof) -> Result<Self> {
        statement.verify(proof)?;
        let key = l0_key();
        let mut t = key.prefix::<MlDsa65RecL0Air>()?;
        t.absorb_fp_slice(&statement.public_words());
        t.absorb_digest(proof.main);
        let challenges = [t.squeeze_fp3(), t.squeeze_fp3()];
        t.absorb_digest(proof.aux.ok_or(Error::Shape)?);
        let alpha = t.squeeze_fp3();
        t.absorb_digest(proof.quotient);
        let z = t.squeeze_fp3();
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
        if !t.valid_nonce(proof.nonce, key.params.grinding) {
            return Err(Error::Grinding);
        }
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
