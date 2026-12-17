//! Outer query geometry and the public statement for a scheme-2 wrapper.
use super::*;

pub const L2_ROWS: usize = 32768;
pub const L2_PARAMS: Params = Params {
    blowup: 512,
    queries: 17,
    grinding: 29,
    dedup_queries: true,
    ..L1B_PARAMS
};
pub const SLOTS_PER_QUERY: usize = 256;

pub fn l2_layout<const M: usize>() -> Result<Vec<(usize, usize)>> {
    if !matches!(M, 4 | 16 | 32) {
        return Err(Error::Parameters);
    }
    openings::<L1b<M>>(L1b::<M>::ROWS, L1B_PERIOD, L1B_PARAMS)
}

pub fn l2_slots<const M: usize>() -> Result<usize> {
    // One segment head, then the padded leaf, path and root for each tree.
    let slots = 1 + l2_layout::<M>()?
        .iter()
        .map(|(len, d)| len / 6 + 1 + d + 1)
        .sum::<usize>();
    if slots > SLOTS_PER_QUERY || L1B_PARAMS.queries * SLOTS_PER_QUERY > L2_ROWS / 4 {
        return Err(Error::Parameters);
    }
    Ok(slots)
}

pub struct L2Statement {
    pub public_inputs_hash: [u8; 32],
    pub post_nonce: [Fp; 12],
}

impl L2Statement {
    /// Both keys must be trusted preprocessing outputs for this pad and fan-in.
    pub fn replay<const M: usize>(
        batch: &BatchStatement<'_>,
        l1a_key: &Key<Poseidon2W12>,
        key: &Key<Poseidon2K384>,
        proof: &stark_core::Proof<Poseidon2K384>,
    ) -> Result<Self> {
        let public = batch.padded_words::<M>()?;
        if key.n != L1b::<M>::ROWS
            || key.period != L1B_PERIOD
            || key.params != L1B_PARAMS
            || key.root.is_none()
        {
            return Err(Error::Parameters);
        }
        check_shape(
            proof,
            key.params,
            stark_core::ood_len::<L1b<M>>(),
            &l2_layout::<M>()?,
        )?;
        let air = L1b::<M>::new(batch.pad, l1a_key)?;
        stark_core::verify(&air, key, &public, proof)?;
        let mut t = key.prefix::<L1b<M>>()?;
        t.absorb_fp_slice(&public);
        t.absorb_digest(proof.main);
        t.squeeze_fp3();
        t.squeeze_fp3();
        t.absorb_digest(proof.aux.ok_or(Error::Shape)?);
        t.squeeze_fp3();
        t.absorb_digest(proof.quotient);
        while t.squeeze_fp3().0[2] == Fp::ZERO {}
        t.absorb_fp3_slice(&proof.ood);
        t.squeeze_fp3();
        t.squeeze_fp3();
        for &digest in &proof.fri {
            t.absorb_digest(digest);
            t.squeeze_fp3();
        }
        t.absorb_fp3_slice(&proof.final_poly);
        t.absorb_bytes(&proof.nonce.to_be_bytes());
        let post_nonce = t
            .state()
            .as_chunks::<4>()
            .0
            .first_chunk::<12>()
            .unwrap()
            .map(|w| Fp::from(u32::from_be_bytes(w)));
        Ok(Self {
            public_inputs_hash: batch.public_inputs_hash(),
            post_nonce,
        })
    }
}
