//! Two recursive layers over Pure SLH-DSA-SHA2-128s statements.
use super::*;
use slh_air::{SLH_L0_PARAMS, SlhAir, SlhProof};
mod keys;
pub use keys::*;
pub const SLH_L1A_PERIOD: usize = 16_384;
pub const SLH_L1A_ROWS: usize = 4 * SLH_L1A_PERIOD;
pub const SLH_L1A_PARAMS: Params = Params {
    queries: 30,
    ..L1_PARAMS
};
pub const OPENINGS_SLH_L1A: [(usize, usize); 8] = [
    (177, 22),
    (56, 20),
    (21, 22),
    (21, 22),
    (24, 19),
    (24, 16),
    (24, 13),
    (6, 12),
];

pub struct L1aSpec;
impl Spec for L1aSpec {
    type Child = SlhAir;
    type Hasher = Poseidon2W12;
    const DOMAIN: &'static [u8] = b"glaux.rec.slh.l1a.v1";
    const PERIOD: usize = SLH_L1A_PERIOD;
    const ROWS: usize = slh_air::SLH_L0_ROWS;
    const PARAMS: Params = SLH_L0_PARAMS;
    const ROOT: [u64; 6] = slh_air::SLH_PREP_ROOT;
    const OPENINGS: &'static [(usize, usize)] = &slh_air::OPENINGS_SLH_L0;
    fn vk() -> Digest {
        slh_air::VK_DIGEST_SLH_L0
    }
}
pub struct L1bSpec;
impl Spec for L1bSpec {
    type Child = RecSlhAir;
    type Hasher = Poseidon2K384;
    const DOMAIN: &'static [u8] = b"glaux.rec.slh.l1b.v1";
    const PERIOD: usize = crate::PERIOD;
    const ROWS: usize = SLH_L1A_ROWS;
    const PARAMS: Params = SLH_L1A_PARAMS;
    const ROOT: [u64; 6] = SLH_L1A_PREP_ROOT;
    const OPENINGS: &'static [(usize, usize)] = &OPENINGS_SLH_L1A;
    fn vk() -> Digest {
        VK_DIGEST_SLH_L1A
    }
}
pub type RecSlhAir = Engine<4, 56, L1aSpec>;
pub type RecSlhAggAir<const M: usize> = Engine<M, 55, L1bSpec>;
pub type SlhL1aCache = PreprocessedCommit<Poseidon2W12>;
pub type SlhL1aKey = Key<Poseidon2W12>;
pub type SlhL1aProof = stark_core::Proof<Poseidon2W12>;
/// Canonical public key bytes followed by a 32-byte message.
pub type SlhSlot = ([u8; 32], [u8; 32]);
pub fn slh_public_inputs(pairs: &[SlhSlot]) -> Vec<Fp> {
    pairs
        .iter()
        .flat_map(|(pk, msg)| slh_air::slh_public_words(pk, msg))
        .collect()
}
pub fn slh_l1a_key() -> SlhL1aKey {
    Key {
        n: SLH_L1A_ROWS,
        period: SLH_L1A_PERIOD,
        params: SLH_L1A_PARAMS,
        root: Some(SLH_L1A_PREP_ROOT.map(fp)),
    }
}
fn check_a(key: &SlhL1aKey) -> Result<()> {
    if key.n != SLH_L1A_ROWS
        || key.period != SLH_L1A_PERIOD
        || key.params != SLH_L1A_PARAMS
        || key.root != slh_l1a_key().root
        || key.prefix::<RecSlhAir>()?.state() != VK_DIGEST_SLH_L1A
    {
        return Err(Error::Parameters);
    }
    Ok(())
}
fn check_b<const M: usize>(key: &L1Key) -> Result<()> {
    let i = [1, 2, 4, 16, 32]
        .iter()
        .position(|&n| n == M)
        .ok_or(Error::Parameters)?;
    if key.n != M * PERIOD
        || key.period != PERIOD
        || key.params != L1_PARAMS
        || key.root != Some(SLH_L1B_PREP_ROOTS[i].map(fp))
        || key.prefix::<RecSlhAggAir<M>>()?.state() != SLH_L1B_VK_DIGESTS[i]
    {
        return Err(Error::Parameters);
    }
    Ok(())
}
pub fn preprocess_slh_l1a() -> Result<SlhL1aCache> {
    RecSlhAir::new()?.preprocess(SLH_L1A_PARAMS)
}
pub fn preprocess_slh_l1b<const M: usize>() -> Result<L1Cache> {
    RecSlhAggAir::<M>::new()?.preprocess(L1_PARAMS)
}
impl RecSlhAir {
    pub fn witness(&self, children: &[SlhProof; 4], pairs: &[SlhSlot; 4]) -> Result<Columns<Fp>> {
        self.witness_words(children, &slh_public_inputs(pairs))
    }
}
impl<const M: usize> RecSlhAggAir<M> {
    pub fn witness(
        &self,
        children: &[SlhL1aProof; M],
        pairs: &[[SlhSlot; 4]; M],
    ) -> Result<Columns<Fp>> {
        self.witness_words(children, &slh_public_inputs(pairs.as_flattened()))
    }
}
pub fn prove_slh_l1a(
    children: &[SlhProof; 4],
    pairs: &[SlhSlot; 4],
    cache: &SlhL1aCache,
) -> Result<SlhL1aProof> {
    check_a(&cache.key())?;
    for (p, (pk, msg)) in children.iter().zip(pairs) {
        slh_air::verify_slh_l0(&slh_air::slh_l0_key(), pk, msg, p)?;
    }
    let air = RecSlhAir::new()?;
    let public = slh_public_inputs(pairs);
    let main = air.witness_words(children, &public)?;
    stark_core::prove(&air, cache, &public, main)
}
pub fn verify_slh_l1a(key: &SlhL1aKey, public: &[Fp], proof: &SlhL1aProof) -> Result<()> {
    check_a(key)?;
    stark_core::verify(&RecSlhAir::new()?, key, public, proof)
}
pub fn prove_slh_l1b<const M: usize>(
    children: &[SlhL1aProof; M],
    pairs: &[[SlhSlot; 4]; M],
    cache: &L1Cache,
) -> Result<L1Proof> {
    check_b::<M>(&cache.key())?;
    let public = slh_public_inputs(pairs.as_flattened());
    let key = slh_l1a_key();
    check_a(&key)?;
    let child = RecSlhAir::new()?;
    for (p, words) in children.iter().zip(public.as_chunks::<48>().0) {
        stark_core::verify(&child, &key, words, p)?;
    }
    let air = RecSlhAggAir::<M>::new()?;
    let main = air.witness_words(children, &public)?;
    stark_core::prove(&air, cache, &public, main)
}
pub fn verify_slh_l1b<const M: usize>(key: &L1Key, public: &[Fp], proof: &L1Proof) -> Result<()> {
    check_b::<M>(key)?;
    stark_core::verify(&RecSlhAggAir::<M>::new()?, key, public, proof)
}

/// Classical four-layer Johnson bound including lookup poles.
pub fn slh_union_bits<const M: usize>() -> f64 {
    Report::union_bound_4layer(
        M,
        &report::<SlhAir>(SLH_L0_PARAMS, slh_air::SLH_L0_ROWS),
        &report::<RecSlhAir>(SLH_L1A_PARAMS, SLH_L1A_ROWS),
        &report::<RecSlhAggAir<M>>(L1_PARAMS, M * PERIOD),
        &wrap_report(),
    )
}

#[cfg(test)]
mod tests;
