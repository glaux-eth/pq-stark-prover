//! Blinded L0 using the pinned signature AIR and fixed program.
use pq_hash::Poseidon2W12;
use quorum_zk::stark::{Key, PreprocessedCommit, Proof, prove_slot, verify_blinded};
use slh_air::{
    SLH_L0_PERIOD, SLH_L0_ROWS, SLH_PREP_ROOT, SlhAir, build_slh_trace, schedule, slh_public_words,
};
use stark_core::Result;
pub const SLH_L0_PARAMS: stark_core::Params = stark_core::Params {
    final_len: 129,
    ..slh_air::SLH_L0_PARAMS
};
pub const OPENINGS_SLH_L0: [(usize, usize); 8] = {
    let mut v = slh_air::OPENINGS_SLH_L0;
    v[3].0 = 27;
    v
};
pub type SlhProof<E = Fp3> = Proof<Poseidon2W12, E>;
pub type SlhCache = PreprocessedCommit<Poseidon2W12>;
pub type SlhKey = Key<Poseidon2W12>;
pub fn preprocess_slh_l0() -> Result<SlhCache> {
    SlhCache::new::<SlhAir>(SLH_L0_ROWS, SLH_L0_PARAMS, schedule::fixed())
}
pub fn slh_l0_key() -> SlhKey {
    SlhKey {
        n: SLH_L0_ROWS,
        period: SLH_L0_PERIOD,
        params: SLH_L0_PARAMS,
        root: Some(SLH_PREP_ROOT.map(|x| pq_field::Fp::from_canonical_checked(x).unwrap())),
    }
}
pub fn vk_digest_slh_l0() -> pq_hash::poseidon2_w12::Digest {
    slh_l0_key().prefix::<SlhAir>().unwrap().state()
}
fn validate(key: &SlhKey) -> Result<()> {
    if key.n != SLH_L0_ROWS
        || key.period != SLH_L0_PERIOD
        || key.params != SLH_L0_PARAMS
        || key.root != slh_l0_key().root
    {
        return Err(stark_core::Error::Parameters);
    }
    Ok(())
}

pub fn prove_slh_l0(
    cache: &SlhCache,
    pk: &[u8; 32],
    msg: &[u8; 32],
    sig: &slh_dsa::Signature,
) -> Result<SlhProof> {
    prove_l0_slot(cache, pk, msg, sig, 0)
}
pub fn prove_l0_slot(
    cache: &SlhCache,
    pk: &[u8; 32],
    msg: &[u8; 32],
    sig: &slh_dsa::Signature,
    slot: u32,
) -> Result<SlhProof> {
    validate(&cache.key())?;
    prove_slot(
        &SlhAir,
        cache,
        &slh_public_words(pk, msg),
        build_slh_trace(pk, msg, sig)?,
        slot,
    )
}
pub fn verify_slh_l0(key: &SlhKey, pk: &[u8; 32], msg: &[u8; 32], proof: &SlhProof) -> Result<()> {
    validate(key)?;
    verify_blinded(&SlhAir, key, &slh_public_words(pk, msg), proof)
}
use pq_field::{Fp, Fp3};
use pq_hash::GenericMerkleProof;
use quorum_zk::stark::{Opening, Query, ood_len_ext};
use stark_core::Error;
/// Parse the fixed L0 layout. Call verify_slh_l0 before using a proof.
pub fn decode_l0(bytes: &[u8]) -> Result<SlhProof> {
    decode_fixed::<SlhAir, Fp3>(bytes, SLH_L0_PARAMS, &OPENINGS_SLH_L0)
}

// L0 and L1a use the same salted Poseidon layout. All lengths come from the AIR.
pub(crate) fn decode_fixed<A: stark_core::Air<E>, E: stark_core::ExtField>(
    mut bytes: &[u8],
    params: stark_core::Params,
    openings: &[(usize, usize)],
) -> Result<Proof<Poseidon2W12, E>> {
    let main = read_digest(&mut bytes)?;
    let aux = Some(read_digest(&mut bytes)?);
    let quotient = read_digest(&mut bytes)?;
    let ood = read_many(ood_len_ext::<A, E>(), || E::read(&mut bytes))?;
    let rounds = openings.len() - 4;
    let fri = read_many(rounds, || read_digest(&mut bytes))?;
    let final_poly = read_many(params.final_len, || E::read(&mut bytes))?;
    let nonce = u64::from_be_bytes(take(&mut bytes)?);
    let queries = read_many(params.queries, || {
        let mut openings = openings
            .iter()
            .copied()
            .enumerate()
            .map(|(tree, (width, depth))| {
                let salt = if tree == 1 {
                    None
                } else {
                    let (v, tail) = bytes.split_first_chunk::<32>().ok_or(Error::Shape)?;
                    if E::LIMBS == 4
                        && v.as_chunks::<8>()
                            .0
                            .iter()
                            .any(|&limb| Fp::from_be_bytes_checked(limb).is_none())
                    {
                        return Err(Error::Shape);
                    }
                    bytes = tail;
                    Some(*v)
                };
                Ok(Opening {
                    salt,
                    row: read_many(width, || read_field(&mut bytes))?,
                    path: GenericMerkleProof {
                        siblings: read_many(depth, || read_digest(&mut bytes))?,
                    },
                })
            });
        Ok(Query {
            main: openings.next().ok_or(Error::Shape)??,
            fixed: Some(openings.next().ok_or(Error::Shape)??),
            aux: Some(openings.next().ok_or(Error::Shape)??),
            quotient: openings.next().ok_or(Error::Shape)??,
            fri: openings.collect::<Result<_>>()?,
        })
    })?;
    if !bytes.is_empty() {
        return Err(Error::Shape);
    }
    Ok(Proof {
        main,
        aux,
        quotient,
        ood,
        fri,
        final_poly,
        nonce,
        queries,
    })
}

fn read_many<T>(n: usize, mut read: impl FnMut() -> Result<T>) -> Result<Vec<T>> {
    (0..n).map(|_| read()).collect()
}

fn take(bytes: &mut &[u8]) -> Result<[u8; 8]> {
    let (word, rest) = bytes.split_first_chunk().ok_or(Error::Shape)?;
    *bytes = rest;
    Ok(*word)
}

fn read_field(bytes: &mut &[u8]) -> Result<Fp> {
    Fp::from_be_bytes_checked(take(bytes)?).ok_or(Error::Shape)
}

fn read_digest(bytes: &mut &[u8]) -> Result<[Fp; 6]> {
    let mut digest = [Fp::ZERO; 6];
    for limb in &mut digest {
        *limb = read_field(bytes)?;
    }
    Ok(digest)
}
