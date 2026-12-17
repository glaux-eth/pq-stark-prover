//! Fixed commitments and the public dummy slot proof.
use pq_field::{Fp, Fp3};
use pq_hash::{GenericMerkleProof, keccak256};
use slh_air::{OPENINGS_SLH_L0, SLH_L0_PARAMS, SlhAir, SlhProof, slh_l0_key, verify_slh_l0};
use stark_core::{Error, Opening, Proof, Query, Result, ood_len};

pub use quorum_air::{
    l1b::{
        QUORUM_L1A_PREP_ROOT, QUORUM_L1A_VK_DIGEST, QUORUM_L1B_PREP_ROOTS, QUORUM_L1B_VK_DIGESTS,
        check_l1b_key, l1a_key, l1b_key,
    },
    roster::{DUMMY_KEY_ID, DUMMY_PK},
};

pub const DUMMY_MSG: [u8; 32] = [
    1, 233, 138, 182, 61, 68, 120, 250, 113, 134, 245, 254, 248, 92, 117, 167, 112, 166, 82, 232,
    15, 46, 167, 181, 184, 109, 81, 235, 95, 134, 69, 215,
];
pub const DUMMY_L0_KECCAK: [u8; 32] = [
    253, 83, 175, 221, 200, 80, 179, 89, 96, 146, 27, 221, 131, 96, 9, 99, 131, 223, 204, 89, 164,
    205, 133, 195, 51, 116, 78, 58, 61, 181, 101, 170,
];
pub const DUMMY_L0_BYTES: &[u8] = include_bytes!("../../../vectors/quorum/dummy-l0.bin");

pub fn load_dummy_l0() -> Result<SlhProof> {
    if keccak256(DUMMY_L0_BYTES) != DUMMY_L0_KECCAK {
        return Err(Error::Merkle);
    }
    let proof = decode_l0(DUMMY_L0_BYTES)?;
    verify_slh_l0(&slh_l0_key(), &DUMMY_PK, &DUMMY_MSG, &proof)?;
    Ok(proof)
}

fn decode_l0(mut bytes: &[u8]) -> Result<SlhProof> {
    let main = read_digest(&mut bytes)?;
    let aux = Some(read_digest(&mut bytes)?);
    let quotient = read_digest(&mut bytes)?;
    let ood = read_many(ood_len::<SlhAir>(), || read_cubic(&mut bytes))?;
    let rounds = OPENINGS_SLH_L0.len() - 4;
    let fri = read_many(rounds, || read_digest(&mut bytes))?;
    let final_poly = read_many(SLH_L0_PARAMS.final_len, || read_cubic(&mut bytes))?;
    let nonce = u64::from_be_bytes(take(&mut bytes)?);
    let queries = read_many(SLH_L0_PARAMS.queries, || {
        let mut openings = OPENINGS_SLH_L0.into_iter().map(|(width, depth)| {
            Ok(Opening {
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

fn read_cubic(bytes: &mut &[u8]) -> Result<Fp3> {
    Ok(Fp3([
        read_field(bytes)?,
        read_field(bytes)?,
        read_field(bytes)?,
    ]))
}

fn read_digest(bytes: &mut &[u8]) -> Result<[Fp; 6]> {
    let mut digest = [Fp::ZERO; 6];
    for limb in &mut digest {
        *limb = read_field(bytes)?;
    }
    Ok(digest)
}
