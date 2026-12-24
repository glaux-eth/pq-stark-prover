//! v0.6.0 keeps the ABI preimages and sets the high bit of the action byte.
use super::{
    ActionPreimage, Body, PREFIX_BYTES, Policy, Result, Roster, RotationContext, STATEMENT_BYTES,
    WireError, Word, by_capacity, field, transcript_error,
};
use pq_field::{Fp, Fp4};
use pq_hash::K384;
use quorum_air::fp4::wrap::{
    CONTEXT, CONTEXT_BYTES, HEADER_BYTES, L1Transcript, QuorumWrapAir, l2_key,
};
use quorum_zk::{
    stark::{Key, OuterHasher, Proof, ood_len_ext},
    verify_blinded_ext,
};
use stark_core::{Air, Error};

/// Keccak-256 of glaux.quorum.stark.zk.v1.fp4.
pub const PROGRAM_ID: Word = [
    225, 42, 131, 228, 182, 141, 33, 233, 33, 58, 142, 72, 155, 83, 190, 199, 233, 6, 172, 96, 164,
    213, 95, 128, 79, 185, 85, 185, 77, 64, 150, 58,
];
pub const PROFILE: u8 = 0x80;

pub fn build_rotate_preimage(
    context: RotationContext,
    successor: &Roster,
    new_policy: Policy,
) -> Result<ActionPreimage> {
    super::rotate_for(PROGRAM_ID, context, successor, new_policy)
}
pub fn statement_hash(statement: &[u8; STATEMENT_BYTES]) -> Word {
    super::hash_for(PROGRAM_ID, statement)
}
pub fn encode_quorum_proof(
    statement: &[u8; STATEMENT_BYTES],
    preimage: &ActionPreimage,
    wrapped: &[u8],
) -> Vec<u8> {
    super::encode_for(PROFILE, statement, preimage, wrapped)
}

type QuarticBody<'a> = Body<'a, CONTEXT_BYTES>;

pub fn verify_quorum_proof(hash: Word, policy: Word, proof: &[u8]) -> Result<()> {
    let body = QuarticBody::parse_for(hash, policy, proof, PROGRAM_ID, PROFILE, HEADER_BYTES)?;
    by_capacity!(body.capacity, verify_body(hash, &body))
}
fn verify_body<const M: usize>(hash: Word, body: &QuarticBody<'_>) -> Result<()> {
    verify_with::<M, K384>(hash, body, l2_key(), HEADER_BYTES)
}
pub(super) fn verify_with<const M: usize, H: OuterHasher>(
    hash: Word,
    body: &QuarticBody<'_>,
    key: Key<H>,
    header: usize,
) -> Result<()>
where
    H::Transcript: stark_core::ExtTranscript<Fp4>,
{
    let layer = checked_layer(&key, header)?;
    if body.outer.len() < header {
        return Err(WireError::Shape);
    }
    let mut context = [Fp::ZERO; CONTEXT];
    let (words, nonce) = body.context.split_at(CONTEXT * 8);
    for (x, word) in context.iter_mut().zip(words.as_chunks().0) {
        *x = field(word)?
    }
    if M == 4 && context[36..42] != [Fp::ZERO; 6] {
        return Err(WireError::UnusedRoot);
    }
    let digest = core::mem::size_of::<H::Digest>();
    let start = 2 * digest;
    let end = start + 32 * ood_len_ext::<QuorumWrapAir<M>, Fp4>();
    let final_start = end + layer.folds().len() * digest;
    for range in [start..end, final_start..header - 8] {
        for &word in body.outer[range].as_chunks::<32>().0 {
            Fp4::from_be_bytes_checked(word).ok_or(WireError::Canonical)?;
        }
    }
    let inner = L1Transcript::<M>::replay(
        &context,
        u64::from_be_bytes(nonce.try_into().unwrap()),
        &body.statement,
    )
    .map_err(|e| match e {
        Error::Constraint => WireError::OodL1b,
        _ => transcript_error(e),
    })?;
    let air = inner.outer_air(hash).map_err(transcript_error)?;
    let proof = Proof::<H, Fp4>::from_multiproof_bytes(&air, &key, inner.public(), body.outer)
        .map_err(|e| match e {
            Error::Grinding => WireError::Grinding,
            _ => WireError::Multiproof,
        })?;
    verify_blinded_ext(&air, &key, inner.public(), &proof).map_err(|e| match e {
        Error::Constraint => WireError::OodL2,
        Error::Fri => WireError::Fri,
        Error::Merkle => WireError::Multiproof,
        _ => transcript_error(e),
    })
}

/// Exact byte count for a given sequence of distinct natural L2 draws.
pub fn wire_size(action: &ActionPreimage, draws: &[usize]) -> Result<usize> {
    size_for(action, Some(draws), l2_key(), HEADER_BYTES)
}
pub fn max_wire_size(action: &ActionPreimage) -> usize {
    size_for(action, None, l2_key(), HEADER_BYTES).unwrap()
}
fn checked_layer<H: OuterHasher>(key: &Key<H>, header: usize) -> Result<quorum_zk::Layer> {
    let layer = key.quartic_layer().map_err(|_| WireError::Shape)?;
    let roots = 2 + layer.folds().len();
    let words = ood_len_ext::<QuorumWrapAir<4>, Fp4>() + key.params.final_len;
    if !matches!(
        layer,
        quorum_zk::Layer::L2 | quorum_zk::Layer::Fp4Compact128 | quorum_zk::Layer::Fp4Compact128V2
    ) || header != roots * size_of::<H::Digest>() + 32 * words + 8
    {
        return Err(WireError::Shape);
    }
    Ok(layer)
}

pub(super) fn size_for<H: OuterHasher>(
    action: &ActionPreimage,
    draws: Option<&[usize]>,
    key: Key<H>,
    header: usize,
) -> Result<usize> {
    let layer = checked_layer(&key, header)?;
    let domain = key.n * key.params.blowup;
    if let Some(draws) = draws
        && (draws.len() != key.params.queries
            || draws
                .iter()
                .enumerate()
                .any(|(i, &d)| d >= domain || draws[..i].contains(&d)))
    {
        return Err(WireError::Shape);
    }
    let mut total = PREFIX_BYTES + action.as_bytes().len() + CONTEXT_BYTES + header;
    let widths = [QuorumWrapAir::<4>::MAIN_COLS, 4 * (quorum_zk::CHUNKS + 1)];
    let mut size = domain;
    let salt = if layer == quorum_zk::Layer::L2 { 32 } else { 0 };
    for (tree, width) in widths
        .into_iter()
        .chain(layer.folds().iter().map(|k| 4 * k))
        .enumerate()
    {
        if tree >= 2 {
            size /= layer.folds()[tree - 2];
        }
        let nodes = |height: u32| -> usize {
            if let Some(draws) = draws {
                let mut ids = draws
                    .iter()
                    .map(|&i| {
                        let id = if tree < 2 {
                            (i % key.params.blowup) * key.n + i / key.params.blowup
                        } else {
                            i % size
                        };
                        id >> height
                    })
                    .collect::<Vec<_>>();
                ids.sort_unstable();
                ids.dedup();
                ids.len()
            } else {
                key.params.queries.min(size >> height)
            }
        };
        let mut count = nodes(0);
        total += count * (salt + 8 * width);
        for h in 1..=size.ilog2() {
            let parents = nodes(h);
            total += core::mem::size_of::<H::Digest>() * (2 * parents - count);
            count = parents;
        }
    }
    Ok(total)
}
