//! Single-statement profile. Only the outer proof follows the signed action.
use super::{
    ActionPreimage, Body, Capacity, ParentStatement, Policy, Result, STATEMENT_BYTES, WireError,
    Word,
};
use crate::{
    ProveError, by_capacity,
    fp4::{ProveRequest, prove_groups},
};
use pq_field::Fp4;
pub use quorum_air::fp4::single::verify_child;
use quorum_air::fp4::{
    QuorumL1bAir,
    single::{ChildProof, SingleStatementL2, SingleStatementL2For, key},
};
use stark_core::{Air, Error};

/// Keccak-256 of glaux.quorum.stark.zk.v1.fp4.single-l2.
pub const PROGRAM_ID: Word = [
    114, 154, 54, 219, 27, 211, 134, 218, 190, 177, 35, 233, 195, 31, 107, 215, 76, 197, 113, 223,
    239, 12, 184, 197, 38, 93, 16, 14, 91, 125, 49, 178,
];
pub const PROFILE: u8 = 0xa0;
const OOD_END: usize = 120 + 32 * quorum_zk::stark::ood_len_ext::<SingleStatementL2, Fp4>();
pub const HEADER_BYTES: usize = OOD_END + 80 + 32 * 65 + 8;

pub fn statement_hash(statement: &[u8; STATEMENT_BYTES]) -> Word {
    super::hash_for(PROGRAM_ID, statement)
}
pub fn verify_quorum_proof(hash: Word, policy: Word, proof: &[u8]) -> Result<()> {
    let body = Body::<0>::parse_for(hash, policy, proof, PROGRAM_ID, PROFILE, HEADER_BYTES)?;
    for section in [120..OOD_END, OOD_END + 80..HEADER_BYTES - 8] {
        for &value in body.outer[section].as_chunks::<32>().0 {
            Fp4::from_be_bytes_checked(value).ok_or(WireError::Canonical)?;
        }
    }
    by_capacity!(body.capacity, verify_for(hash, body))
}
fn verify_for<const M: usize>(hash: Word, body: Body<'_, 0>) -> Result<()> {
    SingleStatementL2For::<M>::new(hash)
        .map_err(super::transcript_error)?
        .verify(&body.statement, body.outer)
        .map_err(|e| match e {
            Error::Constraint => WireError::OodL2,
            Error::Grinding => WireError::Grinding,
            Error::Fri => WireError::Fri,
            _ => WireError::Multiproof,
        })
}

pub fn prove(request: ProveRequest) -> core::result::Result<ChildProof, ProveError> {
    let policy = Policy::from_bytes(&request.stmt.policy_word).map_err(|_| ProveError::Policy)?;
    by_capacity!(Capacity::from_policy(policy), prove_for(request))
}
fn prove_for<const M: usize>(
    request: ProveRequest,
) -> core::result::Result<ChildProof, ProveError> {
    let stmt = request.stmt;
    let (children, summaries) = prove_groups::<M>(request)?;
    Ok(QuorumL1bAir::<M>::new()?.prove_single_child(
        &stmt,
        core::array::from_fn(|i| &children[i]),
        &summaries,
    )?)
}

pub fn wrap(
    stmt: &ParentStatement,
    action: &ActionPreimage,
    child: &ChildProof,
) -> Result<Vec<u8>> {
    let policy = Policy::from_bytes(&stmt.policy_word).map_err(|_| WireError::Policy)?;
    super::check_preimage(PROGRAM_ID, action.tag(), stmt, policy, action.as_bytes())?;
    verify_child(stmt, child).map_err(super::transcript_error)?;
    let hash = statement_hash(&stmt.to_bytes());
    by_capacity!(
        Capacity::from_policy(policy),
        wrap_for(hash, stmt, action, child)
    )
}
fn wrap_for<const M: usize>(
    hash: Word,
    stmt: &ParentStatement,
    action: &ActionPreimage,
    child: &ChildProof,
) -> Result<Vec<u8>> {
    let air = SingleStatementL2For::<M>::new(hash).map_err(super::transcript_error)?;
    let cache = air.preprocess().map_err(super::transcript_error)?;
    let proof = air
        .prove(&cache, stmt, child)
        .map_err(super::transcript_error)?;
    let wire = super::encode_for(PROFILE, &stmt.to_bytes(), action, &proof);
    verify_quorum_proof(hash, stmt.policy_word, &wire)?;
    Ok(wire)
}

pub fn max_wire_size(action: &ActionPreimage) -> usize {
    super::PREFIX_BYTES + action.as_bytes().len() + max_proof_size()
}

/// Sum row bytes and worst-case missing siblings for each of the six trees.
pub(super) fn max_proof_size() -> usize {
    let key = key();
    let mut total = HEADER_BYTES;
    let mut size = key.n * key.params.blowup;
    for (tree, width) in [
        SingleStatementL2::MAIN_COLS,
        SingleStatementL2::PREP_COLS,
        4 * SingleStatementL2::AUX_COLS,
        36,
        64,
        64,
    ]
    .into_iter()
    .enumerate()
    {
        if tree >= 4 {
            size /= 16;
        }
        let mut count = key.params.queries;
        total += count * 8 * width;
        for h in 1..=size.ilog2() {
            let parents = count.min(size >> h);
            total += 40 * (2 * parents - count);
            count = parents;
        }
    }
    total
}
