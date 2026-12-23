//! Fp4Compact128 uses the blinded quartic certificate and a distinct signed action domain.
use super::{
    ActionPreimage, Body, Policy, Result, Roster, RotationContext, STATEMENT_BYTES, Word,
    by_capacity,
};
pub use crate::fp4::{Approval, ProveRequest, QuorumCertificate, prove, verify};
use crate::{Capacity, ParentStatement};
use pq_field::Fp4;
use quorum_air::fp4::wrap::{CONTEXT_BYTES, QuorumWrapAir, compact_key};
use quorum_zk::stark::ood_len_ext;

/// Keccak-256 of glaux.quorum.stark.zk.v1.fp4.compact128.
pub const PROGRAM_ID: Word = [
    62, 162, 65, 65, 86, 190, 216, 253, 163, 146, 30, 149, 139, 188, 120, 200, 73, 62, 160, 135,
    153, 116, 150, 52, 7, 254, 238, 112, 62, 243, 25, 73,
];
pub const PROFILE: u8 = 0x90;
pub const HEADER_BYTES: usize = 4 * 40 + 32 * (ood_len_ext::<QuorumWrapAir<4>, Fp4>() + 129) + 8;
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

pub fn verify_quorum_proof(hash: Word, policy: Word, proof: &[u8]) -> Result<()> {
    let body =
        Body::<CONTEXT_BYTES>::parse_for(hash, policy, proof, PROGRAM_ID, PROFILE, HEADER_BYTES)?;
    by_capacity!(body.capacity, verify_body(hash, &body))
}
fn verify_body<const M: usize>(hash: Word, body: &Body<'_, CONTEXT_BYTES>) -> Result<()> {
    super::fp4::verify_with::<M, pq_hash::K320>(hash, body, compact_key(), HEADER_BYTES)
}
/// Exact wire bytes after projecting and merging the supplied natural draws.
pub fn wire_size(action: &ActionPreimage, draws: &[usize]) -> Result<usize> {
    super::fp4::size_for(action, Some(draws), compact_key(), HEADER_BYTES)
}
/// Maximum including the statement, action preimage and full L1b context.
pub fn max_wire_size(action: &ActionPreimage) -> usize {
    super::fp4::size_for(action, None, compact_key(), HEADER_BYTES).unwrap()
}
pub fn wrap(
    certificate: &QuorumCertificate,
    action: &ActionPreimage,
) -> core::result::Result<Vec<u8>, crate::WireError> {
    use quorum_air::fp4::wrap::prove_compact;
    let stmt = ParentStatement::from_bytes(certificate.statement);
    let policy = quorum_air::encoding::Policy::from_bytes(&stmt.policy_word)
        .map_err(|_| crate::WireError::Policy)?;
    if Capacity::from_policy(policy) != certificate.capacity {
        return Err(crate::WireError::Capacity);
    }
    crate::wire::check_preimage(PROGRAM_ID, action.tag(), &stmt, policy, action.as_bytes())?;
    let hash = statement_hash(&certificate.statement);
    let wrapped = by_capacity!(
        certificate.capacity,
        prove_compact(&stmt, hash, &certificate.l1b)
    )
    .map_err(|_| crate::WireError::Transcript)?;
    let wire = encode_quorum_proof(&certificate.statement, action, &wrapped);
    verify_quorum_proof(hash, stmt.policy_word, &wire)?;
    Ok(wire)
}
