//! Fp4Compact128V2 uses the blinded quartic certificate and a distinct signed action domain.
use super::{
    ActionPreimage, Body, Policy, Result, Roster, RotationContext, STATEMENT_BYTES, Word,
    by_capacity,
};
pub use crate::fp4::{Approval, ProveRequest, QuorumCertificate};
use crate::{Capacity, ParentStatement};
use pq_field::Fp4;
use quorum_air::fp4::wrap::{CONTEXT_BYTES, QuorumWrapAir, compact_v2_key};
use quorum_zk::stark::ood_len_ext;

/// Keccak-256 of glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320.
pub const PROGRAM_ID: Word = [
    78, 34, 76, 111, 86, 97, 32, 6, 42, 136, 108, 53, 142, 228, 22, 111, 113, 211, 246, 136, 187,
    187, 217, 186, 36, 6, 120, 7, 158, 252, 134, 253,
];
pub const PROFILE: u8 = 0xb0;
pub const HEADER_BYTES: usize = 5 * 40 + 32 * (ood_len_ext::<QuorumWrapAir<16>, Fp4>() + 129) + 8;
pub fn build_rotate_preimage(
    context: RotationContext,
    successor: &Roster,
    new_policy: Policy,
) -> Result<ActionPreimage> {
    if Capacity::from_policy(context.old_policy) == Capacity::C16
        || Capacity::from_policy(new_policy) == Capacity::C16
    {
        return Err(crate::WireError::Capacity);
    }
    super::rotate_for(PROGRAM_ID, context, successor, new_policy)
}

fn check_rotate_capacity(preimage: &[u8]) -> Result<()> {
    let word: &Word = preimage
        .get(10 * 32..11 * 32)
        .and_then(|s| s.try_into().ok())
        .ok_or(crate::WireError::Preimage)?;
    let next = Policy::from_bytes(word).map_err(|_| crate::WireError::Preimage)?;
    if Capacity::from_policy(next) == Capacity::C16 {
        return Err(crate::WireError::Capacity);
    }
    Ok(())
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
    if body.capacity == Capacity::C16 {
        return Err(crate::WireError::Capacity);
    }
    if proof[STATEMENT_BYTES] == (PROFILE | super::ROTATE) {
        check_rotate_capacity(&proof[super::PREFIX_BYTES..])?;
    }
    by_capacity!(body.capacity, verify_body(hash, &body))
}
fn verify_body<const M: usize>(hash: Word, body: &Body<'_, CONTEXT_BYTES>) -> Result<()> {
    super::fp4::verify_with::<M, pq_hash::K320>(hash, body, compact_v2_key(), HEADER_BYTES)
}
/// Exact wire bytes after projecting and merging the supplied natural draws.
pub fn wire_size(action: &ActionPreimage, draws: &[usize]) -> Result<usize> {
    super::fp4::size_for(action, Some(draws), compact_v2_key(), HEADER_BYTES)
}
/// Maximum including the statement, action preimage and full L1b context.
pub fn max_wire_size(action: &ActionPreimage) -> usize {
    super::fp4::size_for(action, None, compact_v2_key(), HEADER_BYTES).unwrap()
}
pub fn prove(request: ProveRequest) -> core::result::Result<QuorumCertificate, crate::ProveError> {
    let policy = crate::prove::policy(&request.stmt)?;
    if Capacity::from_policy(policy) == Capacity::C16 {
        return Err(crate::ProveError::Capacity);
    }
    crate::fp4::prove(request)
}

pub fn verify(certificate: &QuorumCertificate) -> core::result::Result<(), crate::ProveError> {
    if certificate.capacity == Capacity::C16 {
        return Err(crate::ProveError::Capacity);
    }
    crate::fp4::verify(certificate)
}

pub fn wrap(
    certificate: &QuorumCertificate,
    action: &ActionPreimage,
) -> core::result::Result<Vec<u8>, crate::WireError> {
    use quorum_air::encoding::PolicyError;
    use quorum_air::fp4::wrap::prove_compact_v2;
    let stmt = ParentStatement::from_bytes(certificate.statement);
    let policy = Policy::from_bytes(&stmt.policy_word).map_err(|error| match error {
        PolicyError::Capacity => crate::WireError::Capacity,
        _ => crate::WireError::Policy,
    })?;
    if certificate.capacity == Capacity::C16
        || Capacity::from_policy(policy) != certificate.capacity
    {
        return Err(crate::WireError::Capacity);
    }
    crate::wire::check_preimage(PROGRAM_ID, action.tag(), &stmt, policy, action.as_bytes())?;
    if matches!(action, ActionPreimage::Rotate(_)) {
        check_rotate_capacity(action.as_bytes())?;
    }
    let hash = statement_hash(&certificate.statement);
    let wrapped = by_capacity!(
        certificate.capacity,
        prove_compact_v2(&stmt, hash, &certificate.l1b)
    )
    .map_err(|_| crate::WireError::Transcript)?;
    let wire = encode_quorum_proof(&certificate.statement, action, &wrapped);
    verify_quorum_proof(hash, stmt.policy_word, &wire)?;
    Ok(wire)
}
