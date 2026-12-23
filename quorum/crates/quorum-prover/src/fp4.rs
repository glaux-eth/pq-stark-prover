//! Blinded quartic quorum construction. Every physical slot, including
//! padding, receives a separate proof with fresh masking randomness.
pub use crate::wire::fp4::{PROGRAM_ID, encode_quorum_proof, statement_hash, verify_quorum_proof};
use crate::{
    Capacity, ParentStatement, ProveError, by_capacity, keys,
    prove::{Group, check_distinct, fold_error, policy, validate_approvals},
};
use pq_field::Fp4;
use quorum_air::{
    fold::{GroupSummary, summarize},
    fp4::{self as air, QuorumFoldAir, QuorumL1bAir},
    l1b::summarize_parent,
};
pub type Approval = crate::Approval<Fp4>;
pub type ProveRequest = crate::ProveRequest<Fp4>;
pub type QuorumCertificate = crate::QuorumCertificate<Fp4>;
type Result<T> = core::result::Result<T, ProveError>;

pub fn prove(request: ProveRequest) -> Result<QuorumCertificate> {
    let capacity = Capacity::from_policy(policy(&request.stmt)?);
    by_capacity!(capacity, prove_for(request))
}
fn prove_for<const M: usize>(request: ProveRequest) -> Result<QuorumCertificate> {
    let stmt = request.stmt;
    let (proofs, summaries) = prove_groups::<M>(request)?;
    let parent = QuorumL1bAir::<M>::new()?;
    let l1b = parent.prove(
        &parent.preprocess()?,
        &stmt,
        core::array::from_fn(|i| &proofs[i]),
        &summaries,
    )?;
    Ok(QuorumCertificate {
        capacity: Capacity::from_m(M)?,
        statement: stmt.to_bytes(),
        l1b,
    })
}

pub(crate) fn prove_groups<const M: usize>(
    request: ProveRequest,
) -> Result<(Vec<air::L1aProof>, [GroupSummary; M])> {
    let stmt = request.stmt;
    let policy = policy(&stmt)?;
    if request.approvals.is_empty() {
        return Err(ProveError::EmptyQuorum);
    }
    if request.approvals.len() > 4 * M {
        return Err(ProveError::Capacity);
    }
    let approvals = validate_approvals(&request, policy, air::verify_slh_l0)?;
    let groups: [Group<'_, Fp4>; M] = core::array::from_fn(|i| {
        let start = (4 * i).min(approvals.len());
        Group::new(
            stmt.action_digest,
            &approvals[start..(start + 4).min(approvals.len())],
        )
    });
    let mut summaries = [GroupSummary::default(); M];
    for (group, summary) in groups.iter().zip(&mut summaries) {
        *summary =
            summarize(&stmt, &group.pairs, &group.slots).map_err(|_| stark_core::Error::Witness)?;
    }
    summarize_parent(&stmt, &summaries).map_err(fold_error)?;
    let mut padding = Vec::new();
    if approvals.len() < 4 * M {
        let cache = air::preprocess_slh_l0()?;
        let sig = keys::dummy_signature();
        for i in approvals.len()..4 * M {
            padding.push(air::prove_l0_slot(
                &cache,
                &keys::DUMMY_PK,
                &keys::DUMMY_MSG,
                &sig,
                i as u32,
            )?);
        }
    }
    check_distinct(&padding)?;
    let air = QuorumFoldAir::new()?;
    let cache = air.preprocess()?;
    let mut proofs = Vec::with_capacity(M);
    for (i, g) in groups.iter().enumerate() {
        let children = core::array::from_fn(|j| match g.approvals.get(j) {
            Some(a) => &a.l0,
            None => &padding[4 * i + j - approvals.len()],
        });
        let (actual, p) = air.prove_group(&cache, &stmt, children, &g.pairs, &g.slots, i as u32)?;
        if actual != summaries[i] {
            return Err(stark_core::Error::Constraint.into());
        }
        proofs.push(p);
    }
    check_distinct(&proofs)?;
    drop((cache, air, request, padding));
    Ok((proofs, summaries))
}

pub fn verify(certificate: &QuorumCertificate) -> Result<()> {
    let stmt = ParentStatement::from_bytes(certificate.statement);
    if Capacity::from_policy(policy(&stmt)?) != certificate.capacity {
        return Err(ProveError::Capacity);
    }
    use air::verify_l1b;
    by_capacity!(certificate.capacity, verify_l1b(&stmt, &certificate.l1b))?;
    Ok(())
}

pub fn wrap(
    certificate: &QuorumCertificate,
    action: &crate::ActionPreimage,
) -> core::result::Result<Vec<u8>, crate::WireError> {
    use air::wrap::prove_wrap;
    let stmt = ParentStatement::from_bytes(certificate.statement);
    let policy = quorum_air::encoding::Policy::from_bytes(&stmt.policy_word)
        .map_err(|_| crate::WireError::Policy)?;
    crate::wire::check_preimage(PROGRAM_ID, action.tag(), &stmt, policy, action.as_bytes())?;
    let hash = statement_hash(&certificate.statement);
    let wrapped = by_capacity!(
        certificate.capacity,
        prove_wrap(&stmt, hash, &certificate.l1b)
    )
    .map_err(|_| crate::WireError::Transcript)?;
    let wire = encode_quorum_proof(&certificate.statement, action, &wrapped);
    verify_quorum_proof(hash, stmt.policy_word, &wire)?;
    Ok(wire)
}
