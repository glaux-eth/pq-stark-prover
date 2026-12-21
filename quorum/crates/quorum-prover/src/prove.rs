use crate::{
    Approval, Capacity, ParentStatement, ProveError, ProveRequest, QuorumCertificate, by_capacity,
    keys,
};
use quorum_air::l0::{self, slh_l0_key, verify_slh_l0};
use quorum_air::{
    QuorumFoldAir, QuorumL1bAir, Word,
    encoding::{Policy, PolicyError, encode_hash},
    fold::{GroupSummary, Slot, summarize},
    l1a::{L1aError, L1aPreprocessing, L1aProof, SLOT_COUNT},
    l1b::{L1Cache, ParentFoldError, ProveL1bError, prove_l1b, summarize_parent, verify_l1b},
    roster::{MembershipPath, key_id},
};
use stark_core::Error;

type Result<T> = core::result::Result<T, ProveError>;

pub struct Caches {
    capacity: Capacity,
    l1a: L1aPreprocessing,
    l1b: L1Cache,
}

impl Caches {
    pub fn new(capacity: Capacity) -> Result<Self> {
        let l1a = QuorumFoldAir::new()?.preprocess()?;
        if l1a.key().root != keys::l1a_key().root {
            return Err(Error::Parameters.into());
        }
        let l1b = by_capacity!(capacity, prepare_l1b())?;
        Ok(Self { capacity, l1a, l1b })
    }
}

fn prepare_l1b<const M: usize>() -> Result<L1Cache> {
    let cache = QuorumL1bAir::<M>::new()?.preprocess()?;
    keys::check_l1b_key::<M>(&cache.key())?;
    Ok(cache)
}

fn policy(statement: &ParentStatement) -> Result<Policy> {
    Policy::from_bytes(&statement.policy_word).map_err(|error| match error {
        PolicyError::Capacity => ProveError::Capacity,
        _ => ProveError::Policy,
    })
}

fn validate_approvals(request: &ProveRequest, policy: Policy) -> Result<Vec<&Approval>> {
    let root = request.roster.root();
    if request.stmt.roster_root != encode_hash(root) {
        return Err(ProveError::NotEnrolled);
    }
    let mut approvals = Vec::with_capacity(request.approvals.len());
    for approval in &request.approvals {
        let id = key_id(&approval.public_key);
        if id == keys::DUMMY_KEY_ID {
            return Err(ProveError::DummyKeyEnrolled);
        }
        approvals.push((encode_hash(id), id, approval));
    }
    approvals.sort_unstable_by_key(|&(encoded, _, _)| encoded);
    if approvals.windows(2).any(|p| p[0].0 == p[1].0) {
        return Err(ProveError::DuplicateKey);
    }
    let key = slh_l0_key();
    for &(encoded, id, approval) in &approvals {
        let path = MembershipPath {
            index: approval.index,
            siblings: approval.path,
        };
        if !policy.accepts_weight(approval.weight) {
            return Err(ProveError::Policy);
        }
        if request.roster.path(&encoded) != Some(path) || !path.verify(root, id, approval.weight) {
            return Err(ProveError::NotEnrolled);
        }
        verify_slh_l0(
            &key,
            &approval.public_key,
            &request.stmt.action_digest,
            &approval.l0,
        )
        .map_err(|_| ProveError::BadSignature)?;
    }
    Ok(approvals
        .into_iter()
        .map(|(_, _, approval)| approval)
        .collect())
}

pub fn prove(request: &ProveRequest, caches: &Caches) -> Result<QuorumCertificate> {
    let policy = policy(&request.stmt)?;
    let capacity = Capacity::from_policy(policy);
    if capacity != caches.capacity || request.approvals.len() > capacity as usize {
        return Err(ProveError::Capacity);
    }
    if request.approvals.is_empty() {
        return Err(ProveError::EmptyQuorum);
    }
    let approvals = validate_approvals(request, policy)?;
    let l1b = by_capacity!(capacity, prove_for(caches, &request.stmt, &approvals))?;
    Ok(QuorumCertificate {
        capacity,
        statement: request.stmt.to_bytes(),
        l1b,
    })
}

struct Group<'a> {
    approvals: &'a [&'a Approval],
    pairs: [(Word, Word); SLOT_COUNT],
    slots: [Slot; SLOT_COUNT],
}

impl<'a> Group<'a> {
    fn new(digest: Word, approvals: &'a [&'a Approval]) -> Self {
        let mut group = Self {
            approvals,
            pairs: [(keys::DUMMY_PK, keys::DUMMY_MSG); SLOT_COUNT],
            slots: [Slot::default(); SLOT_COUNT],
        };
        for (i, approval) in approvals.iter().enumerate() {
            group.pairs[i] = (approval.public_key, digest);
            group.slots[i] = Slot::active(
                approval.weight,
                MembershipPath {
                    index: approval.index,
                    siblings: approval.path,
                },
            );
        }
        group
    }

    fn prove(
        &self,
        air: &QuorumFoldAir,
        cache: &L1aPreprocessing,
        statement: &ParentStatement,
        expected: GroupSummary,
        group: usize,
        padding: Option<&(l0::SlhCache, slh_dsa::Signature)>,
    ) -> Result<L1aProof> {
        let mut dummies = Vec::new();
        for i in self.approvals.len()..SLOT_COUNT {
            let (cache, sig) = padding.ok_or(Error::Parameters)?;
            dummies.push(l0::prove_l0_slot(
                cache,
                &keys::DUMMY_PK,
                &keys::DUMMY_MSG,
                sig,
                (group * SLOT_COUNT + i) as u32,
            )?);
        }
        let children = core::array::from_fn(|i| match self.approvals.get(i) {
            Some(a) => &a.l0,
            None => &dummies[i - self.approvals.len()],
        });
        let (actual, proof) = air
            .prove_group(
                cache,
                statement,
                children,
                &self.pairs,
                &self.slots,
                group as u32,
            )
            .map_err(|error| match error {
                L1aError::Sampling => ProveError::Sampling,
                L1aError::Proof(error) => error.into(),
            })?;
        if actual != expected {
            return Err(Error::Constraint.into());
        }
        Ok(proof)
    }
}

fn prove_for<const M: usize>(
    caches: &Caches,
    statement: &ParentStatement,
    approvals: &[&Approval],
) -> Result<quorum_air::l1b::L1Proof> {
    let groups: Vec<_> = (0..M)
        .map(|i| {
            let start = (i * SLOT_COUNT).min(approvals.len());
            Group::new(
                statement.action_digest,
                &approvals[start..(start + SLOT_COUNT).min(approvals.len())],
            )
        })
        .collect();
    let mut summaries = [GroupSummary::default(); M];
    for (group, summary) in groups.iter().zip(&mut summaries) {
        *summary = summarize(statement, &group.pairs, &group.slots)
            .map_err(|_| ProveError::Proof(Error::Witness))?;
    }
    summarize_parent(statement, &summaries).map_err(fold_error)?;

    let air = QuorumFoldAir::new()?;
    let padding = if approvals.len() < M * SLOT_COUNT {
        Some((l0::preprocess_slh_l0()?, keys::dummy_signature()))
    } else {
        None
    };
    let proofs = groups
        .iter()
        .zip(summaries)
        .enumerate()
        .map(|(i, (group, summary))| {
            group.prove(&air, &caches.l1a, statement, summary, i, padding.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let children = core::array::from_fn(|i| &proofs[i]);
    prove_l1b(&caches.l1b, statement, children, &summaries).map_err(|error| match error {
        ProveL1bError::Fold(error) => fold_error(error),
        ProveL1bError::Sampling => ProveError::Sampling,
        ProveL1bError::Proof(error) => error.into(),
    })
}

fn fold_error(error: ParentFoldError) -> ProveError {
    match error {
        ParentFoldError::Policy => ProveError::Policy,
        ParentFoldError::Capacity => ProveError::Capacity,
        ParentFoldError::Empty => ProveError::EmptyQuorum,
        ParentFoldError::Threshold => ProveError::Threshold,
        ParentFoldError::Order => ProveError::DuplicateKey,
        ParentFoldError::Group | ParentFoldError::Closed => Error::Witness.into(),
    }
}

pub fn verify(certificate: &QuorumCertificate) -> Result<()> {
    let statement = ParentStatement::from_bytes(certificate.statement);
    let capacity = Capacity::from_policy(policy(&statement)?);
    if capacity != certificate.capacity {
        return Err(ProveError::Capacity);
    }
    by_capacity!(capacity, verify_for(&statement, &certificate.l1b))
}

fn verify_for<const M: usize>(
    statement: &ParentStatement,
    proof: &quorum_air::l1b::L1Proof,
) -> Result<()> {
    verify_l1b::<M>(&keys::l1b_key::<M>()?, statement, proof)?;
    Ok(())
}
