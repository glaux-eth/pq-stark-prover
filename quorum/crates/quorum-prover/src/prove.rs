use crate::checkpoint::Checkpoints;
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
use std::{
    borrow::Borrow,
    time::{Duration, Instant},
};

type Result<T> = core::result::Result<T, ProveError>;

/// Reusable eager caches for the borrowed API. Use [`prove_streaming`] to
/// release each layer before allocating the next.
pub struct Caches {
    capacity: Capacity,
    l1a: L1aPreprocessing,
    l1b: L1Cache,
}

impl Caches {
    pub fn new(capacity: Capacity) -> Result<Self> {
        let l1a = prepare_l1a(&QuorumFoldAir::new()?)?;
        let l1b = by_capacity!(capacity, prepare_l1b())?;
        Ok(Self { capacity, l1a, l1b })
    }
}

fn prepare_l1a(air: &QuorumFoldAir) -> Result<L1aPreprocessing> {
    let cache = air.preprocess()?;
    if cache.key().root != keys::l1a_key().root {
        return Err(Error::Parameters.into());
    }
    Ok(cache)
}

fn prepare_l1b<const M: usize>() -> Result<L1Cache> {
    let cache = QuorumL1bAir::<M>::new()?.preprocess()?;
    keys::check_l1b_key::<M>(&cache.key())?;
    Ok(cache)
}

pub(crate) fn policy(statement: &ParentStatement) -> Result<Policy> {
    Policy::from_bytes(&statement.policy_word).map_err(|error| match error {
        PolicyError::Capacity => ProveError::Capacity,
        _ => ProveError::Policy,
    })
}

pub(crate) fn validate_approvals<E>(
    request: &ProveRequest<E>,
    policy: Policy,
    verify: impl Fn(&Word, &Word, &l0::SlhProof<E>) -> stark_core::Result<()>,
) -> Result<Vec<&Approval<E>>> {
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
        verify(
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
    let capacity = caches.capacity;
    let (certificate, _) = by_capacity!(capacity, prove_for(request, Some(caches), None))?;
    Ok(certificate)
}

/// `l1a` covers the whole group stage, including padding. The `padding_*`
/// fields break out the padding-slot L0 work already counted in `l1a`.
#[derive(Default)]
pub struct FoldTimes {
    pub preprocessing: Duration,
    pub l1a: Duration,
    pub l1b: Duration,
    /// One-off L0 preprocessing and public dummy signature for padding slots.
    pub padding_l0_setup: Duration,
    /// L0 proving of newly generated padding-slot proofs, excluding setup.
    pub padding_l0: Duration,
    /// Padding-slot L0 proofs generated in this run (checkpoint hits excluded).
    pub padding_l0_proved: usize,
}

/// Consume the request so even its active L0 proofs are gone before L1b.
pub fn prove_streaming(
    request: ProveRequest,
    checkpoints: Option<&Checkpoints>,
) -> Result<(QuorumCertificate, FoldTimes)> {
    let capacity = Capacity::from_policy(policy(&request.stmt)?);
    if let Some(files) = checkpoints {
        files.check(&request)?;
    }
    by_capacity!(capacity, prove_for(request, None, checkpoints))
}

pub(crate) struct Group<'a, E = pq_field::Fp3> {
    pub(crate) approvals: &'a [&'a Approval<E>],
    pub(crate) pairs: [(Word, Word); SLOT_COUNT],
    pub(crate) slots: [Slot; SLOT_COUNT],
}

impl<'a, E> Group<'a, E> {
    pub(crate) fn new(digest: Word, approvals: &'a [&'a Approval<E>]) -> Self {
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
}
impl Group<'_> {
    fn prove(
        &self,
        air: &QuorumFoldAir,
        cache: &L1aPreprocessing,
        statement: &ParentStatement,
        expected: GroupSummary,
        group: usize,
        padding: &[l0::SlhProof],
    ) -> Result<L1aProof> {
        let children = core::array::from_fn(|i| match self.approvals.get(i) {
            Some(a) => &a.l0,
            None => &padding[i - self.approvals.len()],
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

// Dummy slots and empty groups share public inputs. A copied checkpoint
// would verify in another position but reuse the same blinded commitment.
pub(crate) fn check_distinct<E>(proofs: &[l0::SlhProof<E>]) -> Result<()> {
    for (i, proof) in proofs.iter().enumerate() {
        if proofs[..i].iter().any(|other| other.main == proof.main) {
            return Err(ProveError::Checkpoint("repeated proof commitment".into()));
        }
    }
    Ok(())
}

fn padding_proofs(
    start: usize,
    end: usize,
    files: Option<&Checkpoints>,
    times: &mut FoldTimes,
) -> Result<Vec<l0::SlhProof>> {
    let mut setup = None;
    (start..end)
        .map(|slot| {
            Checkpoints::l0_or_prove(files, slot, &keys::DUMMY_PK, &keys::DUMMY_MSG, || {
                let (cache, sig) = match &setup {
                    Some(pair) => pair,
                    None => {
                        let begin = Instant::now();
                        let pair =
                            setup.insert((l0::preprocess_slh_l0()?, keys::dummy_signature()));
                        times.padding_l0_setup += begin.elapsed();
                        &*pair
                    }
                };
                let begin = Instant::now();
                let proof =
                    l0::prove_l0_slot(cache, &keys::DUMMY_PK, &keys::DUMMY_MSG, sig, slot as u32)?;
                times.padding_l0 += begin.elapsed();
                times.padding_l0_proved += 1;
                Ok(proof)
            })
        })
        .collect()
}

fn fold_groups<const M: usize>(
    request: &ProveRequest,
    cached: Option<&L1aPreprocessing>,
    files: Option<&Checkpoints>,
    times: &mut FoldTimes,
) -> Result<([GroupSummary; M], Vec<L1aProof>)> {
    let statement = &request.stmt;
    let policy = policy(statement)?;
    if Capacity::from_policy(policy).m() != M || request.approvals.len() > M * SLOT_COUNT {
        return Err(ProveError::Capacity);
    }
    if request.approvals.is_empty() {
        return Err(ProveError::EmptyQuorum);
    }
    let key = slh_l0_key();
    let approvals = validate_approvals(request, policy, |pk, msg, p| {
        verify_slh_l0(&key, pk, msg, p)
    })?;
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

    let padding = padding_proofs(approvals.len(), M * SLOT_COUNT, files, times)?;
    check_distinct(&padding)?;
    let air = QuorumFoldAir::new()?;
    let mut owned = None;
    let mut proofs = Vec::with_capacity(M);
    let mut remaining = padding.as_slice();
    for (i, (group, summary)) in groups.iter().zip(summaries).enumerate() {
        let (dummies, tail) = remaining.split_at(SLOT_COUNT - group.approvals.len());
        remaining = tail;
        proofs.push(Checkpoints::l1a_or_prove(files, i, &air, summary, || {
            // Complete resumes use the pinned verification key without preprocessing.
            let cache = match cached.or(owned.as_ref()) {
                Some(cache) => cache,
                None => {
                    let start = Instant::now();
                    let cache = owned.insert(prepare_l1a(&air)?);
                    times.preprocessing += start.elapsed();
                    cache
                }
            };
            group.prove(&air, cache, statement, summary, i, dummies)
        })?);
    }
    check_distinct(&proofs)?;
    Ok((summaries, proofs))
}

fn prove_for<const M: usize>(
    request: impl Borrow<ProveRequest>,
    caches: Option<&Caches>,
    files: Option<&Checkpoints>,
) -> Result<(QuorumCertificate, FoldTimes)> {
    let mut times = FoldTimes::default();
    let statement = request.borrow().stmt;
    let start = Instant::now();
    let (summaries, proofs) =
        fold_groups::<M>(request.borrow(), caches.map(|c| &c.l1a), files, &mut times)?;
    drop(request);
    times.l1a = start.elapsed() - times.preprocessing;

    let owned;
    let cache = match caches {
        Some(caches) => &caches.l1b,
        None => {
            let start = Instant::now();
            owned = prepare_l1b::<M>()?;
            times.preprocessing += start.elapsed();
            &owned
        }
    };
    let start = Instant::now();
    let children = core::array::from_fn(|i| &proofs[i]);
    let l1b = prove_l1b(cache, &statement, children, &summaries).map_err(|error| match error {
        ProveL1bError::Fold(error) => fold_error(error),
        ProveL1bError::Sampling => ProveError::Sampling,
        ProveL1bError::Proof(error) => error.into(),
    })?;
    times.l1b = start.elapsed();
    let certificate = QuorumCertificate {
        capacity: Capacity::from_m(M)?,
        statement: statement.to_bytes(),
        l1b,
    };
    Ok((certificate, times))
}

pub(crate) fn fold_error(error: ParentFoldError) -> ProveError {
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

#[cfg(test)]
mod tests {
    use super::*;
    use quorum_air::encoding::Mode;

    #[test]
    fn copied_padding_checkpoint_cannot_fill_two_slots() {
        let dir = std::env::temp_dir().join(format!("quorum-padding-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let stmt = ParentStatement {
            roster_root: [7; 48],
            action_digest: [8; 32],
            policy_word: Policy::new(Mode::Unweighted, 128, 126, 1)
                .unwrap()
                .to_bytes(),
        };
        let files = Checkpoints::open(&dir, stmt, Capacity::C128, 126, 128).unwrap();
        let fixture = include_bytes!("../tests/fixtures/dummy.bin");
        for slot in 126..128 {
            std::fs::write(dir.join(format!("l0-{slot}.bin")), fixture).unwrap();
        }
        let mut times = FoldTimes::default();
        let padding = padding_proofs(126, 128, Some(&files), &mut times).unwrap();
        // Checkpoint hits are not counted as newly proved padding slots.
        assert_eq!(times.padding_l0_proved, 0);
        assert_eq!(times.padding_l0, Duration::ZERO);
        assert_eq!(times.padding_l0_setup, Duration::ZERO);
        assert_eq!(padding[0].to_bytes(), fixture.as_slice());
        assert!(check_distinct(&padding[..1]).is_ok());
        assert!(check_distinct(&padding).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
