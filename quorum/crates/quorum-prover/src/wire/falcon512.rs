//! Falcon-512 quorum: recursive proving, the outer wrap and the wire codec.
//!
//! The wire is `statement (112 bytes) || outer multiproof`. Unlike the SLH-DSA
//! profiles it carries no action preimage. The signed 32-byte message is the
//! action digest, and the caller must recompute that digest with its own chain,
//! account, program and nonce binding before it trusts a proof.
use super::{ParentStatement, Policy, Result, STATEMENT_BYTES, WireError, Word, single_l2};
use crate::{
    Capacity, ProveError, by_capacity,
    prove::{Group, check_distinct, fold_error, policy, validate_approvals},
};
use pq_field::Fp4;
use quorum_air::{
    encoding::{PolicyError, encode_hash},
    fold::{GroupSummary, summarize},
    fp4::{
        Cache,
        falcon::{self, FalconFoldAir, FalconL1bAir, FalconL2, ParentProof},
    },
    l1b::summarize_parent,
    roster::{Roster, key_id},
};
use stark_core::Error;

pub use crate::fp4::{Approval, ProveRequest};
pub use falcon::preprocess_l0;
pub use falcon_512_recursion::key_commitment;

pub const PROGRAM: &[u8] = b"glaux.quorum.falcon512.l2.v1";
pub use single_l2::HEADER_BYTES;
const OOD: core::ops::Range<usize> = 120..HEADER_BYTES - 8 - 65 * 32 - 80;
const FINAL: core::ops::Range<usize> = HEADER_BYTES - 8 - 65 * 32..HEADER_BYTES - 8;

type ProveResult<T> = core::result::Result<T, ProveError>;

/// Keccak-256 of [PROGRAM].
pub fn program_id() -> Word {
    pq_hash::keccak256(PROGRAM)
}

pub fn statement_hash(statement: &[u8; STATEMENT_BYTES]) -> Word {
    super::hash_for(program_id(), statement)
}

pub fn to_wire(statement: &ParentStatement, proof: &[u8]) -> Vec<u8> {
    [&statement.to_bytes()[..], proof].concat()
}

/// Split a wire and check its statement, minimum length and header encoding.
/// This does not authenticate the proof. Use [verify_quorum_proof].
pub fn from_wire(wire: &[u8]) -> Result<(ParentStatement, &[u8])> {
    let (statement, proof) = wire
        .split_first_chunk::<STATEMENT_BYTES>()
        .ok_or(WireError::Shape)?;
    if proof.len() < HEADER_BYTES {
        return Err(WireError::Shape);
    }
    let statement = ParentStatement::from_bytes(*statement);
    super::check_root(&statement.roster_root).map_err(|_| WireError::Canonical)?;
    Policy::from_bytes(&statement.policy_word).map_err(|error| match error {
        PolicyError::Capacity => WireError::Capacity,
        _ => WireError::Policy,
    })?;
    for section in [OOD, FINAL] {
        for &value in proof[section].as_chunks::<32>().0 {
            Fp4::from_be_bytes_checked(value).ok_or(WireError::Canonical)?;
        }
    }
    Ok((statement, proof))
}

/// Verify a wire against a statement hash and policy chosen by the caller.
/// The first call for a capacity recomputes its trusted key, which commits to
/// a 2^24-point fixed table.
pub fn verify_quorum_proof(hash: Word, policy_word: Word, wire: &[u8]) -> Result<()> {
    let (statement, proof) = from_wire(wire)?;
    if statement_hash(&statement.to_bytes()) != hash {
        return Err(WireError::Statement);
    }
    if statement.policy_word != policy_word {
        return Err(WireError::Policy);
    }
    let policy = Policy::from_bytes(&policy_word).map_err(|_| WireError::Policy)?;
    by_capacity!(
        Capacity::from_policy(policy),
        verify_for(hash, &statement, proof)
    )
}

fn verify_for<const M: usize>(hash: Word, statement: &ParentStatement, proof: &[u8]) -> Result<()> {
    FalconL2::<M>::new(hash)
        .map_err(super::transcript_error)?
        .verify(statement, proof)
        .map_err(|error| match error {
            Error::Constraint => WireError::OodL2,
            Error::Grinding => WireError::Grinding,
            Error::Fri => WireError::Fri,
            _ => WireError::Multiproof,
        })
}

/// Upper bound over all query positions, for every capacity.
pub fn max_wire_size() -> usize {
    STATEMENT_BYTES + single_l2::max_proof_size()
}

/// One signature to aggregate, in the native Round-3 padded encoding.
#[derive(Clone, Copy, Debug)]
pub struct SignedKey<'a> {
    pub public_key: &'a [u8],
    pub signature: &'a [u8],
}

/// Prove one enrolled signature over the action digest.
pub fn approve(
    cache: &Cache,
    roster: &Roster,
    message: &Word,
    signed: SignedKey<'_>,
    weight: u32,
    slot: u32,
) -> ProveResult<Approval> {
    let public_key = key_commitment(signed.public_key).map_err(|_| ProveError::BadSignature)?;
    let path = roster
        .path(&encode_hash(key_id(&public_key)))
        .ok_or(ProveError::NotEnrolled)?;
    let l0 = falcon::prove_signature(cache, signed.public_key, message, signed.signature, slot)
        .map_err(|error| match error {
            Error::Witness => ProveError::BadSignature,
            error => error.into(),
        })?;
    Ok(Approval {
        public_key,
        weight,
        index: path.index,
        path: path.siblings,
        l0,
    })
}

/// Fold verified signature proofs into the private parent proof.
///
/// The capacity comes from the policy. Slots without an approval repeat the
/// first approval as an inactive witness, so they add no count or weight.
pub fn prove(request: ProveRequest) -> ProveResult<ParentProof> {
    let capacity = Capacity::from_policy(policy(&request.stmt)?);
    by_capacity!(capacity, prove_for(request))
}

fn prove_for<const M: usize>(request: ProveRequest) -> ProveResult<ParentProof> {
    let stmt = request.stmt;
    let (proofs, summaries) = prove_groups::<M>(&request)?;
    drop(request);
    let parent = FalconL1bAir::<M>::new()?;
    let cache = parent.preprocess()?;
    Ok(parent.prove(
        &cache,
        &stmt,
        core::array::from_fn(|i| &proofs[i]),
        &summaries,
    )?)
}

type Groups<const M: usize> = (Vec<falcon::GroupProof>, [GroupSummary; M]);

fn prove_groups<const M: usize>(request: &ProveRequest) -> ProveResult<Groups<M>> {
    let stmt = &request.stmt;
    let policy = policy(stmt)?;
    if request.approvals.is_empty() {
        return Err(ProveError::EmptyQuorum);
    }
    if request.approvals.len() > 4 * M {
        return Err(ProveError::Capacity);
    }
    let approvals = validate_approvals(request, policy, falcon::verify_signature)?;
    let filler = approvals[0];
    let groups: [Group<'_, Fp4>; M] = core::array::from_fn(|i| {
        let start = (4 * i).min(approvals.len());
        let end = (start + 4).min(approvals.len());
        let mut group = Group::new(stmt.action_digest, &approvals[start..end]);
        group.pairs[end - start..].fill((filler.public_key, stmt.action_digest));
        group
    });
    let mut summaries = [GroupSummary::default(); M];
    for (group, summary) in groups.iter().zip(&mut summaries) {
        *summary = summarize(stmt, &group.pairs, &group.slots).map_err(|_| Error::Witness)?;
    }
    summarize_parent(stmt, &summaries).map_err(fold_error)?;

    let air = FalconFoldAir::new()?;
    let cache = air.preprocess()?;
    let mut proofs = Vec::with_capacity(M);
    for (i, group) in groups.iter().enumerate() {
        let children = core::array::from_fn(|j| &group.approvals.get(j).unwrap_or(&filler).l0);
        let (actual, proof) =
            air.prove_group(&cache, stmt, children, &group.pairs, &group.slots, i as u32)?;
        if actual != summaries[i] {
            return Err(Error::Constraint.into());
        }
        proofs.push(proof);
    }
    check_distinct(&proofs)?;
    Ok((proofs, summaries))
}

/// Wrap a parent proof for the contract and verify the encoded result.
pub fn wrap(statement: &ParentStatement, parent: &ParentProof) -> Result<Vec<u8>> {
    let policy = Policy::from_bytes(&statement.policy_word).map_err(|_| WireError::Policy)?;
    by_capacity!(Capacity::from_policy(policy), wrap_for(statement, parent))
}

fn wrap_for<const M: usize>(statement: &ParentStatement, parent: &ParentProof) -> Result<Vec<u8>> {
    let hash = statement_hash(&statement.to_bytes());
    let air = FalconL2::<M>::new(hash).map_err(super::transcript_error)?;
    let cache = air.preprocess().map_err(super::transcript_error)?;
    let proof = air
        .prove(&cache, statement, parent)
        .map_err(super::transcript_error)?;
    let wire = to_wire(statement, &proof);
    verify_quorum_proof(hash, statement.policy_word, &wire)?;
    Ok(wire)
}

#[cfg(test)]
#[path = "../../../../../crates/falcon-512/tests/common/mod.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    use super::*;
    use quorum_air::{encoding::Mode, roster::Member};

    #[test]
    fn c16_round3_fixture() {
        let wire = std::fs::read("../../vectors/quorum/falcon512-l2-c16.bin").unwrap();
        let (statement, outer) = from_wire(&wire).unwrap();
        assert_eq!(to_wire(&statement, outer), wire);
        assert!(wire.len() <= max_wire_size());
        let kat = vectors::kats().remove(0);
        let counts = falcon_512::verify_counted(&kat.pk, &kat.msg, &kat.sig).unwrap();
        assert_eq!(counts.draws, kat.draws);
        assert_eq!(counts.payload_bits, kat.bits);
        assert_eq!(counts.squared_norm, kat.norm);
        let roster = Roster::new(&[Member {
            public_key: key_commitment(&kat.pk).unwrap(),
            weight: 1,
        }])
        .unwrap();
        assert_eq!(statement.roster_root, encode_hash(roster.root()));
        assert_eq!(statement.action_digest.as_slice(), kat.msg);
        let policy = Policy::new(Mode::Unweighted, 16, 1, 1).unwrap().to_bytes();
        assert_eq!(statement.policy_word, policy);
        let hash = statement_hash(&statement.to_bytes());
        let verify = |wire: &[u8]| verify_quorum_proof(hash, policy, wire);
        verify(&wire).unwrap();
        assert_eq!(
            verify_quorum_proof([0; 32], policy, &wire),
            Err(WireError::Statement)
        );
        assert_eq!(
            verify_quorum_proof(hash, [0; 32], &wire),
            Err(WireError::Policy)
        );
        assert_eq!(
            verify(&wire[..STATEMENT_BYTES + HEADER_BYTES - 1]),
            Err(WireError::Shape)
        );
        for offset in [
            0,
            STATEMENT_BYTES + OOD.start,
            STATEMENT_BYTES + FINAL.start,
        ] {
            let mut bad = wire.clone();
            bad[offset..offset + 8].copy_from_slice(&pq_field::P.to_be_bytes());
            assert_eq!(verify(&bad), Err(WireError::Canonical));
        }
        for offset in [
            48,
            STATEMENT_BYTES,
            STATEMENT_BYTES + HEADER_BYTES,
            wire.len() - 1,
        ] {
            let mut bad = wire.clone();
            bad[offset] ^= 1;
            assert!(verify(&bad).is_err());
        }
        let mut extra = wire;
        extra.push(0);
        assert!(verify(&extra).is_err());
    }
}
