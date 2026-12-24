//! Native validation and recursive proof construction for quorum certificates.
#![forbid(unsafe_code)]

pub mod checkpoint;
pub mod codegen;
pub mod codegen_fp4;
pub mod fp4;
pub use wire::{compact128, compact128_v2, falcon512, single_l2};
pub mod keys;
pub mod prove;
pub mod wire;

use pq_field::Fp;
use quorum_air::l0::SlhProof;
use quorum_air::{Word, encoding::TREE_DEPTH, l1b::L1Proof, roster::Roster};

pub use prove::{Caches, FoldTimes, prove, prove_streaming, verify};
pub use quorum_air::{by_capacity, fold::Statement as ParentStatement, l1b::Capacity};
pub use wire::{
    ActionPreimage, RotatePreimage, RotationContext, WireError, build_rotate_preimage,
    encode_quorum_proof, verify_quorum_proof,
};

pub struct Approval<E = pq_field::Fp3> {
    pub public_key: Word,
    pub weight: u32,
    pub index: u8,
    pub path: [[Fp; 6]; TREE_DEPTH],
    pub l0: SlhProof<E>,
}

pub struct ProveRequest<E = pq_field::Fp3> {
    pub stmt: ParentStatement,
    pub roster: Roster,
    pub approvals: Vec<Approval<E>>,
}

pub struct QuorumCertificate<E = pq_field::Fp3> {
    pub capacity: Capacity,
    pub statement: [u8; 112],
    pub l1b: L1Proof<E>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProveError {
    Policy,
    Capacity,
    EmptyQuorum,
    Threshold,
    DuplicateKey,
    NotEnrolled,
    BadSignature,
    DummyKeyEnrolled,
    Sampling,
    Checkpoint(String),
    Proof(stark_core::Error),
}

impl From<stark_core::Error> for ProveError {
    fn from(error: stark_core::Error) -> Self {
        Self::Proof(error)
    }
}
