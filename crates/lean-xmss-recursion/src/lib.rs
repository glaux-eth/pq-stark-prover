//! Quartic Goldilocks recursive STARK aggregation (`L0 -> L1 -> Single-Statement L2`)
//! and Solidity `ERC-8569` codegen for `C = 16` distinct-key `leanXMSS` (`H = 32`) approvals.
//!
//! **Unaudited research benchmark for a STATEFUL signature scheme.**
//! Every epoch of a `leanXMSS` secret key is a one-time signing key: signing two distinct
//! messages at the same `(public_key, epoch)` destroys unforgeability, and neither the STARK
//! verifier nor the on-chain `ERC-8569` adapter can detect off-chain state rollback or
//! duplicate epoch reuse across separate actions. Traces are unblinded (not zero-knowledge).
#![forbid(unsafe_code)]

pub mod codegen;
pub mod engine;
mod fp4_alu;
pub mod l0;
mod logup;
mod p2w12_chip;
mod program;
mod schedule;
pub mod soundness;
pub mod wire;
mod witness;

use pq_field::Fp;
use pq_hash::keccak256;

/// Scheme identifier assigned to leanXMSS (Poseidon2) in the v0.9.0 scheme matrix.
pub const SCHEME_ID: u8 = 0x06;

/// Domain tag hashed with Keccak-256 to derive `PROGRAM_ID`.
pub const PROGRAM_ID_LABEL: &[u8] = b"glaux.quorum.leanxmss.l2.v1";

/// Maximum quorum capacity aggregated by one L1/L2 proof (`C = 16`).
pub const CAPACITY: usize = 16;

/// Pinned `leanXMSS` Merkle height (`2^32` lifetime epochs, window-generated in tests/fixtures).
pub const TREE_HEIGHT: u32 = 32;

/// `param_id::<GoldilocksPoseidon2W12>(32) = 0x0264_0020`.
pub const PARAM_ID_H32: u32 = 0x0264_0020;

/// Depth of the 128-leaf Keccak-256 roster commitment tree (`2^7 = 128`).
pub const ROSTER_DEPTH: usize = 7;

/// Total leaves in the Keccak-256 roster tree.
pub const ROSTER_SIZE: usize = 1 << ROSTER_DEPTH;

/// Canonical big-endian `GoldilocksPoseidon2W12` public-key encoding (`4` root + `3` parameter words).
pub const PUBLIC_KEY_BYTES: usize = 56;

/// Fixed byte stride per signer record in the L2 wire prefix:
/// `uint8 index (1) || bytes56 pk (56) || bytes32[7] siblings (224) || uint32 epoch (4) = 285` B.
pub const RECORD_BYTES: usize = 1 + PUBLIC_KEY_BYTES + ROSTER_DEPTH * 32 + 4;

pub(crate) fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}

/// `keccak256("glaux.quorum.leanxmss.l2.v1")`.
pub fn program_id() -> [u8; 32] {
    keccak256(PROGRAM_ID_LABEL)
}

pub use engine::{
    L1_PARAMS, L1_PERIOD, L1Proof, L2_PARAMS, L2_PERIOD, L2Proof, LeanXmssL1Air, LeanXmssL2Air,
    ProverContext,
};
pub use l0::{L0_PARAMS, L0Program, L0Proof, LeanXmssL0Air};
pub use soundness::{SoundnessSummary, soundness_summary};
pub use wire::{
    LeanXmssRoster, Policy, QuorumStatement, SignerRecord, WireError, decode_quorum_wire,
    encode_quorum_wire, reconstruct_public_words, statement_hash, verify_quorum_wire,
};
