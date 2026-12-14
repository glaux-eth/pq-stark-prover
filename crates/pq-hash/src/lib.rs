//! Goldilocks Poseidon2 and Ethereum Keccak primitives.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod keccak;
pub mod poseidon2;
pub use keccak::keccak256;
pub type Digest = [u8; 32];

#[cfg(test)]
fn hex(bytes: &[u8]) -> alloc::string::String {
    bytes.iter().map(|b| alloc::format!("{b:02x}")).collect()
}
mod merkle;
mod transcript;
pub use merkle::{
    KeccakMerkleTree, MerkleError, MultiProof, inner as merkle_inner, leaf as merkle_leaf,
};
pub use transcript::KeccakTranscript;
