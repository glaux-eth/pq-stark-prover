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
#[cfg(feature = "std")]
extern crate std;
pub mod hasher;
pub mod k384;
pub mod poseidon2_w12;
pub use hasher::{GenericMerkleProof, GenericMerkleTree, StarkHasher, Transcript};
pub use k384::{
    K320, K320Transcript, K384, K384P2Transcript, K384Tag, K384Transcript, Poseidon2K384,
};
pub use poseidon2_w12::{Poseidon2W12, Poseidon2W12Sponge, Poseidon2W12Transcript, compress_p2w12};
