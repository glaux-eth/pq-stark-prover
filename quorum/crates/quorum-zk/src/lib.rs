//! Blinded trace commitments and recursive STARK protocol. Public anonymity remains a research goal.
#![forbid(unsafe_code)]

pub mod stark;
pub use stark::{BlindedProof, prove_blinded, verify_blinded};
mod fri;
mod leaf;
mod params;
mod polynomial;
mod random;

pub use fri::*;
pub use leaf::*;
pub use params::*;
pub use polynomial::*;
pub use random::ProofRng;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Parameters,
    Degree,
    Shape,
    Remainder,
    Identity,
    Salt,
    Authentication,
    Sampling,
    ZeroEta,
    Budget,
}
