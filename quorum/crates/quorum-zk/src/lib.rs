//! Zero-knowledge trace and Merkle blinding primitives. These do not change the transparent proof format
//! or establish anonymity for a recursive proof.
#![forbid(unsafe_code)]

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
