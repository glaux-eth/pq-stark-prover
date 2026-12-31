//! Wire adapters for separate, pinned EIP-8288 drafts.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod committed_vk;
pub mod master;
pub mod proof_frame;
#[cfg(feature = "alloc")]
pub mod ssz;
#[cfg(feature = "alloc")]
pub mod statement;
#[cfg(feature = "alloc")]
pub mod wrapper;

/// Frame, encoding or statement validation error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Mode,
    Flags,
    Target,
    Value,
    Gas,
    AtomicBatch,
    Length,
    Count,
    Overflow,
    Scheme,
    Padding,
    ZeroKey,
    StrippedContext,
    NotAggregatable,
    NonCanonical,
    Coverage,
    ProofPresence,
    ProofTooLarge,
    DependencyHash,
    ProofHash,
    InvalidProof,
    UnavailableVerifier,
    Transaction,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
