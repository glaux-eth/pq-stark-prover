//! `leanSPHINCS-160` (`SCHEME_ID = 0x02`) L0->L1a Zero-DKG Quorum bridge,
//! domain-separated 40-byte Poseidon2-W12 roster binding, and recursion budgets.
//!
//! Preserves exact EF `PR #90` (`b8baf1b` / `d06a1ad1`) `leanSPHINCS-160`
//! signature cryptography (`40 B` public key = 20 B `pk.seed` + 20 B `pk.root`,
//! `6,772 B` signature, Keccak-256 `0x01` / SHAKE256 `0x1F`) without modification.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod bridge;
pub mod budget;
pub mod encoding;
pub mod roster;

pub use bridge::*;
pub use budget::*;
pub use encoding::*;
pub use roster::*;
