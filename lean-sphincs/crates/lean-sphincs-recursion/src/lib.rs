//! Scheme 2 recursive verification and four-layer sizing.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{vec, vec::Vec};
pub use lean_sphincs_air::{DomainPad, PUBLIC_INPUTS_LEN};
use lean_sphincs_air::{LeanSphincsAir, LeanSphincsProof};
use pq_field::{Fp, Fp3, W};
use pq_hash::{Poseidon2W12, Transcript, poseidon2_w12::Digest};
use stark_core::{Air, Error, Params, Result, root};

mod domain;
mod statement;
pub use domain::*;
pub use statement::*;

pub const SCHEME_ID_LEAN_SPHINCS: u8 = 0x02;
const _: () = assert!(SCHEME_ID_LEAN_SPHINCS == lean_sphincs_air::SCHEME_ID);

/// Separate recursion profile. The initial 72-query AIR key remains unchanged.
pub const RECURSIVE_L0_PARAMS: Params = Params {
    queries: 84,
    ..lean_sphincs_air::PARAMS
};
pub const L1B_PARAMS: Params = Params {
    blowup: 64,
    queries: 28,
    grinding: 24,
    arity: 8,
    final_len: 64,
    dedup_queries: false,
};
pub const L1A_PARAMS: Params = Params {
    queries: 30,
    ..L1B_PARAMS
};

use air::Field;
use pq_hash::Poseidon2K384;
use stark_core::{Columns, Frame, Key, PreprocessedCommit};
mod engine;
mod fp3_alu;
mod logup;
mod p2w12_chip;
mod program;
mod schedule;
mod witness;
pub use engine::*;
use program::Program;
use schedule::*;

pub const L1A_PERIOD: usize = 1 << 17;
pub const L1A_ROWS: usize = 4 * L1A_PERIOD;
pub const L1B_PERIOD: usize = 8192;

fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}
// Offsets in the fixed row, which follows the main trace in the frame.
const MAIN_WIDTH: usize = 177;
const RESULT_COUNT: usize = 0;
const LINK_ADDR: usize = 2;
const LINK_COUNT: usize = 4;
const LITERAL: usize = 6;
const CONSTANT: usize = 8;
const OPERAND: usize = 9;
const RANGE: usize = 13;
const CONTROL: usize = 14;
const OPCODE: usize = CONTROL + CONTROLS;
const FIXED_WIDTH: usize = OPCODE + 2 * fp3_alu::BITS;
// L1a appends a range column. L2 uses this offset for PAD1. RANGE remains
// the full row number for single-assignment addresses in every program.
const RANGE13: usize = FIXED_WIDTH;

mod outer;
mod soundness;
pub use outer::*;
pub use soundness::*;

pub mod bridge_gate;

mod single;
pub use single::*;
