//! EXPERIMENTAL / PROTOTYPE / NON-NIST transparent Calendar-SHRINCS quorum.
#![forbid(unsafe_code)]

use air::Field;
pub use calendar_shrincs_air::recursive::SCHEME_ID;
use calendar_shrincs_air::{
    Instance,
    recursive::{self, RecursiveLeaf},
};
use pq_field::{Fp, Fp3, W};
use pq_hash::{K384, Poseidon2W12, keccak256, poseidon2_w12::Digest};
use stark_core::{
    Air, Columns, Error, Frame, Key, Params, PreprocessedCommit, Proof, Result, root,
};

mod bridge;
mod domain;
mod engine;
mod fp3_alu;
mod logup;
mod p2w12_chip;
mod program;
mod schedule;
mod statement;
mod witness;

pub use bridge::*;
use domain::*;
pub use engine::*;
use program::Program;
use schedule::*;
pub use statement::*;

type InnerProof = Proof<Poseidon2W12>;

pub const RECURSIVE_L0_PARAMS: Params = Params {
    queries: 88,
    arity: 8,
    final_len: 16,
    ..calendar_shrincs_air::PARAMS
};
pub const L2_PARAMS: Params = Params {
    blowup: 512,
    queries: 17,
    grinding: 29,
    arity: 8,
    final_len: 16,
    dedup_queries: true,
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
// L1a appends a range column and PAD4. L2 uses this offset for PAD1. RANGE remains
// the full row number for single-assignment addresses in every program.
const RANGE13: usize = FIXED_WIDTH;
