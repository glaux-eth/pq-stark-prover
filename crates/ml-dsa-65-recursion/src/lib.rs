//! End-to-end recursive STARK aggregation (`L0 -> L1a -> L1b -> L2`) and `K384`
//! EVM wire codec for FIPS 204 `ML-DSA-65` (`SCHEME_ID = 0x04`).

#![forbid(unsafe_code)]

use air::Field;
use pq_field::{Fp, Fp3, W};
use pq_hash::{Poseidon2W12, poseidon2_w12::Digest};
use stark_core::{Air, Columns, Error, Frame, Key, Params, PreprocessedCommit, Result, root};

pub mod bridge;
mod domain;
pub mod encoding;
mod engine;
mod fp3_alu;
pub mod l0_air;
mod logup;
mod p2w12_chip;
mod program;
pub mod roster;
mod schedule;
mod single;
mod soundness;
mod statement;
mod witness;

pub use bridge::*;
pub use domain::*;
pub use encoding::*;
pub use engine::*;
pub use l0_air::{
    L0_PARAMS, MlDsa65L0Cache, MlDsa65L0Key, MlDsa65L0Proof, MlDsa65RecL0Air,
    PUBLIC_INPUTS_LEN as L0_PUBLIC_INPUTS_LEN, l0_key, preprocess_l0, prove_mldsa65_l0,
    public_words as l0_public_words, verify_mldsa65_l0, vk_digest_l0,
};
pub use roster::*;
pub use single::*;
pub use soundness::*;
pub use statement::*;

use program::Program;
use schedule::*;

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

pub const L2_PARAMS: Params = Params {
    blowup: 512,
    queries: 17,
    grinding: 29,
    dedup_queries: true,
    ..L1B_PARAMS
};

pub const L1A_PERIOD: usize = 1 << 17;
pub const L1A_ROWS: usize = 4 * L1A_PERIOD;
pub const L1B_PERIOD: usize = 8192;

fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}

// Fixed-row column layout shared by L1a, L1b, and SingleSlot L2.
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
const RANGE13: usize = FIXED_WIDTH;
