//! Recursive signature aggregation for schemes 1 and 3.
//!
//! Each slot replays one child in 8,192 rows, or 16,384 for [RecSlhAir].
//! The public Horner accumulator and both lookup
//! sums span slots. All other memory addresses are scoped to a single child.
//! For SLH, use [prove_slh_l1a] on each group of four, then [prove_slh_l1b]
//! on the groups in statement order. Derive words with [slh_public_inputs].
//! For scheme 3, use [preprocess_l1] once per fan-in, [prove_l1] on an ordered batch and
//! [verify_l1] with [public_inputs] derived independently from the same pairs.
//!
//! The fixed commitment binds the memory and range tables, lane literals,
//! permutation constants, schedule flags, weights, offsets and four opcode
//! bits per lane. The ALU and memory bus share the same degree-four decoder.
//!
//! As with the native verifier, the input proof has fixed shape. The circuit
//! admits only first-try OOD and query samples. A transcript requiring a
//! rejection and redraw cannot be represented by this fixed schedule.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use air::{Field, PublicSlot};
use alloc::{vec, vec::Vec};
use pq_field::{Fp, Fp3, W};
use pq_hash::{Poseidon2K384, Poseidon2W12, poseidon2_w12::Digest};
use stark_core::{
    Air, Columns, Error, Frame, Key, Params, PreprocessedCommit, Result, root,
    sig::{SIG_PARAMS, SigAir, SigProof},
};
mod engine;
use engine::{Engine, Sig4, Spec};
mod slh;
pub use slh::*;
mod fp3_alu;
mod keys;
mod logup;
mod p2w12_chip;
mod program;
mod schedule;
mod witness;
pub use keys::*;
use program::Program;
use schedule::*;

pub const PERIOD: usize = 8192;
pub const L1_PARAMS: Params = Params {
    blowup: 64,
    queries: 28,
    grinding: 24,
    arity: 8,
    final_len: 64,
    dedup_queries: false,
};
pub type L1Cache = PreprocessedCommit<Poseidon2K384>;
pub type L1Proof = stark_core::Proof<Poseidon2K384>;
pub type L1Key = Key<Poseidon2K384>;
fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}
pub fn sig_key() -> stark_core::sig::SigKey {
    Key {
        n: 4 * air::SLOT,
        period: air::SLOT,
        params: SIG_PARAMS,
        root: Some(SIG_ROOTS[2].map(fp)),
    }
}
pub fn vk_digest_l0() -> Digest {
    sig_key().prefix::<SigAir<4>>().unwrap().state()
}
pub fn public_inputs<const M: usize>(pairs: &[[PublicSlot; 4]; M]) -> Vec<Fp> {
    pairs
        .as_flattened()
        .iter()
        .flat_map(air::public_words)
        .collect()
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
// Only the double-period SLH slot appends a range column. RANGE remains
// the full row number for single-assignment addresses in every program.
const RANGE13: usize = FIXED_WIDTH;
#[cfg(test)]
const AUX_START: usize = MAIN_WIDTH + FIXED_WIDTH;

pub type RecAir<const M: usize> = Engine<M, FIXED_WIDTH, Sig4>;

pub fn preprocess_l1<const M: usize>() -> Result<L1Cache> {
    RecAir::<M>::new()?.preprocess(L1_PARAMS)
}
/// Bind the verifier to the exact fixed program, even for caller-supplied keys.
fn check_key<const M: usize>(key: &L1Key) -> Result<()> {
    let Some(i) = [1, 2, 4, 16, 32].iter().position(|&n| n == M) else {
        return Err(Error::Parameters);
    };
    if key.n != M * PERIOD
        || key.period != PERIOD
        || key.params != L1_PARAMS
        || key.root.is_none()
        || key.prefix::<RecAir<M>>()?.state() != L1_VK_DIGESTS[i]
    {
        return Err(Error::Parameters);
    }
    Ok(())
}
/// Aggregate children in statement order. The proof carries no public words.
pub fn prove_l1<const M: usize>(
    children: &[SigProof; M],
    pairs: &[[PublicSlot; 4]; M],
    cache: &L1Cache,
) -> Result<L1Proof> {
    check_key::<M>(&cache.key())?;
    let key = sig_key();
    for (child, statement) in children.iter().zip(pairs) {
        stark_core::sig::verify_sig(&key, statement, child)?;
    }
    let air = RecAir::<M>::new()?;
    let main = air.witness(children, pairs)?;
    stark_core::prove(&air, cache, &public_inputs(pairs), main)
}
/// The caller constructs the statement with `public_inputs` from trusted pairs.
pub fn verify_l1<const M: usize>(key: &L1Key, public: &[Fp], proof: &L1Proof) -> Result<()> {
    check_key::<M>(key)?;
    stark_core::verify(&RecAir::<M>::new()?, key, public, proof)
}
#[cfg(test)]
mod tests;

/// Shared with the outer AIR so the budget counts exactly its residuals.
pub const WRAP_CONSTRAINTS: usize = 114;

use stark_core::security::{ChallengeField::Cubic, SoundnessReport as Report};

fn report<A: Air>(params: Params, rows: usize) -> Report {
    let terms = A::NUM_CONSTRAINTS.max(stark_core::ood_len::<A>());
    Report::calculate(
        params,
        rows,
        A::MAX_DEGREE,
        Cubic,
        terms,
        A::NUM_CONSTRAINTS,
    )
}
fn wrap_report() -> Report {
    let outer = Params {
        blowup: 512,
        queries: 17,
        grinding: 29,
        dedup_queries: true,
        ..L1_PARAMS
    };
    Report::calculate(
        outer,
        32768,
        8,
        Cubic,
        WRAP_CONSTRAINTS.max(120),
        WRAP_CONSTRAINTS,
    )
}

/// Johnson estimate for the specified stack, including the outer layer.
/// The hash and quantum attack budgets are separate.
pub fn union_bits<const M: usize>() -> f64 {
    let l0 = report::<SigAir<4>>(SIG_PARAMS, 4 * air::SLOT);
    let l1 = report::<RecAir<M>>(L1_PARAMS, M * PERIOD);
    Report::union_bound(M, &l0, &l1, &wrap_report())
}
