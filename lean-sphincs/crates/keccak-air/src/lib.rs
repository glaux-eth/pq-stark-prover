//! Experimental public batches of Keccak-f[1600] sponge absorptions.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod columns;
pub mod constraints;
mod witness;
use alloc::vec::Vec;
use lean_sphincs_core::{
    DomainPad, Permutation,
    keccak::{self, Block, ROUNDS, State},
};
use pq_hash::Poseidon2W12;
use stark_core::{Air, Error, Frame, Params, PreprocessedCommit, Result};
pub use witness::{build_keccak_trace, fixed_columns, public_words};

pub struct KeccakAir;
pub type KeccakProof = stark_core::Proof<Poseidon2W12>;

pub const PARAMS: Params = Params {
    blowup: 8,
    queries: 72,
    dedup_queries: false,
    grinding: 0,
    arity: 8,
    final_len: 16,
};

impl Air for KeccakAir {
    const DOMAIN: &'static [u8] = b"glaux.keccak_f1600.absorb.v1";
    const MAIN_COLS: usize = columns::MAIN_COLS;
    const PREP_COLS: usize = columns::PREP_COLS;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = &columns::NEXT_COLS;
    const NUM_CONSTRAINTS: usize = columns::NUM_CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = columns::LIMBS;
    // The chained absorb XOR multiplies next bit * carry flag * cubic chi.
    const MAX_DEGREE: usize = 5;
    fn eval_constraints<F: air::Field>(&self, frame: Frame<'_, F>, emit: impl FnMut(F)) {
        constraints::eval_constraints(frame, emit)
    }
}

/// One public, already padded absorb block and its claimed full output.
/// A fresh sponge starts at zero. A chained block starts at the preceding output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeccakPermInput {
    pub block: Block,
    pub is_chained: bool,
    pub output: State,
}

impl From<&Permutation> for KeccakPermInput {
    fn from(p: &Permutation) -> Self {
        Self {
            block: p.block,
            is_chained: p.block_index != 0,
            output: p.output,
        }
    }
}

/// Construct a complete statement for a message, including domain padding.
pub fn sponge_permutations(data: &[u8], pad: DomainPad) -> Vec<KeccakPermInput> {
    let mut state = [0; 25];
    keccak::padded_blocks(data, pad)
        .enumerate()
        .map(|(i, block)| {
            keccak::absorb(&mut state, &block);
            keccak::keccak_f1600(&mut state);
            KeccakPermInput {
                block,
                is_chained: i != 0,
                output: state,
            }
        })
        .collect()
}

fn preprocess(perms: &[KeccakPermInput]) -> Result<PreprocessedCommit<Poseidon2W12>> {
    if perms.first().is_none_or(|p| p.is_chained) {
        return Err(Error::Shape);
    }
    let n = perms
        .len()
        .checked_mul(ROUNDS)
        .and_then(usize::checked_next_power_of_two)
        .filter(|&n| n <= u32::MAX as usize / PARAMS.blowup)
        .ok_or(Error::Parameters)?;
    PreprocessedCommit::new::<KeccakAir>(n, PARAMS, fixed_columns(perms))
}

pub fn prove_keccak_batch(perms: &[KeccakPermInput]) -> Result<KeccakProof> {
    let cache = preprocess(perms)?;
    let public = public_words(&perms.last().unwrap().output);
    stark_core::prove(&KeccakAir, &cache, &public, build_keccak_trace(perms))
}

/// Rebuild the fixed commitment from the caller's statement, never from proof data.
pub fn verify_keccak_batch(perms: &[KeccakPermInput], proof: &KeccakProof) -> Result<()> {
    let key = preprocess(perms)?.key();
    let public = public_words(&perms.last().unwrap().output);
    stark_core::verify(&KeccakAir, &key, &public, proof)
}
