//! Inner L0 `Poseidon2W12` + `Fp4` STARK wrapper over the 256-row `lean-xmss-air` constraints.
//!
//! Leaves `crates/lean-xmss-air` (`Keccak` + `Fp3`) completely untouched while switching the
//! recursive inner layer to `Poseidon2W12` commitments/transcript and quartic `Fp4` challenges.

use crate::TREE_HEIGHT;
use air::Field;
use lean_xmss_air::{
    CONSTRAINTS, FIXED_COLS, Instance, MAIN_COLS, MAX_DEGREE, NEXT_INDICES, PUBLIC_LEN, ROWS,
    Signature, eval_symbolic, fixed_columns, witness_trace,
};
use pq_field::Fp4;
use pq_hash::{Poseidon2W12, poseidon2_w12::Digest};
use stark_core::{
    Air, Error, Frame, Key, Params, PreprocessedCommit, Proof, Result, prove_ext, verify_ext,
};

/// L0 FRI parameters (`blowup = 64`, `queries = 48`, `arity = 4`, `final_len = 16`, `grinding = 0`).
///
/// Codeword domain size is `256 * 64 = 16,384 = 2^14` (`BITS = 14`), with 2 arity-4 FRI folds
/// (`256 -> 64 -> 16`).
pub const L0_PARAMS: Params = Params {
    blowup: 64,
    queries: 48,
    dedup_queries: false,
    grinding: 0,
    arity: 4,
    final_len: 16,
};

pub type L0Proof = Proof<Poseidon2W12, Fp4>;

/// Quartic `Air<Fp4>` adapter for a single `GoldilocksPoseidon2W12` `leanXMSS` verification.
#[derive(Clone, Copy, Debug, Default)]
pub struct LeanXmssL0Air;

impl Air<Fp4> for LeanXmssL0Air {
    const DOMAIN: &'static [u8] = b"glaux.lean_xmss.p2w12.l0.v1.fp4";
    const MAIN_COLS: usize = MAIN_COLS;
    const PREP_COLS: usize = FIXED_COLS;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = NEXT_INDICES;
    const NUM_CONSTRAINTS: usize = CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = PUBLIC_LEN;
    const MAX_DEGREE: usize = MAX_DEGREE;

    fn eval_constraints<F: Field>(&self, frame: Frame<'_, F>, emit: impl FnMut(F)) {
        let public = core::array::from_fn(|i| F::lift(frame.public[i]));
        eval_symbolic(frame.current, frame.next, &public, emit);
    }
}

/// Trusted preprocessed L0 commitment for `H = 32` over `Poseidon2W12`.
pub struct L0Program {
    cache: PreprocessedCommit<Poseidon2W12>,
}

impl L0Program {
    pub fn new() -> Result<Self> {
        let fixed = fixed_columns(TREE_HEIGHT)?;
        let cache = PreprocessedCommit::new_ext::<LeanXmssL0Air, Fp4>(ROWS, L0_PARAMS, fixed)?;
        Ok(Self { cache })
    }

    pub fn key(&self) -> Key<Poseidon2W12> {
        self.cache.key()
    }

    pub fn fixed_root(&self) -> Digest {
        self.cache.key().root.expect("L0 has fixed columns")
    }

    pub fn vk_digest(&self) -> Digest {
        self.cache
            .key()
            .prefix_ext::<LeanXmssL0Air, Fp4>()
            .expect("valid L0 key")
            .state()
    }

    pub fn prove(&self, instance: &Instance, signature: &Signature) -> Result<L0Proof> {
        if instance.height() != TREE_HEIGHT {
            return Err(Error::Shape);
        }
        let main = witness_trace(instance, signature)?;
        prove_ext(&LeanXmssL0Air, &self.cache, instance.public_words(), main)
    }

    pub fn verify(&self, instance: &Instance, proof: &L0Proof) -> Result<()> {
        if instance.height() != TREE_HEIGHT {
            return Err(Error::Shape);
        }
        verify_ext(
            &LeanXmssL0Air,
            &self.cache.key(),
            instance.public_words(),
            proof,
        )
    }
}
