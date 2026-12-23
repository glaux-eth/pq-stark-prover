//! Pure ML-DSA-65 verification with a public key, message, context and signature.
//! Only the verifier constructs the fixed trace. Never accept a key from a prover.
#![forbid(unsafe_code)]

mod arithmetic;
mod inputs;
mod sponge;
#[cfg(test)]
mod tests;

use ml_dsa_65::{PublicKey, Signature};
use pq_field::{Fp, Fp3};
use pq_hash::hasher::Keccak;
use stark_core::{Air, Columns, Frame, Params, PreprocessedCommit, Proof, Result};
use std::ops::{Add, Mul, Sub};

pub type VerificationProof = Proof<Keccak>;
pub const PARAMS: Params = Params {
    blowup: 8,
    queries: 120,
    dedup_queries: false,
    grinding: 0,
    arity: 4,
    final_len: 16,
};

pub struct Statement<'a> {
    pub pk: &'a PublicKey,
    pub message: &'a [u8],
    pub context: &'a [u8],
    pub signature: &'a Signature,
}

/// Statement-specific preprocessing shared by proving and verification.
pub struct Prepared {
    air: Verification,
    cache: PreprocessedCommit<Keccak>,
}

impl Statement<'_> {
    pub fn prepare(&self) -> Result<Prepared> {
        let air = inputs::expand(self)?;
        let cache = PreprocessedCommit::new::<Verification>(air.rows(), PARAMS, air.fixed.clone())?;
        Ok(Prepared { air, cache })
    }
}

impl Prepared {
    pub fn rows(&self) -> usize {
        self.air.rows()
    }

    /// Little-endian u32 words of tr, mu, challenge, acceptance commitment, then 1.
    pub fn public_inputs(&self) -> &[Fp] {
        &self.air.public
    }

    pub fn prove(&self) -> Result<VerificationProof> {
        stark_core::prove(
            &self.air,
            &self.cache,
            self.public_inputs(),
            self.air.trace(),
        )
    }

    pub fn verify(&self, proof: &VerificationProof) -> Result<()> {
        stark_core::verify(&self.air, &self.cache.key(), self.public_inputs(), proof)
    }
}

// Use just the operations guaranteed by the core's generic frame.
trait Ring: Copy + Default + Add<Output = Self> + Sub<Output = Self> + Mul<Output = Self> {}
impl<T: Copy + Default + Add<Output = T> + Sub<Output = T> + Mul<Output = T>> Ring for T {}

fn pack<F: Ring>(bits: &[F]) -> F {
    bits.iter().rev().fold(F::default(), |x, &b| x + x + b)
}

fn bits(cols: &mut Columns<Fp>, row: usize, base: usize, len: usize, value: u64) {
    for (i, col) in cols[base..base + len].iter_mut().enumerate() {
        col[row] = Fp::from(((value >> i) & 1) as u32);
    }
}

fn signed(value: i64) -> Fp {
    let v = Fp::from_canonical_checked(value.unsigned_abs()).unwrap();
    if value < 0 { -v } else { v }
}

// Fixed columns shared by the two chips.
const ONE: usize = 0;
const PUBLIC: usize = 1;
const PUBLIC_LEN: usize = 16 + 16 + 12 + 8 + 1;
pub const MAIN_COLS: usize = arithmetic::MAIN_END;
pub const FIXED_COLS: usize = arithmetic::FIXED_END;
pub const AUX_COLS: usize = arithmetic::EVALUATIONS;
pub const CONSTRAINTS: usize = sponge::CONSTRAINTS + arithmetic::CONSTRAINTS + 2;
pub const MAX_DEGREE: usize = 8;
const SHIFTED: usize = sponge::STATE_BITS + sponge::WORDS + 1 + AUX_COLS;
const NEXT: [usize; SHIFTED] = {
    let mut cols = [0; SHIFTED];
    let mut i = 0;
    while i < SHIFTED {
        cols[i] = if i < sponge::STATE_BITS {
            i
        } else if i < SHIFTED - AUX_COLS {
            sponge::QUEUE + i - sponge::STATE_BITS
        } else {
            MAIN_COLS + FIXED_COLS + (i - (SHIFTED - AUX_COLS))
        };
        i += 1;
    }
    cols
};

struct Verification {
    fixed: Columns<Fp>,
    public: Vec<Fp>,
    // First row producing eight w1 nibbles.
    start: usize,
}

impl Verification {
    fn rows(&self) -> usize {
        self.fixed[0].len()
    }
    fn trace(&self) -> Columns<Fp> {
        let mut main = vec![vec![Fp::ZERO; self.rows()]; MAIN_COLS];
        arithmetic::witness(self, &mut main);
        sponge::witness(self, &mut main);
        main
    }
}

impl Air for Verification {
    const DOMAIN: &'static [u8] = b"ml-dsa-65-air.pure.v0.8.0";
    const MAIN_COLS: usize = MAIN_COLS;
    const PREP_COLS: usize = FIXED_COLS;
    const AUX_COLS: usize = AUX_COLS;
    const NEXT_COLS: &'static [usize] = &NEXT;
    const NUM_CONSTRAINTS: usize = CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = PUBLIC_LEN;
    const MAX_DEGREE: usize = MAX_DEGREE;

    fn public_eval(&self, public: &[Fp], challenges: [Fp3; 2]) -> Fp3 {
        public
            .iter()
            .rev()
            .fold(Fp3::ZERO, |a, &v| a * challenges[1] + Fp3::from_base(v))
    }

    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        _: &[Fp],
        challenges: [Fp3; 2],
    ) -> Result<Columns<Fp3>> {
        Ok(arithmetic::evaluations(self, main, challenges[0]))
    }

    fn eval_constraints<F: Ring>(&self, frame: Frame<'_, F>, mut emit: impl FnMut(F)) {
        let (main, rest) = frame.current.split_at(MAIN_COLS);
        let (fixed, aux) = rest.split_at(FIXED_COLS);
        let public = &fixed[PUBLIC..PUBLIC + PUBLIC_LEN];
        let binding = public
            .iter()
            .rev()
            .fold(F::default(), |a, &v| a * frame.challenges[1] + v);
        emit(binding - frame.public_eval);
        emit(public[PUBLIC_LEN - 1] - fixed[ONE]);
        sponge::evaluate(main, fixed, frame.next, &mut emit);
        arithmetic::evaluate(main, fixed, aux, frame.next, frame.challenges[0], &mut emit);
    }
}
