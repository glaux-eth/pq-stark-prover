//! Falcon-512 Round-3 padded verification over Goldilocks.
//! The public instance includes the canonical key and the 40 + 32 SHAKE input bytes.
//! The proof attests to existence of a matching padded signature. No trace blinding.
#![forbid(unsafe_code)]

use falcon_512::{N, NORM_BOUND, PK_LEN, Q, SIG_LEN};
use pq_field::Fp;
use pq_hash::{K384, keccak256};
use stark_core::{Air, Columns, Error, Frame, Params, PreprocessedCommit, Proof, Result};
use std::ops::{Add, Mul, Sub};

mod constraints;
mod keccak;
#[cfg(test)]
mod tests;
mod witness;

pub const ROWS: usize = N;
pub const PARAMS: Params = Params {
    blowup: 8,
    queries: 100,
    dedup_queries: false,
    grinding: 0,
    arity: 4,
    final_len: 8,
};
pub type FalconProof = Proof<K384>;

// Shifted columns are a prefix. A rotation by one advances the convolution by
// one coefficient, negating the entry that crosses X^512 = -1.
const STATE: usize = 0;
const QUEUE: usize = STATE + 1600;
const ROT: usize = QUEUE + 68;
const COUNT: usize = ROT + N;
const NORM: usize = COUNT + 1;
const LENGTH: usize = NORM + 1;
const SHIFTED: usize = LENGTH + 1;
const PARITY: usize = SHIFTED;
const DELTA: usize = PARITY + 320;
const LANES: usize = DELTA + 320;

// One lane per big-endian draw. Bit arrays are little endian.
const TAKE: usize = 0;
const REJECT: usize = TAKE + 1;
const DIV: usize = REJECT + 1;
const C: usize = DIV + 1;
const C_BITS: usize = C + 1;
const C_SLACK: usize = C_BITS + 14;
const S1: usize = C_SLACK + 14;
const S1_BITS: usize = S1 + 1;
const S1_SLACK: usize = S1_BITS + 14;
const SIGN: usize = S1_SLACK + 14;
const MAG: usize = SIGN + 1;
const QUOTIENT: usize = MAG + 11;
const STRIDE: usize = QUOTIENT + 21;
const NORM_SLACK: usize = LANES + 2 * STRIDE;
const LEN_SLACK: usize = NORM_SLACK + 26;
pub const MAIN_COLS: usize = LEN_SLACK + 9;

// Trusted, instance-independent program columns.
const ONE: usize = MAIN_COLS;
const FIRST: usize = ONE + 1;
const LAST: usize = FIRST + 1;
const LOAD: usize = LAST + 1;
const SAMPLE: usize = LOAD + 1;
const ROUND: usize = SAMPLE + 1;
const HOLD: usize = ROUND + 1;
const MSG_OUT: usize = HOLD + 1;
const PK_OUT: usize = MSG_OUT + 1;
const ABSORB: usize = PK_OUT + 1; // SHAKE, message digest, seven key blocks
const RC: usize = ABSORB + 9;
pub const FIXED_COLS: usize = RC + 7 - MAIN_COLS;
const PUBLIC: usize = 17;
static NEXT: [usize; SHIFTED] = {
    let mut out = [0; SHIFTED];
    let mut i = 0;
    while i < SHIFTED {
        out[i] = i;
        i += 1;
    }
    out
};

/// Reusable trusted program. Its key is never supplied by a proof.
pub struct Program(PreprocessedCommit<K384>);
impl Program {
    pub fn new() -> Result<Self> {
        PreprocessedCommit::new::<Instance>(ROWS, PARAMS, keccak::fixed()).map(Self)
    }

    /// Check the padded wire encoding before constructing the algebraic witness.
    pub fn prove(&self, instance: &Instance, signature: &[u8]) -> Result<FalconProof> {
        let main = instance.trace(signature)?;
        stark_core::prove(instance, &self.0, &instance.public, main)
    }

    pub fn verify(&self, instance: &Instance, proof: &FalconProof) -> Result<()> {
        stark_core::verify(instance, &self.0.key(), &instance.public, proof)
    }
}

/// Public data, including the two Keccak-256 commitments and success word.
/// Private fields keep the decoded coefficients and absorption blocks consistent.
pub struct Instance {
    h: [u32; N],
    blocks: [[u8; 136]; 9],
    binding: [u8; 32],
    public: [Fp; PUBLIC],
}

impl Instance {
    pub fn new(pk: &[u8], message: &[u8], salt: &[u8]) -> Result<Self> {
        if pk.len() != PK_LEN || pk[0] != 9 || message.len() != 32 || salt.len() != 40 {
            return Err(Error::Shape);
        }
        let mut h = [0; N];
        for (i, x) in h.iter_mut().enumerate() {
            for j in i * 14..(i + 1) * 14 {
                *x = (*x << 1) | u32::from((pk[1 + j / 8] >> (7 - j % 8)) & 1);
            }
            if *x >= Q {
                return Err(Error::Witness);
            }
        }
        let input = [salt, message].concat();
        let mut blocks = [[0; 136]; 9];
        for (b, suffix) in blocks[..2].iter_mut().zip([0x1f, 1]) {
            b[..72].copy_from_slice(&input);
            b[72] = suffix;
            b[135] = 128;
        }
        let key_blocks = blocks[2..].as_flattened_mut();
        key_blocks[..PK_LEN].copy_from_slice(pk);
        key_blocks[PK_LEN] = 1;
        key_blocks[7 * 136 - 1] = 128;

        let mut public = [Fp::ONE; PUBLIC];
        for (word, bytes) in public.iter_mut().zip(
            [keccak256(pk), keccak256(&input)]
                .as_flattened()
                .as_chunks::<4>()
                .0,
        ) {
            *word = Fp::from(u32::from_le_bytes(*bytes));
        }
        Ok(Self {
            h,
            blocks,
            binding: keccak256(&[pk, &input].concat()),
            public,
        })
    }

    pub fn public_words(&self) -> &[Fp; PUBLIC] {
        &self.public
    }
}

// Air's generic field bound lives in a transitive crate. Only its arithmetic
// supertraits are needed here. The fixed constant polynomial supplies one.
trait Ring: Copy + Default + Add<Output = Self> + Sub<Output = Self> + Mul<Output = Self> {}
impl<T: Copy + Default + Add<Output = T> + Sub<Output = T> + Mul<Output = T>> Ring for T {}

impl Air for Instance {
    const DOMAIN: &'static [u8] = b"falcon512.round3.padded.l0.v1";
    const MAIN_COLS: usize = MAIN_COLS;
    const PREP_COLS: usize = FIXED_COLS;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = &NEXT;
    const NUM_CONSTRAINTS: usize = constraints::TOTAL;
    const PUBLIC_INPUTS_LEN: usize = PUBLIC;
    const MAX_DEGREE: usize = 7;
    fn public_inputs_hash(&self) -> Option<[u8; 32]> {
        Some(self.binding)
    }
    fn eval_constraints<F: Copy + Default + Add<Output = F> + Sub<Output = F> + Mul<Output = F>>(
        &self,
        frame: Frame<'_, F>,
        mut emit: impl FnMut(F),
    ) {
        self.keccak_constraints(&frame, &mut emit);
        self.arithmetic(&frame, &mut emit);
    }
}

pub const CONSTRAINTS: usize = Instance::NUM_CONSTRAINTS;
pub const MAX_DEGREE: usize = Instance::MAX_DEGREE;
