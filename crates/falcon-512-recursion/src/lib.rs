//! Falcon-512 Round-3 padded verification with a fixed, instance-independent program.
//!
//! `falcon-512-air` compiles the key and message into its constraints, so a
//! recursive verifier with one trusted program cannot replay it. This AIR takes
//! both as witnesses and binds them to twelve public words: the Keccak-256 key
//! commitment and the 32-byte message, each in five 48-bit limbs and a 16-bit limb.
//!
//! The ring equation `s1 + s2 h = c (mod q, X^512 + 1)` is checked at a random
//! extension point, which replaces the 512 rotation columns of the first AIR.
#![forbid(unsafe_code)]

use air::Field;
use falcon_512::{N, NORM_BOUND, PK_LEN, Q, SIG_LEN};
use pq_field::{Fp, Fp4};
use pq_hash::keccak256;
use stark_core::{Air, Columns, Error, Frame, Result};

mod constraints;
mod schedule;
#[cfg(any(test, feature = "fixtures"))]
pub mod synthetic;
#[cfg(test)]
mod tests;
mod witness;

pub use constraints::eval_symbolic;
pub use schedule::fixed;
pub use witness::trace;

/// Scheme identifier assigned to Falcon-512 in the v0.9.0 scheme matrix.
pub const SCHEME_ID: u8 = 0x03;

pub type Word = [u8; 32];
pub const ROWS: usize = 1024;

// The shifted main columns are a prefix aligned to three words.
const STATE: usize = 0;
const QUEUE: usize = STATE + 1600;
const COUNT: usize = QUEUE + WORDS;
const NORM: usize = COUNT + 1;
const LENGTH: usize = NORM + 1;
const SHIFTED: usize = LENGTH + 1;
const PARITY: usize = SHIFTED;
const DELTA: usize = PARITY + 320;
const LANE: usize = DELTA + 320;

// One big-endian draw per row. Bit arrays are little endian.
const TAKE: usize = 0;
const REJECT: usize = TAKE + 1;
const SIGN: usize = REJECT + 1;
const C_BITS: usize = SIGN + 1;
const C_SLACK: usize = C_BITS + 14;
const S1_BITS: usize = C_SLACK + 14;
const S1_SLACK: usize = S1_BITS + 14;
const MAG: usize = S1_SLACK + 14;
const QUOTIENT: usize = MAG + 11;
const CARRY: usize = QUOTIENT + 21;
const LANE_COLS: usize = CARRY + 1;
const NORM_SLACK: usize = LANE + LANE_COLS;
const LEN_SLACK: usize = NORM_SLACK + 26;
pub const MAIN_COLS: usize = LEN_SLACK + 9;

/// Rate bits and big-endian 16-bit words of one Keccak block.
const RATE: usize = 1088;
const WORDS: usize = RATE / 16;
/// Coefficients in the last key block, and also the word offset of both paddings.
const TAIL: usize = 36;
/// First message word after the 40-byte salt.
const MESSAGE: usize = 20;
const S1_BOUND: u32 = (Q - 1) / 2;
const MAX_PAYLOAD_BITS: u64 = 5000;

// Fixed columns.
const SHAKE: usize = 0;
const LAST: usize = 1;
const LOAD: usize = 2;
const SAMPLE: usize = 3;
const ROUND: usize = 4;
const HOLD: usize = 5;
const KEY: usize = 6;
const KEY_LAST: usize = 7;
const KEY_OUT: usize = 8;
const RC: usize = 9;
pub const FIXED_COLS: usize = RC + 7;

// Extension accumulators, all in draw order from the highest power down.
const ACC_S2: usize = 0;
const ACC_KEY: usize = 1;
const ACC_RHS: usize = 2;
pub const AUX_COLS: usize = 3;
pub const NEXT_COLS: usize = SHIFTED + AUX_COLS;
pub const PUBLIC: usize = 12;

const fn next_cols() -> [usize; NEXT_COLS] {
    let mut out = [0; NEXT_COLS];
    let mut i = 0;
    while i < NEXT_COLS {
        out[i] = if i < SHIFTED {
            i
        } else {
            MAIN_COLS + FIXED_COLS + i - SHIFTED
        };
        i += 1;
    }
    out
}

fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}

/// Decode a canonical 897-byte public key.
pub fn decode_key(pk: &[u8]) -> Result<[u32; N]> {
    if pk.len() != PK_LEN || pk[0] != 9 {
        return Err(Error::Shape);
    }
    let mut h = [0; N];
    for (i, x) in h.iter_mut().enumerate() {
        for j in 14 * i..14 * (i + 1) {
            *x = (*x << 1) | u32::from((pk[1 + j / 8] >> (7 - j % 8)) & 1);
        }
        if *x >= Q {
            return Err(Error::Witness);
        }
    }
    Ok(h)
}

/// Keccak-256 of the 512 coefficients as big-endian `uint16`, 1,024 bytes in
/// total. This is an injective encoding of a canonical key, but it is not the
/// hash of the packed 897-byte string.
pub fn key_commitment(pk: &[u8]) -> Result<Word> {
    Ok(commit(&decode_key(pk)?))
}

fn commit(h: &[u32; N]) -> Word {
    keccak256(h.map(|x| (x as u16).to_be_bytes()).as_flattened())
}

fn limbs(word: &Word) -> [Fp; 6] {
    core::array::from_fn(|i| {
        fp(word[6 * i..(6 * i + 6).min(32)]
            .iter()
            .fold(0, |v, &b| (v << 8) | u64::from(b)))
    })
}

pub fn public_words(commitment: &Word, message: &Word) -> [Fp; PUBLIC] {
    let mut out = [Fp::ZERO; PUBLIC];
    out[..6].copy_from_slice(&limbs(commitment));
    out[6..].copy_from_slice(&limbs(message));
    out
}

pub struct FalconAir;

impl Air<Fp4> for FalconAir {
    const DOMAIN: &'static [u8] = b"falcon512.round3.padded.recursive.l0.v1.fp4";
    const MAIN_COLS: usize = MAIN_COLS;
    const PREP_COLS: usize = FIXED_COLS;
    const AUX_COLS: usize = AUX_COLS;
    const NEXT_COLS: &'static [usize] = &next_cols();
    const NUM_CONSTRAINTS: usize = constraints::TOTAL;
    const PUBLIC_INPUTS_LEN: usize = PUBLIC;
    const MAX_DEGREE: usize = 8;

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        let public = core::array::from_fn(|i| F::lift(f.public[i]));
        eval_symbolic(f.current, f.next, &public, f.challenges, emit);
    }

    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        _: &[Fp],
        challenges: [Fp4; 2],
    ) -> Result<Columns<Fp4>> {
        witness::auxiliary(main, challenges[0])
    }
}
