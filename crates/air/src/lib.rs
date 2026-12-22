//! Single-slot microprogram, repeated over a padded signature batch.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{vec, vec::Vec};
use core::ops::{Add, Mul, Sub};
use pq_field::{Fp, Fp2, TWO_ADIC_GENERATORS};
use pq_hash::poseidon2::{DIAG, FULL, PARTIAL, interpolate};
use pq_sig::{PublicKey, Signature, VERIFY_PERMUTATIONS};
mod constraints;
mod witness;
pub use constraints::evaluate;
pub use witness::{build_batch_trace, permutation_rows, try_build_batch_trace};

pub const SLOT: usize = 65536;
pub const WIDTH: usize = 62;
pub const CHUNKS: usize = 7;
pub type Row<F> = [F; WIDTH];
pub type PublicSlot = (PublicKey, [u8; 32]);
pub struct SignatureWitness {
    pub public: PublicSlot,
    pub signature: Signature,
}
pub struct Trace {
    pub rows: Vec<Row<Fp>>,
}
pub fn public_words((pk, msg): &PublicSlot) -> [Fp; 12] {
    let mut w = [Fp::ZERO; 12];
    w[..2].copy_from_slice(&pk.seed);
    w[2..4].copy_from_slice(&pk.root);
    for (x, b) in w[4..].iter_mut().zip(msg.as_chunks::<4>().0) {
        *x = Fp::from(u32::from_be_bytes(*b));
    }
    w
}

pub trait Field:
    Copy + Default + Add<Output = Self> + Sub<Output = Self> + Mul<Output = Self>
{
    fn lift(x: Fp) -> Self;
    /// Optional exact projection for caching periodic polynomial evaluations.
    fn as_base(self) -> Option<Fp> {
        None
    }
}
impl Field for Fp {
    fn as_base(self) -> Option<Fp> {
        Some(self)
    }
    fn lift(x: Fp) -> Self {
        x
    }
}
impl Field for pq_field::Fp3 {
    fn as_base(self) -> Option<Fp> {
        (self.0[1..] == [Fp::ZERO; 2]).then_some(self.0[0])
    }
    fn lift(x: Fp) -> Self {
        Self::from_base(x)
    }
}
impl Field for pq_field::Fp4 {
    fn as_base(self) -> Option<Fp> {
        (self.0[1..] == [Fp::ZERO; 3]).then_some(self.0[0])
    }
    fn lift(x: Fp) -> Self {
        Self::from_base(x)
    }
}
impl Field for Fp2 {
    fn lift(x: Fp) -> Self {
        Self([x, Fp::ZERO])
    }
}
fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}

// Sparse fixed columns. An instruction at row 31 sets up the following block.
const INIT: usize = 0;
const RF: usize = 1;
const RP: usize = 2;
const NOP: usize = 3;
const END: usize = 4;
const START: usize = 5;
const MSG: usize = 6; // four injections
const DECODE: usize = 10;
const LOW: usize = 11;
const HIGH: usize = 12;
const W60: usize = 13;
const W36: usize = 14;
const TREE2: usize = 15;
const TREE3: usize = 16;
const LEAF0: usize = 17;
const LEAF1: usize = 18;
const POP: usize = 19; // three queues
const FIRST: usize = 22;
const SAVE: usize = 23;
const UPDATE: usize = 24;
const FPATH: usize = 25;
const FT: usize = 26;
const LAST: usize = 27;
const WM: usize = 28;
const ASCEND: usize = 29;
const BEGIN: usize = 30;
const WORK: usize = 31;
const AUTH: usize = 32;
const CHECK: usize = 33;
const ADDRESS: usize = 34;
const FINISH: usize = 35;
const PAD: usize = 36;
const ZERO_INDEX: usize = 37;
pub const FIXED: usize = 38;
pub type Fixed<F> = [F; FIXED];

pub struct AirConfig {
    pub program: Vec<Fixed<Fp>>,
    rounds: RoundConstants,
}
pub struct RoundConstants {
    pub full: [[Fp; 8]; 8],
    pub partial: [Fp; 22],
}
impl Default for AirConfig {
    fn default() -> Self {
        let mut p = vec![[Fp::ZERO; FIXED]; SLOT];
        let one = Fp::ONE;
        for (i, row) in p.iter_mut().enumerate() {
            row[if i % 32 == 31 {
                END
            } else if i / 32 >= VERIFY_PERMUTATIONS {
                NOP
            } else {
                match i % 32 {
                    0 => INIT,
                    5..=26 => RP,
                    _ => RF,
                }
            }] = one;
        }
        p[0][START] = one;
        for i in 0..4 {
            p[(i * 32 + SLOT - 1) % SLOT][MSG + i] = one;
        }
        // Accumulators include the *next* row's two bits per lane.
        for k in 0..32 {
            let r = &mut p[95 + k];
            r[DECODE] = one;
            let bit = 2 * k;
            if (36..48).contains(&bit) {
                r[ZERO_INDEX] = one;
            }
            r[if bit < 32 { LOW } else { HIGH }] = fp(1 << (bit % 32));
            if bit < 60 {
                r[W60] = fp(1 << bit);
            }
            if bit < 36 {
                r[W36] = fp(1 << bit);
            }
            if (48..60).contains(&bit) {
                r[TREE2] = fp(1 << (bit - 48));
            }
            if bit < 42 {
                r[TREE3] = fp(1 << (12 + bit));
            }
            if (42..51).contains(&bit) {
                r[LEAF0] = fp(1 << (bit - 42));
            }
            if (42..50).contains(&bit) {
                r[LEAF1] = fp(2 << (bit - 42));
            }
        }
        let mut block = 4;
        let mut emit = |flags: &[usize], addr: u64| {
            let row = &mut p[block * 32 - 1];
            for &flag in flags {
                row[flag] = one;
            }
            row[ADDRESS] = fp(addr);
            block += 1;
        };
        for t in 0..13 {
            let a = (3 << 56) | (t << 16);
            emit(
                &[
                    POP + t as usize / 5,
                    if t == 0 {
                        FIRST
                    } else if t % 2 == 1 {
                        SAVE
                    } else {
                        UPDATE
                    },
                ],
                a,
            );
            for h in 1..=12 {
                emit(&[FPATH], a | (h << 12));
            }
            if t % 2 == 1 {
                emit(&[FT], 0);
            }
            if t == 12 {
                emit(&[FT, LAST], 0);
            }
        }
        for l in 0..7 {
            let layer = l << 48;
            emit(
                if l == 0 { &[WM] } else { &[WM, ASCEND] },
                layer | (65535 << 16),
            );
            for i in 0..256 {
                emit(if i == 0 { &[BEGIN] } else { &[WORK] }, layer);
            }
            for h in 1..=9 {
                emit(
                    if h == 1 { &[AUTH, CHECK] } else { &[AUTH] },
                    (2 << 56) | layer | h,
                );
            }
        }
        emit(&[FINISH, PAD], 0);
        for _ in 1..6 {
            emit(&[PAD], 0);
        }
        assert_eq!(block, SLOT / 32);
        Self {
            program: p,
            rounds: RoundConstants::default(),
        }
    }
}
impl Default for RoundConstants {
    fn default() -> Self {
        Self {
            full: core::array::from_fn(|i| {
                interpolate([1, 2, 3, 4, 27, 28, 29, 30], FULL.map(|r| r[i]))
            }),
            partial: interpolate(core::array::from_fn(|i| i as u64 + 5), PARTIAL),
        }
    }
}
impl AirConfig {
    pub fn constants<F: Field>(&self, y: F) -> [F; 9] {
        self.rounds.constants(y)
    }
}
impl RoundConstants {
    pub fn constants<F: Field>(&self, y: F) -> [F; 9] {
        let horner = |cs: &[Fp]| {
            cs.iter()
                .rev()
                .fold(F::default(), |a, &v| a * y + F::lift(v))
        };
        core::array::from_fn(|i| {
            if i == 8 {
                horner(&self.partial)
            } else {
                horner(&self.full[i])
            }
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub row: usize,
    pub constraint: usize,
}

pub fn verify_trace_constraints(trace: &Trace, slots: &[PublicSlot]) -> Result<(), Violation> {
    if slots.is_empty() || slots.len().next_power_of_two() * SLOT != trace.rows.len() {
        return Err(Violation {
            row: 0,
            constraint: 0,
        });
    }
    let cfg = AirConfig::default();
    let rc: [[Fp; 9]; 32] =
        core::array::from_fn(|i| cfg.constants(TWO_ADIC_GENERATORS[5].pow(i as u64)));
    for (i, row) in trace.rows.iter().enumerate() {
        let mut err = None;
        let mut j = 0;
        let words = public_words(&slots[(i / SLOT).min(slots.len() - 1)]);
        evaluate(
            row,
            &trace.rows[(i + 1) % trace.rows.len()],
            &cfg.program[i % SLOT],
            &rc[i % 32],
            &words,
            |v| {
                if v != Fp::ZERO && err.is_none() {
                    err = Some(Violation {
                        row: i,
                        constraint: j,
                    });
                }
                j += 1;
            },
        );
        if let Some(e) = err {
            return Err(e);
        }
    }
    Ok(())
}
