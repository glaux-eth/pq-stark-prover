// SPDX-License-Identifier: MIT
//! **EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK**
//!
//! Goldilocks L0 STARK AIR for `Calendar-SHRINCS` envelope verification as implemented by
//! `calendar-shrincs-bench`. [`CalendarShrincsFastAir`] proves the stateful `0x01` fast path
//! and [`CalendarShrincsFallbackAir`] proves the stateless `0x02` `leanSPHINCS-160` path.
//! The signature is a witness. The trace is unblinded, so a proof has no zero-knowledge
//! guarantee.
//!
//! # Statement
//!
//! The public inputs are 19 little-endian 32-bit words: the calendar seed `p` (5), the
//! master root `R_master` (5), the message digest (8) and the outer mode byte (1). A proof
//! attests that some envelope of that mode makes `verify_envelope(p || R_master, digest, _)`
//! accept. The fallback verifier never hashes `p`, so on that path `p` is bound by the
//! transcript only.
//!
//! # Geometry
//!
//! Both paths share one constraint system and differ in the committed fixed program.
//!
//! ```text
//!                      fast (0x01)   fallback (0x02)
//! trace rows N              16,384            32,768
//! hash slots (25 rows)         548               997
//! verifier permutations        498               922
//! main / fixed / aux     2,590 / 82 / 0    2,590 / 82 / 0
//! shifted columns            1,944             1,944
//! constraints                4,706             4,706
//! maximum degree                 7                 7
//! ```
//!
//! A slot is 24 Keccak-f\[1600\] round rows and one output row. Each WOTS+C proof owns 250
//! chain slots for its 225 chain hashes, because the split of those hashes over the 40
//! chains depends on the signature. A chain whose digit is 15 spends one slot without
//! using its hash, and the remaining slots idle. Those 25 slots per WOTS+C proof are the
//! difference between the slot count and the verifier's permutation count.
//!
//! # Honest caveats
//!
//! This is an unaudited research prototype of a non-NIST scheme. The fast path is
//! stateful: the proof shows that one signature verifies and says nothing about one-time
//! leaf reuse, which the signer and the consuming contract must still prevent. The epoch,
//! replica and leaf are witness bits, so a proof does not reveal them.
//!
//! `docs/calendar-shrincs-l0-air.md` gives the column and constraint breakdown.
#![forbid(unsafe_code)]

use air::Field;
use calendar_shrincs_bench::{
    OUTER_MODE_FALLBACK, OUTER_MODE_FAST, PUBLIC_KEY_LEN, tree::Node, verify_envelope,
};
use pq_field::Fp;
use pq_hash::K384;
use stark_core::{Air, Columns, Error, Frame, Key, Params, PreprocessedCommit, Proof, Result};

mod constraints;
mod keccak;
mod program;
pub mod recursive;
#[cfg(test)]
mod tests;
mod witness;

pub use program::FIXED_COLS;

/// Rows of one hash slot: 24 rounds and the output.
pub const SLOT_ROWS: usize = 25;
/// Chain slots of one WOTS+C proof: 225 hashes and at most 25 digits of 15.
pub const CHAIN_SLOTS: usize = 250;
const WOTS_SLOTS: usize = 1 + CHAIN_SLOTS + 7;
const FORS_TREES: usize = 17;
pub const FAST_SLOTS: usize = 2 * WOTS_SLOTS + 10 + 5 + 16 + 1;
pub const FALLBACK_SLOTS: usize = 3 + FORS_TREES * 11 + 3 + 3 * WOTS_SLOTS + 5 + 5 + 20;
pub const FAST_ROWS: usize = 1 << 14;
pub const FALLBACK_ROWS: usize = 1 << 15;

pub const PARAMS: Params = Params {
    blowup: 8,
    queries: 100,
    dedup_queries: false,
    grinding: 0,
    arity: 4,
    final_len: 8,
};
pub type CalendarShrincsProof = Proof<K384>;

// Shifted columns are a prefix: the sponge state, then the registers.
const STATE: usize = 0;
/// Step register. Chains hold `2 * step`. Merkle climbs hold the remaining index, whose
/// low bit orders the pair. The address word after the shift is `SH >> 1`.
const SH: usize = STATE + 1600;
const SH_BITS: usize = 16;
/// Chain index of a WOTS+C chain slot.
const CI: usize = SH + SH_BITS;
const CI_BITS: usize = 6;
/// The chain slot belongs to a chain, as opposed to idling after the last one.
const ACT: usize = CI + CI_BITS;
/// Queue of 40 WOTS+C digits or 17 FORS leaf indices. The head is the current one.
const DG: usize = ACT + 1;
const QUEUE: usize = 40;
/// Queue of 40 nodes, six byte-aligned limbs each. Chain tips and FORS roots enter at
/// the last entry.
const TIPS: usize = DG + QUEUE;
const LIMBS: usize = 6;
/// No limb of a queued node straddles a rate block of the compressions.
const LIMB_AT: [usize; LIMBS] = [0, 2, 6, 10, 14, 18];
const LIMB_LEN: [usize; LIMBS] = [2, 4, 4, 4, 4, 2];
/// Index bits, constant over the trace. Fast: bottom leaf (10), top leaf (5), calendar
/// slot (16). Fallback: the 20-bit hypertree index.
const G: usize = TIPS + QUEUE * LIMBS;
const G_BITS: usize = 31;
/// Public seed of every address, and the fallback root, as 32-bit words.
const PREG: usize = G + G_BITS;
const RREG: usize = PREG + 5;
const SHIFTED: usize = RREG + 5;
const PARITY: usize = SHIFTED;
const DELTA: usize = PARITY + 320;
const LAST: usize = DELTA + 320;
/// Free coefficients of the nonzero checks.
const INV: usize = LAST + 1;
pub const MAIN_COLS: usize = INV + 5;
pub const SHIFTED_COLS: usize = SHIFTED;

const PUB_P: usize = 0;
const PUB_MASTER: usize = 5;
const PUB_DIGEST: usize = 10;
const PUB_MODE: usize = 18;
pub const PUBLIC_INPUTS: usize = PUB_MODE + 1;
pub const CONSTRAINTS: usize = constraints::TOTAL;
pub const MAX_DEGREE: usize = 7;

static NEXT: [usize; SHIFTED] = {
    let mut out = [0; SHIFTED];
    let mut i = 0;
    while i < SHIFTED {
        out[i] = i;
        i += 1;
    }
    out
};

/// One verification path with its outer mode byte and trace geometry.
pub trait CalendarPath: Air + Default {
    const MODE: u8;
    const ROWS: usize;
    /// Hash slots of the fixed program.
    const SLOTS: usize;
    /// Keccak-f\[1600\] permutations of the reference verifier.
    const PERMUTATIONS: usize;
}

/// Stateful fast path `0x01`: two WOTS+C layers, a 16-level calendar path and the
/// master commitment.
#[derive(Clone, Copy, Debug, Default)]
pub struct CalendarShrincsFastAir;

/// Stateless fallback path `0x02`: master commitment over the fallback key, then a
/// `leanSPHINCS-160` proof with 17 FORS trees and three hypertree layers.
#[derive(Clone, Copy, Debug, Default)]
pub struct CalendarShrincsFallbackAir;

macro_rules! path {
    ($air:ident, $domain:literal, $mode:expr, $rows:expr, $slots:expr, $wots:expr) => {
        impl Air for $air {
            const DOMAIN: &'static [u8] = $domain;
            const MAIN_COLS: usize = MAIN_COLS;
            const PREP_COLS: usize = FIXED_COLS;
            const AUX_COLS: usize = 0;
            const NEXT_COLS: &'static [usize] = &NEXT;
            const NUM_CONSTRAINTS: usize = CONSTRAINTS;
            const PUBLIC_INPUTS_LEN: usize = PUBLIC_INPUTS;
            const MAX_DEGREE: usize = MAX_DEGREE;
            fn eval_constraints<F: Field>(&self, frame: Frame<'_, F>, mut emit: impl FnMut(F)) {
                constraints::evaluate(&frame, &mut emit);
            }
        }
        impl CalendarPath for $air {
            const MODE: u8 = $mode;
            const ROWS: usize = $rows;
            const SLOTS: usize = $slots;
            // Each WOTS+C proof hashes 225 chain steps inside its chain slots.
            const PERMUTATIONS: usize = $slots - $wots * (CHAIN_SLOTS - 225);
        }
    };
}
path!(
    CalendarShrincsFastAir,
    b"calendar-shrincs.fast.l0.v1",
    OUTER_MODE_FAST,
    FAST_ROWS,
    FAST_SLOTS,
    2
);
path!(
    CalendarShrincsFallbackAir,
    b"calendar-shrincs.fallback.l0.v1",
    OUTER_MODE_FALLBACK,
    FALLBACK_ROWS,
    FALLBACK_SLOTS,
    3
);

pub type FastProgram = Program<CalendarShrincsFastAir>;
pub type FallbackProgram = Program<CalendarShrincsFallbackAir>;

/// Public statement: a 40-byte Calendar-SHRINCS key, a digest and the envelope mode.
pub struct Instance {
    mode: u8,
    p: Node,
    master_root: Node,
    digest: [u8; 32],
    public: [Fp; PUBLIC_INPUTS],
}

impl Instance {
    /// Rejects an unknown mode and the zero key halves that the verifier rejects.
    pub fn new(mode: u8, public_key: &[u8; PUBLIC_KEY_LEN], digest: &[u8; 32]) -> Result<Self> {
        if mode != OUTER_MODE_FAST && mode != OUTER_MODE_FALLBACK {
            return Err(Error::Shape);
        }
        let (p, master_root) = public_key.split_at(20);
        if p == [0; 20] || master_root == [0; 20] {
            return Err(Error::Witness);
        }
        let mut public = [Fp::ZERO; PUBLIC_INPUTS];
        let bytes = [p, master_root, digest.as_slice()].concat();
        for (word, chunk) in public.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = Fp::from(u32::from_le_bytes(*chunk));
        }
        public[PUB_MODE] = Fp::from(u32::from(mode));
        Ok(Self {
            mode,
            p: p.try_into().expect("20-byte seed"),
            master_root: master_root.try_into().expect("20-byte root"),
            digest: *digest,
            public,
        })
    }

    pub fn mode(&self) -> u8 {
        self.mode
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut key = [0; PUBLIC_KEY_LEN];
        key[..20].copy_from_slice(&self.p);
        key[20..].copy_from_slice(&self.master_root);
        key
    }

    pub fn public_words(&self) -> &[Fp; PUBLIC_INPUTS] {
        &self.public
    }
}

/// Committed fixed program of one path. Its key is never supplied by a proof.
pub struct Program<A: CalendarPath> {
    air: A,
    schedule: program::Schedule,
    cache: PreprocessedCommit<K384>,
}

impl<A: CalendarPath> Program<A> {
    pub fn new() -> Result<Self> {
        let schedule = program::Schedule::new(A::MODE == OUTER_MODE_FALLBACK, A::ROWS);
        debug_assert_eq!(schedule.ops.len(), A::SLOTS);
        let cache = PreprocessedCommit::new::<A>(A::ROWS, PARAMS, schedule.fixed())?;
        Ok(Self {
            air: A::default(),
            schedule,
            cache,
        })
    }

    /// Trusted verifier key: geometry, parameters and the fixed program commitment.
    pub fn key(&self) -> Key<K384> {
        self.cache.key()
    }

    /// Algebraic witness of an envelope of this path that the reference verifier accepts.
    pub fn trace(&self, instance: &Instance, signature: &[u8]) -> Result<Columns<Fp>> {
        if instance.mode != A::MODE {
            return Err(Error::Shape);
        }
        if signature.first() != Some(&A::MODE) {
            return Err(Error::Witness);
        }
        verify_envelope(&instance.public_key(), &instance.digest, signature)
            .map_err(|_| Error::Witness)?;
        self.schedule.trace(instance, signature)
    }

    pub fn prove(&self, instance: &Instance, signature: &[u8]) -> Result<CalendarShrincsProof> {
        let main = self.trace(instance, signature)?;
        stark_core::prove(&self.air, &self.cache, &instance.public, main)
    }

    /// The verifier receives no signature.
    pub fn verify(&self, instance: &Instance, proof: &CalendarShrincsProof) -> Result<()> {
        if instance.mode != A::MODE {
            return Err(Error::Shape);
        }
        stark_core::verify(&self.air, &self.key(), &instance.public, proof)
    }
}
