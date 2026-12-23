//! Slot-scoped recursion adapted from the pinned recursion crate.
use air::Field;
use pq_field::{Fp, Fp3, W};
use pq_hash::{Poseidon2W12, poseidon2_w12::Digest};
use stark_core::{Air, Columns, Error, ExtField, Frame, Params, Result, root};

mod engine;
mod fp3_alu;
mod logup;
pub(crate) mod p2w12_chip;
pub(crate) mod parent;
mod program;
mod schedule;
mod witness;

pub(crate) use engine::Engine;
pub(crate) use logup::auxiliary as parent_auxiliary;
pub(crate) use parent::evaluate_parent;
use program::Program;
use schedule::*;
pub(crate) use witness::ReplayError;

use crate::fold::{Carry, SlotValues};
use crate::l0::SlhProof;
use crate::l1a::{PERIOD, SLOT_COUNT};
use slh_air::SlhAir;

const BASE_MAIN: usize = 177;
const MAIN_WIDTH: usize = BASE_MAIN + 8;
const RESULT_COUNT: usize = 0;
const LINK_ADDR: usize = 2;
const LINK_COUNT: usize = 4;
const LITERAL: usize = 6;
const CONSTANT: usize = 8;
const OPERAND: usize = 9;
const RANGE: usize = 13;
const CONTROL: usize = 14;
const OPCODE: usize = CONTROL + CONTROLS;
const RANGE13: usize = OPCODE + 2 * fp3_alu::BITS;
const OUTER: usize = RANGE13 + 1;
const FOLD_IN: usize = OUTER + 1;
const IDX: usize = OUTER + 2;
const RANGE8: usize = OUTER + 3;
const HASH_INIT: usize = OUTER + 4;
const HASH_OUT: usize = OUTER + 5;
pub(crate) const FIXED_WIDTH: usize = HASH_OUT + 1;
const AUX_START: usize = MAIN_WIDTH + FIXED_WIDTH;
const NEXT_AUX: usize = 35;

const fn outer(parent: bool) -> usize {
    if parent { RANGE13 } else { OUTER }
}

pub(crate) fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}

pub(crate) trait ChildSpec<E: ExtField = Fp3>: Sync {
    type Child: Air<E>;
    const WIDTH: usize = MAIN_WIDTH + 8 * (E::LIMBS - 3);
    const BITS: usize = (Self::ROWS * Self::PARAMS.blowup).ilog2() as usize;
    const PARAMS: Params;
    const PERIOD: usize = PERIOD;
    const ROWS: usize = slh_air::SLH_L0_ROWS;
    const QUORUM_START: usize = crate::l1a::QUORUM_START;
    const OPENINGS: &'static [(usize, usize)] = &crate::l0::OPENINGS_SLH_L0;
    const HORNER_PUBLIC: bool = false;
    /// Bind one child directly to the statement without an aggregation tail.
    const SINGLE: bool = false;
    fn layer() -> quorum_zk::Layer {
        if Self::HORNER_PUBLIC {
            quorum_zk::Layer::L1a
        } else {
            quorum_zk::Layer::L0
        }
    }
    fn fixed_root() -> Digest;
    fn vk() -> Digest;
    fn eval<F: Field>(frame: Frame<'_, F>, public: &[F], emit: impl FnMut(F));
}

pub(crate) struct L1aChild;

impl ChildSpec for L1aChild {
    type Child = SlhAir;
    const PARAMS: Params = crate::l0::SLH_L0_PARAMS;
    fn fixed_root() -> Digest {
        slh_air::SLH_PREP_ROOT.map(fp)
    }
    fn vk() -> Digest {
        crate::l0::vk_digest_slh_l0()
    }

    fn eval<F: Field>(frame: Frame<'_, F>, public: &[F], emit: impl FnMut(F)) {
        slh_air::constraints::eval_symbolic(
            frame.current,
            frame.next,
            public.try_into().unwrap(),
            frame.challenges,
            emit,
        );
    }
}

#[cfg(test)]
mod parent_tests;
#[cfg(test)]
mod tests;
