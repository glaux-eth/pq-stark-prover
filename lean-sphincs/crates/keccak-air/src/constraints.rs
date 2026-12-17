//! Bit-sliced Keccak-f round identities and cyclic sponge transitions.
use crate::columns::*;
use air::Field;
use lean_sphincs_core::keccak::{RHO, pi};
use pq_field::Fp;
use stark_core::Frame;

fn xor<F: Field>(a: F, b: F) -> F {
    a + b - (a + a) * b
}

pub fn eval_constraints<F: Field>(frame: Frame<'_, F>, mut emit: impl FnMut(F)) {
    let (main, p) = frame.current.split_at(MAIN_COLS);
    let next = frame.next;
    // Carry the entire output within a permutation and across chained blocks.
    // The cyclic edge from padding to the first block always starts at zero.
    let last = p[IS_ROUND_23];
    let carry = p[ACTIVE] - last + next[NEXT_CHAINED];
    eval_round(main, p, next, carry, |check| match check {
        RoundCheck::Local(v) => emit(v),
        RoundCheck::Limb {
            limb,
            absorbed,
            output,
        } => {
            emit(absorbed - next[NEXT_FIRST] * next[NEXT_IO + limb]);
            emit(last * (output - p[IO + limb]) - p[FINAL] * F::lift(frame.public[limb]));
        }
    });
}

/// Local identities and packed limbs have different gates in a mixed trace.
pub enum RoundCheck<F> {
    Local(F),
    Limb { limb: usize, absorbed: F, output: F },
}

/// Both sponge AIRs share the same first 3,584 columns, round constants
/// and shifted input bits. The caller supplies the boundary conditions.
pub fn eval_round<F: Field>(
    main: &[F],
    p: &[F],
    next: &[F],
    carry: F,
    mut check: impl FnMut(RoundCheck<F>),
) {
    let mut emit = |v| check(RoundCheck::Local(v));
    let a = &main[INPUT..PARITY];
    let c = &main[PARITY..THETA_RHO_PI];
    let b = &main[THETA_RHO_PI..CHI_0];
    let one = F::lift(Fp::ONE);
    let two = one + one;
    for &bit in a {
        emit(bit * (bit - one));
    }

    // Five boolean summands have parity c iff c is a bit and sum-c is 0, 2 or 4.
    for x in 0..5 {
        for z in 0..64 {
            let bit = c[64 * x + z];
            emit(bit * (bit - one));
            let even = (0..5).fold(F::default(), |sum, y| sum + a[64 * (x + 5 * y) + z]) - bit;
            emit(even * (even - two) * (even - two - two));
            let d = xor(
                c[64 * ((x + 4) % 5) + z],
                c[64 * ((x + 1) % 5) + (z + 63) % 64],
            );
            for y in 0..5 {
                let lane = x + 5 * y;
                let dst = 64 * pi(x, y) + (z + RHO[lane] as usize) % 64;
                // The bijective wiring fixes each b to a boolean XOR.
                emit(b[dst] - xor(a[64 * lane + z], d));
            }
        }
    }

    for limb in 0..LIMBS {
        let lane = limb / 2;
        let row = lane / 5 * 5;
        let mut output = F::default();
        let mut absorbed = F::default();
        for j in (0..32).rev() {
            let z = (limb % 2) * 32 + j;
            let at = |i: usize| b[64 * i + z];
            let chi = xor(
                at(lane),
                (one - at(row + (lane + 1) % 5)) * at(row + (lane + 2) % 5),
            );
            let bit = if lane == 0 {
                let witness = main[CHI_0 + z];
                check(RoundCheck::Local(witness - chi));
                xor(witness, p[RC_BITS + z])
            } else {
                chi
            };
            // Both packs are injective on 32 bits. A full lane could wrap mod p.
            output = output + output + bit;
            absorbed = absorbed + absorbed + xor(next[64 * lane + z], carry * bit);
        }
        check(RoundCheck::Limb {
            limb,
            absorbed,
            output,
        });
    }
}
