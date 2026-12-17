use crate::{columns::*, fp, framing, logup, schedule::LAYER_SLOTS};
use air::Field;
use keccak_air::constraints::{RoundCheck, eval_round};
use lean_sphincs_core::{A, K, N, T, V, VERIFY_PERMUTATIONS};
use stark_core::Frame;

pub(crate) fn constant<F: Field>(n: usize) -> F {
    F::lift(fp(n))
}

pub(crate) fn pack_bits<F: Field>(bits: &[F]) -> F {
    bits.iter()
        .rev()
        .fold(F::default(), |acc, &b| acc + acc + b)
}

fn bytes<F: Field, const LEN: usize>(bits: &[F]) -> [F; LEN] {
    core::array::from_fn(|i| pack_bits(&bits[8 * i..8 * i + 8]))
}

pub(crate) fn layer<F: Field>(p: &[F]) -> F {
    p[LAYER + 1] + p[LAYER + 2] + p[LAYER + 2]
}

pub(crate) fn dispatch<F: Field>(c: &[F], p: &[F]) -> F {
    p[H_MSG]
        + p[FORS_LEAF]
        + p[FORS_PARENT]
        + p[FORS_ROOTS]
        + p[ENCODING]
        + p[CANDIDATE] * c[FIRE]
        + p[WOTS_PK]
        + p[HT_PARENT]
}

fn rounds<F: Field>(c: &[F], p: &[F], next: &[F], mut emit: impl FnMut(F)) {
    let carry = p[ACTIVE] - p[IS_ROUND_23] + next[NEXT_CHAINED];
    eval_round(c, p, next, carry, |check| match check {
        RoundCheck::Local(v) => emit(p[ACTIVE] * v),
        RoundCheck::Limb {
            limb,
            absorbed,
            output,
        } => {
            let block = if limb < RATE_WORDS {
                next[NEXT_FIRST] * next[NEXT_IO + limb]
            } else {
                F::default()
            };
            emit(next[NEXT_ACTIVE] * (absorbed - block));
            if limb < 8 {
                emit(p[CALL_END] * (c[IO + limb] - output));
            }
        }
    });
}

fn indices<F: Field>(c: &[F], p: &[F], next: &[F], transfer: F, mut emit: impl FnMut(F)) {
    let zero = F::default();
    let msg = p[H_MSG];
    let leaf = p[FORS_LEAF];
    // Load in MSB-first order. The remaining six bits of byte 21 are unused.
    for i in 0..K * A {
        let bit = c[DIGEST + 8 * (i / 8) + 7 - i % 8];
        let shifted = if i + A < K * A {
            c[FORS_BITS + i + A]
        } else {
            zero
        };
        emit(
            (msg + leaf + p[FORS_PARENT]) * next[FORS_BITS + i]
                - msg * bit
                - leaf * shifted
                - p[FORS_PARENT] * c[FORS_BITS + i],
        );
    }
    for i in 0..30 {
        let bit = if i < 5 {
            c[DIGEST + 26 * 8 + i]
        } else {
            c[DIGEST + 8 * (25 - (i - 5) / 8) + (i - 5) % 8]
        };
        // Only the two five-bit layer exits have a successor.
        let shift = p[LAYER_LAST] * (p[LAYER] + p[LAYER + 1]);
        let shifted = if i + 5 < 30 {
            c[POSITION + i + 5]
        } else {
            zero
        };
        emit(
            transfer * next[POSITION + i]
                - msg * bit
                - shift * shifted
                - (transfer - msg - shift) * c[POSITION + i],
        );
    }
    let ht_leaf = framing::leaf(c, p);
    let parent = p[FORS_PARENT] + p[HT_PARENT];
    let last = p[FORS_LAST] + p[LAYER_LAST];
    for i in 0..20 {
        let selected = if i < A {
            c[FORS_BITS + A - 1 - i]
        } else {
            zero
        };
        let shifted = if i + 1 < 20 { c[PATH + i + 1] } else { zero };
        emit(
            leaf * (next[PATH + i] - selected)
                + p[WOTS_PK] * (next[PATH + i] - ht_leaf[i])
                + (parent - last) * (next[PATH + i] - shifted),
        );
        if i + 1 < 20 {
            emit(last * shifted);
        }
    }
}

fn chains<F: Field>(c: &[F], p: &[F], next: &[F], mut emit: impl FnMut(F)) {
    let zero = F::default();
    let one = constant::<F>(1);
    let candidate = p[CANDIDATE];
    let mut sum = zero;
    for i in 0..V {
        let off = DIGEST + 8 * (i / 2) + 4 * (1 - i % 2);
        let digit = pack_bits(&c[off..off + 4]);
        sum = sum + digit;
        let shifted = if i + 1 < V { c[DIGITS + i + 1] } else { zero };
        emit(
            p[ENCODING] * (next[DIGITS + i] - digit)
                + candidate * (next[DIGITS + i] - c[DIGITS + i])
                + p[TIP] * (next[DIGITS + i] - shifted),
        );
    }
    emit(p[ENCODING] * (sum - constant(T)));
    // A skip after q reaches zero would leave a negative q at the tip.
    let a = c[FIRE];
    emit(p[START] * (c[Q] - c[DIGITS]));
    emit(candidate * a * (a - one));
    emit(candidate * a * c[Q]);
    emit(candidate * (next[Q] - c[Q] + one - a));
    emit(p[TIP] * c[Q]);
}

pub fn eval_constraints<F: Field>(frame: Frame<'_, F>, emit: impl FnMut(F)) {
    let words = core::array::from_fn(|i| F::lift(frame.public[i]));
    eval_symbolic(frame.current, frame.next, &words, frame.challenges, emit);
}

/// Evaluate the same constraints with public inputs supplied as recursion wires.
pub fn eval_symbolic<F: Field>(
    c: &[F],
    next: &[F],
    words: &[F; crate::PUBLIC_INPUTS_LEN],
    challenges: [F; 2],
    mut emit: impl FnMut(F),
) {
    let p = &c[MAIN_COLS..AUX];
    rounds(c, p, next, &mut emit);

    let one = constant::<F>(1);
    let semantic = p[H_MSG..=HT_PARENT]
        .iter()
        .copied()
        .fold(F::default(), |a, b| a + b);
    let final_row = p[LAYER_LAST] * p[LAYER + 2];
    let transfer = semantic - final_row;
    for &bit in &c[DIGEST..PUBLIC] {
        emit(semantic * bit * (bit - one));
    }
    for &bit in &c[PUBLIC..NODES] {
        emit(p[H_MSG] * bit * (bit - one));
    }
    let public = bytes::<_, 80>(&c[PUBLIC..]);
    let private = bytes::<_, N>(&c[PRIVATE..]);
    let digest = bytes::<_, N>(&c[DIGEST..]);
    for (input, words) in public
        .as_chunks::<40>()
        .0
        .iter()
        .zip(words.as_chunks::<7>().0.iter())
    {
        for (part, &word) in input.chunks(6).zip(words) {
            let limb = part
                .iter()
                .fold(F::default(), |acc, &b| acc * constant(256) + b);
            emit(p[H_MSG] * (limb - word));
        }
    }
    for i in 0..40 {
        emit(p[H_MSG] * (c[KEY + i] - public[i]));
        emit(transfer * (next[KEY + i] - c[KEY + i]));
    }
    let start = LAYER_SLOTS
        .iter()
        .enumerate()
        .fold(F::default(), |s, (l, &slot)| {
            s + p[LAYER + l] * constant(slot)
        });
    let advance = dispatch(c, p) + constant::<F>(2) * p[FORS_ROOTS] + constant::<F>(6) * p[WOTS_PK];
    emit(p[H_MSG] * c[CURSOR]);
    emit(p[ENCODING] * (c[CURSOR] - start));
    emit(final_row * (c[CURSOR] - constant(VERIFY_PERMUTATIONS - 1)));
    emit(transfer * (next[CURSOR] - c[CURSOR] - advance));

    indices(c, p, next, transfer, &mut emit);
    chains(c, p, next, &mut emit);
    let forward =
        p[FORS_LEAF] + p[FORS_PARENT] - p[FORS_LAST] + p[FORS_ROOTS] + p[WOTS_PK] + p[HT_PARENT]
            - final_row;
    for i in 0..N {
        let x = c[X + i];
        emit(p[START] * (x - private[i]));
        emit(p[CANDIDATE] * (next[X + i] - x - c[FIRE] * (digest[i] - x)));
        emit(forward * (next[X + i] - digest[i]));
        emit(final_row * (digest[i] - c[KEY + N + i]));
    }
    framing::eval(c, p, &private, &public, &mut emit);
    logup::eval(c, p, next[NEXT_ACC], challenges, emit);
}
