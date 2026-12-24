// SPDX-License-Identifier: MIT
//! Register and data-flow constraints of the hash machine.
//!
//! `current` is the row before a slot and `next` is the first row of the slot. Selectors
//! are fixed columns of the current row. Different selector terms inside one constraint
//! never fire on the same row.
use crate::{
    ACT, CI, CI_BITS, DG, FORS_TREES, G, G_BITS, INV, LAST, LIMB_AT, LIMB_LEN, LIMBS, MAIN_COLS,
    PREG, PUB_DIGEST, PUB_MASTER, PUB_MODE, PUB_P, QUEUE, RREG, SH, SH_BITS, SHIFTED, TIPS, keccak,
    program::*,
};
use air::Field;
use calendar_shrincs_bench::{
    DISABLED_CALENDAR_ROOT,
    fallback::{CALENDAR_MSG_TAG, FRAME},
    tree::WOTS_DIGIT_SUM,
};
use pq_field::Fp;
use stark_core::Frame;

/// Boolean and hold checks of the slot registers, Boolean index bits, the chain-end flag
/// and the constant global registers.
const REGISTERS: usize = 2 * (DG - SH) + G_BITS + 1 + (SHIFTED - G);
const PADDING: usize = 136 - LENS[0];
const SEED: usize = 5;
const ADDRESS: usize = 7;
const STEP: usize = 2;
const CHAIN: usize = 13;
/// Digit queue, node queue and the two compressions reading the node queue.
const QUEUES: usize = QUEUE + 2 * QUEUE * LIMBS;
const LINKS: usize = 45;
const INDEX: usize = 30;
const BINDING: usize = 10 + 4 + 1;
pub(crate) const TOTAL: usize = keccak::CONSTRAINTS
    + REGISTERS
    + PADDING
    + SEED
    + ADDRESS
    + STEP
    + CHAIN
    + QUEUES
    + LINKS
    + INDEX
    + BINDING;
/// Position of the WOTS+C digit sum constraint.
#[cfg(test)]
pub(crate) const DIGIT_SUM: usize =
    keccak::CONSTRAINTS + REGISTERS + PADDING + SEED + ADDRESS + STEP + 1;
/// Position of the first public digest word.
#[cfg(test)]
pub(crate) const DIGEST_AT: usize = TOTAL - BINDING - INDEX - 8;
/// Position of the first output word. Output word `w` sits at `OUTPUT_AT + 2 * w` and the
/// calendar seed word `w` right after it.
#[cfg(test)]
pub(crate) const OUTPUT_AT: usize = TOTAL - BINDING;

const fn le_words<const N: usize>(bytes: &[u8]) -> [u64; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        let word = [
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ];
        out[i] = u32::from_le_bytes(word) as u64;
        i += 1;
    }
    out
}

pub(crate) const MASTER_TAG: &[u8; 20] = b"CALSHRINCS:MASTER:v1";
/// `FRAME || "CALSHR01"`, bytes 60..88 of the fallback message hash input.
pub(crate) const MESSAGE_TAG: [u8; 28] = {
    let mut out = [0; 28];
    let mut i = 0;
    while i < 28 {
        out[i] = if i < 20 {
            FRAME[i]
        } else {
            CALENDAR_MSG_TAG[i - 20]
        };
        i += 1;
    }
    out
};
const MASTER_WORDS: [u64; 5] = le_words(MASTER_TAG);
const MESSAGE_WORDS: [u64; 7] = le_words(&MESSAGE_TAG);
pub(crate) const DISABLED_WORDS: [u64; 5] = le_words(&DISABLED_CALENDAR_ROOT);

pub(crate) fn konst<F: Field>(v: u64) -> F {
    F::lift(Fp::from_canonical_checked(v).expect("canonical constant"))
}

pub(crate) fn xor<F: Field>(a: F, b: F) -> F {
    let ab = a * b;
    a + b - ab - ab
}

/// Little-endian value of at most 56 Boolean columns.
fn pack<F: Field>(bits: &[F]) -> F {
    bits.iter().rev().fold(F::default(), |v, &bit| v + v + bit)
}

pub(crate) fn evaluate<F: Field>(frame: &Frame<'_, F>, emit: &mut impl FnMut(F)) {
    evaluate_words(
        frame,
        &frame.current[MAIN_COLS..],
        |i| F::lift(frame.public[i]),
        emit,
    );
}

pub(crate) fn evaluate_words<F: Field>(
    frame: &Frame<'_, F>,
    fixed: &[F],
    public: impl Fn(usize) -> F,
    emit: &mut impl FnMut(F),
) {
    keccak::constraints(frame, fixed, &mut *emit);
    registers(frame, fixed[HOLD], &mut *emit);
    machine(frame, fixed, public, &mut *emit);
}

fn registers<F: Field>(f: &Frame<'_, F>, hold: F, emit: &mut impl FnMut(F)) {
    let (c, n) = (f.current, f.next);
    let one = konst::<F>(1);
    for &bit in c[SH..DG].iter().chain(&c[G..PREG]) {
        emit(bit * (bit - one));
    }
    // Set exactly when an active chain slot hashes step 14 or skips a digit of 15.
    emit(c[LAST] - c[ACT] * c[SH + 2] * c[SH + 3] * c[SH + 4]);
    for i in G..SHIFTED {
        emit(n[i] - c[i]);
    }
    for i in SH..DG {
        emit(hold * (n[i] - c[i]));
    }
}

fn machine<F: Field>(
    f: &Frame<'_, F>,
    fx: &[F],
    public: impl Fn(usize) -> F,
    emit: &mut impl FnMut(F),
) {
    let (c, n) = (f.current, f.next);
    let (zero, one, two) = (F::default(), konst::<F>(1), konst::<F>(2));

    // Absorbed rate block: the fresh state, or its XOR against the carried state.
    let mut blk = [zero; 1088];
    for (i, v) in blk.iter_mut().enumerate() {
        *v = n[i] + fx[CONT] * (c[i] - two * c[i] * n[i]);
    }
    let bytes = |at: usize, len: usize| pack(&blk[8 * at..8 * (at + len)]);
    let byte = |at: usize| bytes(at, 1);
    let word = |at: usize| bytes(at, 4);
    let be32 = |at: usize| (at..at + 4).fold(zero, |v, q| konst::<F>(256) * v + byte(q));
    // First 20 bytes of the previous sponge output as five little-endian words.
    let out: [F; 5] = std::array::from_fn(|w| pack(&c[32 * w..32 * w + 32]));
    let window = |from: usize, to: usize| pack(&c[G + from..G + to]);
    let p = [
        window(0, 5),
        window(5, 10),
        window(10, 15),
        window(15, 20),
        window(20, G_BITS),
    ];
    let dot = |at: usize| (0..5).fold(zero, |v, w| v + fx[at + w] * p[w]);

    // Keccak-256 padding of every final block.
    for q in LENS[0]..135 {
        let (mut after, mut exact) = (zero, zero);
        for (i, &len) in LENS.iter().enumerate() {
            if len < q {
                after = after + fx[LEN + i];
            }
            if len == q {
                exact = fx[LEN + i];
            }
        }
        let v = byte(q);
        emit(after * v + exact * (v - one));
    }
    let any = (0..LENS.len()).fold(zero, |v, i| v + fx[LEN + i]);
    emit(any * (byte(135) - konst(128)));

    // Public seed prefix.
    for w in 0..5 {
        emit(fx[PSEL] * (word(4 * w) - c[PREG + w]));
    }

    // Compressed address: layer, tree, type, leaf and two words.
    let hasp = fx[HASP];
    let slot = p[3] + konst::<F>(32) * p[4];
    emit(hasp * (byte(20) - fx[LAYERV]));
    emit(hasp * (be32(21) - fx[THC] - fx[THI] * slot));
    emit(hasp * (be32(25) - dot(TC)));
    emit(hasp * (byte(29) - fx[TYPV]));
    emit(hasp * (be32(30) - dot(LC)));
    emit(hasp * (be32(34) - fx[AV] - fx[ACI] * pack(&n[CI..CI + CI_BITS])));
    emit(hasp * (be32(38) - pack(&n[SH + 1..SH + SH_BITS])));

    // Step register: shift, or load from the index windows and the digit queue head.
    let (sh, next_sh) = (pack(&c[SH..SH + SH_BITS]), pack(&n[SH..SH + SH_BITS]));
    let head = n[DG] + n[DG];
    emit(fx[SHR] * (next_sh + next_sh + c[SH] - sh));
    emit(fx[SLD] * (next_sh - fx[SHB] - dot(SC) - fx[SHQ] * head));

    // WOTS+C chains. A slot continues its chain, or completes it and starts the next.
    let (act, last) = (c[ACT], c[LAST]);
    let running = act - last;
    let (cf, cprev, cnew) = (fx[CF], fx[CPREV], fx[CNEW]);
    let (ci, next_ci) = (pack(&c[CI..CI + CI_BITS]), pack(&n[CI..CI + CI_BITS]));
    let digits = (0..QUEUE).fold(zero, |v, k| v + n[DG + k]);
    emit(cf * next_ci);
    emit(cf * (digits - konst(u64::from(WOTS_DIGIT_SUM))));
    emit(cprev * (next_ci - ci - last));
    emit(cnew * n[ACT] * (one - act));
    emit(cnew * running * (one - n[ACT]));
    emit(cnew * running * (next_sh - sh - two));
    emit(cnew * last * (next_sh - head));
    for (w, &o) in out.iter().enumerate() {
        emit(cnew * running * (word(42 + 4 * w) - o));
    }
    emit(fx[CEND] * (ci + last - konst(QUEUE as u64)));

    // Digit queue: WOTS+C digits or FORS leaf indices, consumed from the head.
    let (keepd, keept, fend, fload) = (fx[KEEPD], fx[KEEPT], fx[FEND], fx[FLOAD]);
    for k in 0..QUEUE {
        let (cur, new) = (c[DG + k], n[DG + k]);
        let up = if k + 1 < QUEUE { c[DG + k + 1] } else { zero };
        let nibble = 8 * (k / 2) + if k.is_multiple_of(2) { 4 } else { 0 };
        let digit = pack(&c[nibble..nibble + 4]);
        let selected = if k < FORS_TREES {
            (10 * k..10 * k + 10).fold(zero, |v, i| v + v + c[8 * (i / 8) + 7 - i % 8])
        } else {
            zero
        };
        emit(
            keepd * (new - cur)
                + fend * (new - up)
                + cprev * (new - cur - last * (up - cur))
                + cf * (new - digit)
                + fload * (new - selected),
        );
    }

    // Node queue: chain tips or FORS roots enter at the last entry.
    for s in 0..QUEUE {
        for l in 0..LIMBS {
            let at = TIPS + LIMBS * s + l;
            let (cur, new) = (c[at], n[at]);
            if s + 1 < QUEUE {
                let up = c[at + LIMBS];
                emit(
                    keept * (new - cur)
                        + fend * (new - up)
                        + cprev * (new - cur - last * (up - cur)),
                );
            } else {
                let limb = pack(&c[8 * LIMB_AT[l]..8 * (LIMB_AT[l] + LIMB_LEN[l])]);
                // A digit of 15 leaves the signature value itself as the tip.
                let hashed = last * (one - c[SH + 1]);
                emit(
                    keept * (new - cur)
                        + fend * (new - limb)
                        + cprev * ((one - last) * (new - cur) + hashed * (new - limb)),
                );
            }
        }
    }

    // The compressions absorb `prefix || nodes`, with 40 tips or the last 17 entries.
    for s in 0..QUEUE {
        for l in 0..LIMBS {
            let node = n[TIPS + LIMBS * s + l];
            let at = 42 + 20 * s + LIMB_AT[l];
            let mut v = fx[PKB + at / 136] * (bytes(at % 136, LIMB_LEN[l]) - node);
            if s >= QUEUE - FORS_TREES {
                let at = at - 20 * (QUEUE - FORS_TREES);
                v = v + fx[FRB + at / 136] * (bytes(at % 136, LIMB_LEN[l]) - node);
            }
            emit(v);
        }
    }

    // Previous outputs, public digest and fixed tags inside the absorbed block.
    for (w, &o) in out.iter().enumerate() {
        let (left, right) = (word(42 + 4 * w), word(62 + 4 * w));
        emit(fx[LNK42] * (left - o));
        emit(fx[MRK] * (left + n[SH] * (right - left) - o));
        emit(fx[MST] * (word(4 * w) - konst(MASTER_WORDS[w])));
        emit(fx[ML20] * (word(20 + 4 * w) - o) + fx[ML40] * (word(40 + 4 * w) - o));
    }
    for w in 0..5 {
        let root = c[RREG + w];
        emit(fx[PKH] * (word(20 + 4 * w) - root) + fx[HMSG] * (word(40 + 4 * w) - root));
        emit(fx[HMSG] * (word(20 + 4 * w) - c[PREG + w]));
    }
    for (w, &tag) in MESSAGE_WORDS.iter().enumerate() {
        emit(fx[HMSG] * (word(60 + 4 * w) - konst(tag)));
    }
    for w in 0..8 {
        let digest = public(PUB_DIGEST + w);
        emit(fx[DIGA] * (word(42 + 4 * w) - digest) + fx[HMSG] * (word(88 + 4 * w) - digest));
    }

    // Message hash output: 20-bit hypertree index, with the profile bound on its top bits.
    for t in 0..20 {
        let bit = match t {
            0..5 => 208 + t,
            5..13 => 195 + t,
            _ => 179 + t,
        };
        emit(fload * (c[G + t] - c[bit]));
    }
    for bit in (184..192).chain([176, 199]) {
        emit(fload * c[bit]);
    }

    // Public outputs and seed.
    for (w, &o) in out.iter().enumerate() {
        emit(fx[OUTM] * (o - public(PUB_MASTER + w)) + fx[OUTR] * (o - c[RREG + w]));
        emit(fx[PBIND] * (c[PREG + w] - public(PUB_P + w)));
    }

    // A value is nonzero when some combination of its words equals one.
    let mut sums = [zero; 4];
    for (w, &o) in out.iter().enumerate() {
        let inverse = c[INV + w];
        let disabled = fx[ZD] * konst(DISABLED_WORDS[w]);
        sums[0] = sums[0] + inverse * (o - disabled);
        sums[1] = sums[1] + inverse * (pack(&c[160 + 32 * w..192 + 32 * w]) - disabled);
        sums[2] = sums[2] + inverse * c[PREG + w];
        sums[3] = sums[3] + inverse * c[RREG + w];
    }
    for (selector, sum) in [Z0, Z160, ZP, ZR].into_iter().zip(sums) {
        emit(fx[selector] * (sum - one));
    }

    emit(fx[MODE] - public(PUB_MODE));
}
