//! SHA-256 compression, chaining, protocol and lookup identities.
use crate::{columns::*, logup, serial};
use air::Field;
use slh_dsa::sha256::IV;
use stark_core::Frame;

fn k<F: Field>(n: u64) -> F {
    F::lift(pq_field::Fp::from_canonical_checked(n).unwrap())
}
fn word<F: Field>(lo: F, hi: F) -> F {
    lo + k::<F>(65536) * hi
}
fn dense<F: Field>(v: &[F], widths: &[usize]) -> F {
    let mut shift = 0;
    let mut sum = F::default();
    for (&x, &w) in v.iter().zip(widths) {
        sum = sum + x * k::<F>(1 << shift);
        shift += w
    }
    sum
}
const BIG0: [usize; 3] = [2, 13, 22];
const BIG1: [usize; 3] = [6, 11, 25];
const SMALL0: [usize; 3] = [7, 18, 3];
const SMALL1: [usize; 3] = [17, 19, 10];

// No rotated chunk may cross a half-word. Checking the wrap at bit 32
// also ensures the logical right shifts discard only whole chunks.
const _: () = {
    const fn check(widths: &[usize], amounts: &[usize]) {
        let mut pos = 0;
        let mut i = 0;
        while i < widths.len() {
            let mut j = 0;
            while j < amounts.len() {
                assert!((pos + 32 - amounts[j]) % 16 + widths[i] <= 16);
                j += 1;
            }
            pos += widths[i];
            i += 1;
        }
        assert!(pos == 32);
    }
    check(&A_WIDTH, &[0]); // Maj and state shifts
    check(&E_WIDTH, &[0]); // Ch and state shifts
    check(&A_WIDTH, &BIG0);
    check(&E_WIDTH, &BIG1);
    check(&U_WIDTH, &SMALL0);
    check(&V_WIDTH, &SMALL1);
};

fn rotate<F: Field>(v: &[F], widths: &[usize], amount: usize, shift: bool) -> [F; 2] {
    let mut pos = 0;
    let mut out = [F::default(); 2];
    for (&x, &w) in v.iter().zip(widths) {
        if !shift || pos >= amount {
            let bit = (pos + 32 - amount) % 32;
            out[bit / 16] = out[bit / 16] + x * k::<F>(1 << (2 * (bit % 16)));
        }
        pos += w;
    }
    out
}
fn compression<F: Field>(c: &[F], p: &[F], n: &[F], mut emit: impl FnMut(F)) {
    let one = k::<F>(1);
    let two = k::<F>(2);
    let radix = k::<F>(1 << 32);
    let last = p[P_R63];
    let hold = one - last;
    let expand = p[P_R16_63];
    let read = |i: usize| word(c[i], c[i + 1]);
    let halves = |i: usize, widths: &[usize]| {
        [
            dense(&c[i..], &widths[..4]),
            dense(&c[i + 4..], &widths[..4]),
        ]
    };
    let [al, ah] = halves(A_CHUNK, &A_WIDTH);
    let [el, eh] = halves(E_CHUNK, &E_WIDTH);
    let a = word(al, ah);
    let e = word(el, eh);
    let sa = rotate(&c[SA..], &A_WIDTH, 0, false);
    let se = rotate(&c[SE..], &E_WIDTH, 0, false);
    let decode = |i: usize, j: usize| c[i + 4 + j] + two * c[i + 6 + j];
    for (src, widths, rot, dest) in [(SA, A_WIDTH, BIG0, SIG0), (SE, E_WIDTH, BIG1, SIG1)] {
        let [x, y, z] = rot.map(|r| rotate(&c[src..], &widths, r, false));
        for j in 0..2 {
            emit(x[j] + y[j] + z[j] - decode(dest, j))
        }
    }
    for j in 0..2 {
        emit(sa[j] + c[B + 2 + j] + c[C + 2 + j] - decode(MAJ, j));
        emit(se[j] + c[F_WORD + 2 + j] - decode(EF, j));
        emit(k::<F>(0x55555555) - se[j] + c[G + 2 + j] - decode(NEG, j));
    }
    for (src, widths, idx, rot, dest) in [(U, U_WIDTH, 1, SMALL0, S0), (V, V_WIDTH, 14, SMALL1, S1)]
    {
        emit(expand * (c[WIN + idx] - dense(&c[src..], &widths)));
        let [x, y, z] = core::array::from_fn(|i| rotate(&c[src + 7..], &widths, rot[i], i == 2));
        for j in 0..2 {
            emit(expand * (x[j] + y[j] + z[j] - decode(dest, j)))
        }
    }
    for (&x, copy) in c[U..INIT].iter().zip(logup::copies(c, p)) {
        emit((one - expand) * x - copy)
    }
    let w = read(W_LO);
    emit(expand * (read(S1) + c[WIN + 9] + read(S0) + c[WIN] - w - radix * c[CARRY_W]));
    let t1 = read(H) + read(SIG1) + read(EF + 2) + read(NEG + 2) + p[P_K] + w;
    let post_a = t1 + read(SIG0) + read(MAJ + 2) - radix * c[CARRY_A];
    let post_e = read(D) + t1 - radix * c[CARRY_E];
    emit(hold * (post_a - dense(n, &A_WIDTH)));
    emit(hold * (post_e - dense(&n[8..], &E_WIDTH)));
    let shifted = [
        al,
        ah,
        sa[0],
        sa[1],
        c[B],
        c[B + 1],
        c[B + 2],
        c[B + 3],
        c[C],
        c[C + 1],
        el,
        eh,
        se[0],
        se[1],
        c[F_WORD],
        c[F_WORD + 1],
        c[F_WORD + 2],
        c[F_WORD + 3],
        c[G],
        c[G + 1],
    ];
    for (x, &y) in shifted.into_iter().zip(&n[16..]) {
        emit(hold * (x - y))
    }
    for i in 0..16 {
        emit(hold * (n[36 + i] - if i == 15 { w } else { c[WIN + i + 1] }));
        emit(p[P_R0] * c[WIN + i])
    }
    for i in 0..24 {
        emit(hold * (n[52 + i] - c[INIT + i]))
    }
    for &x in &c[DM..MID] {
        emit(hold * x);
        emit(x * (one - x))
    }
    let state = [
        a,
        read(B),
        read(C),
        read(D),
        e,
        read(F_WORD),
        read(G),
        read(H),
    ];
    for i in 0..8 {
        let init = c[INIT + i];
        let prev = word(c[PREV_LO + i], c[PREV_HI + i]);
        emit(p[P_R0] * (init - state[i]));
        emit(
            p[P_INIT_IV] * (init - k::<F>(IV[i] as u64))
                + p[P_INIT_MID] * (init - c[MID + i])
                + p[P_INIT_CHAIN] * (init - prev),
        );
        let post = match i {
            0 => post_a,
            4 => post_e,
            _ => state[i - 1] - radix * c[DM + i - 1 - i / 4],
        };
        emit(last * (init + post - word(n[60 + i], n[68 + i])));
        emit(n[76 + i] - c[MID + i]);
        emit(p[P_LATCH_MID] * (c[MID + i] - prev))
    }
}

pub fn eval_constraints<F: Field>(frame: Frame<'_, F>, emit: impl FnMut(F)) {
    let public = core::array::from_fn(|i| F::lift(frame.public[i]));
    eval_symbolic(frame.current, frame.next, &public, frame.challenges, emit)
}

/// The recursive verifier supplies public words as wires in the same field as the openings.
pub fn eval_symbolic<F: Field>(
    current: &[F],
    next: &[F],
    public: &[F; 12],
    challenges: [F; 2],
    mut emit: impl FnMut(F),
) {
    let c = current;
    let p = &c[MAIN_COLS..AUX];
    let n = next;
    compression(c, p, n, &mut emit);
    let one = k::<F>(1);
    let lo = c[W_LO];
    let hi = c[W_HI];
    let sel = |offset: usize, idx: usize, len: usize| {
        (0..len).fold(F::default(), |v, i| v + p[P_IDX8 + idx + i] * c[offset + i])
    };
    let sh = sel(PREV_HI, 0, 8);
    let sl = sel(PREV_LO, 0, 8);
    let odd = sel(PREV_LO, 0, 4);
    let even = sel(PREV_HI, 4, 4);
    let active = c[ACTIVE];
    let start = c[START];
    let step = c[STEP];
    let chain = c[CHAIN];
    let bit = c[DIR];
    let idx = c[TREE_IDX];
    let a = p[P_CONST_A];
    for (flag, value) in [
        (P_WHI_CONST, a),
        (P_WHI_MEM0, c[MEM0]),
        (P_WHI_ADRS_W2, k::<F>(256) * c[MEM0] + a),
        (P_WHI_SLOT_LEAF, c[LEAF]),
        (P_WHI_WOTS_CHAIN, active * chain),
        (P_WHI_TREE_IDX, idx),
        (P_WHI_WOTS_STEP, active * step),
        (P_PREV_TO_W, sh),
    ] {
        emit(p[flag] * (hi - value))
    }
    for (flag, value) in [
        (P_WLO_CONST, p[P_CONST_B]),
        (P_WLO_MEM1, c[MEM1]),
        (P_PREV_TO_W, sl),
    ] {
        emit(p[flag] * (lo - value))
    }
    for (j, w, prev, selected) in [(0, hi, odd, sh), (1, lo, even, sl)] {
        emit(p[P_AUTH_LEFT_HI + j] * (one - bit) * (w - prev));
        emit(p[P_AUTH_RIGHT_HI + j] * bit * (w - prev));
        emit(p[P_WOTS_IN_HI + j] * active * (one - start) * (w - prev));
        emit(p[P_WOTS_IN_HI + j] * (c[MEM0 + j] - c[ZERO_STEP] * w));
        emit(p[P_WOTS_EMIT_PREV] * (c[MEM0 + j] - c[EMIT_TIP] * selected))
    }
    for i in 0..12 {
        emit((one - p[P_R63]) * (n[84 + i] - c[LEAF + i]))
    }
    for i in [DIR, ACTIVE, START, ZERO_STEP, STEP14, END] {
        emit(c[i] * (one - c[i]))
    }
    emit(p[P_LATCH_LEAF] * (c[LEAF] - c[MEM1]));
    emit(p[P_CLEAR_LEAF] * c[LEAF]);
    emit(p[P_FORS_LEAF_IDX] * (idx - a - c[MEM0]));
    emit(p[P_FORS_LEAF_IDX] * bit);
    emit(p[P_XMSS_LEAF_BIND] * (c[MEM1] - idx - idx - bit));
    emit(p[P_TREE_STEP] * (idx - n[85] - n[85] - n[86]));
    emit(p[P_TREE_TOP] * (idx - a));
    emit(p[P_CLEAR_TREE] * idx);
    emit(p[P_CLEAR_TREE] * bit);
    emit((one - p[P_IS_WOTS_POOL]) * active);
    for &x in &c[START..END] {
        emit((one - active) * x)
    }
    emit(c[END] - c[ZERO_STEP] - c[STEP14]);
    for (flag, inv, value) in [(ZERO_STEP, INV15, 15), (STEP14, INV14, 14)] {
        let diff = step - k::<F>(value);
        let gate = p[P_R0] * active * (one - c[flag]);
        emit(c[flag] * diff);
        emit(gate * (diff * c[inv] - one));
        emit((one - gate) * c[inv])
    }
    let more = active * (one - c[END]);
    emit(p[P_WOTS_POOL_FIRST] * (active - start));
    emit(p[P_WOTS_POOL_LAST] * more);
    emit(p[P_WOTS_POOL_STEP] * (n[87] - n[88] - more));
    emit(p[P_WOTS_POOL_STEP] * more * (n[89] - chain));
    emit(p[P_WOTS_POOL_STEP] * more * (n[90] - step - one));
    emit(p[P_R63] * (n[94] - active * c[STEP14]));
    emit(p[P_R63] * (n[95] - active * c[STEP14] * chain));
    serial::eval(c, p, n, public, sh, sl, &mut emit);
    logup::eval(c, p, n[98], challenges, emit)
}
