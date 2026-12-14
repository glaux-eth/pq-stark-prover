use super::*;

pub(super) fn external<F: Field>(s: [F; 8]) -> [F; 8] {
    let b: [F; 8] = core::array::from_fn(|i| {
        let j = i & 4;
        let next = s[j + (i + 1) % 4];
        s[j] + s[j + 1] + s[j + 2] + s[j + 3] + s[i] + next + next
    });
    core::array::from_fn(|i| b[i] + b[i] + b[i ^ 4])
}
fn seventh<F: Field>(x: F) -> F {
    let y = x * x;
    y * y * (y * x)
}
pub(super) fn rounds<F: Field>(s: [F; 8], rc: &[F; 9]) -> ([F; 8], [F; 8]) {
    let full = external(core::array::from_fn(|i| seventh(s[i] + rc[i])));
    let mut t = s;
    t[0] = seventh(t[0] + rc[8]);
    let sum = t.into_iter().fold(F::default(), |a, b| a + b);
    (
        full,
        core::array::from_fn(|i| sum + t[i] * F::lift(fp(DIAG[i]))),
    )
}

// Given bounded halves, P-1 has maximal high half and low half zero.
fn canonical<F: Field>(lo: F, hi: F, inv: F) -> F {
    lo * (F::lift(Fp::ONE) - (hi - F::lift(fp(0xffff_ffff))) * inv)
}

#[test]
fn canonical_boundary() {
    let max = fp(0xffff_ffff);
    for word in [
        0,
        1,
        pq_field::P - 2,
        pq_field::P - 1,
        pq_field::P,
        u64::MAX,
    ] {
        let lo = fp(word & 0xffff_ffff);
        let hi = fp(word >> 32);
        let inv = (hi - max).inv().unwrap_or(Fp::ZERO);
        assert_eq!(canonical(lo, hi, inv) == Fp::ZERO, word < pq_field::P);
    }
}

/// Emit constraints in protocol order. No control flow depends on field values.
pub fn evaluate<F: Field>(
    x: &Row<F>,
    n: &Row<F>,
    p: &Fixed<F>,
    rc: &[F; 9],
    public: &[F; 12],
    mut emit: impl FnMut(F),
) {
    let c = |v| F::lift(fp(v));
    let one = c(1);
    let two = c(2);
    let bit = |v: F| v * (v - one);
    let quad = |v: F| bit(v) * (v - two) * (v - c(3));
    let s = x[..8].try_into().unwrap();
    let init = external(s);
    let (full, partial) = rounds(s, rc);
    for i in 0..8 {
        emit((one - p[END]) * n[i] - p[INIT] * init[i] - p[RF] * full[i] - p[RP] * partial[i]);
        emit(p[PAD] * n[i]);
    }
    for i in 0..12 {
        emit(p[START] * (x[8 + i] - public[i]));
        emit((one - p[MSG]) * (x[8 + i] - n[8 + i]));
    }
    for i in 20..37 {
        emit((one - p[END]) * (x[i] - n[i]));
    }
    let hold = one - p[END] - p[DECODE] + p[MSG + 3];
    for i in 37..WIDTH {
        emit(hold * (x[i] - n[i]));
    }

    // r is private. All other H_msg inputs, including zero padding, are fixed.
    for i in 0..8 {
        if i >= 2 {
            emit(
                p[MSG]
                    * (n[i]
                        - match i {
                            2 | 3 => n[i + 6],
                            4 => c(7),
                            _ => F::default(),
                        }),
            );
        }
        let mut v = (p[MSG + 1] + p[MSG + 2] + p[MSG + 3]) * (n[i] - x[i]);
        if i < 4 {
            v = v - p[MSG + 1] * x[10 + i] - p[MSG + 2] * x[14 + i];
        }
        if i < 2 {
            v = v - p[MSG + 3] * x[18 + i];
        }
        emit(v);
    }

    // Decode little-endian pairs during the last message permutation.
    for &b in &n[37..45] {
        emit(p[DECODE] * bit(b));
    }
    let d: [F; 4] = core::array::from_fn(|i| n[37 + 2 * i] + two * n[38 + 2 * i]);
    let mut acc = |i: usize, v: F| emit(p[DECODE] * (n[i] - x[i]) + p[MSG + 3] * x[i] - v);
    for (i, &v) in d.iter().enumerate() {
        acc(45 + i, p[LOW] * v);
        acc(49 + i, p[HIGH] * v);
    }
    acc(53, p[W60] * d[0]);
    acc(54, p[W60] * d[1]);
    acc(55, p[W36] * d[2]);
    acc(56, p[TREE2] * d[2] + p[TREE3] * d[3]);
    acc(57, p[LEAF0] * n[43] + p[LEAF1] * n[44]);
    for i in 0..4 {
        emit(p[FIRST] * (x[i] - x[45 + i] - c(1 << 32) * x[49 + i]));
        emit(p[FIRST] * canonical(x[45 + i], x[49 + i], x[58 + i]));
    }
    // Index 13 occupies bits 36..47 of lane 2, i.e. rows 18..23.
    emit(p[ZERO_INDEX] * d[2]);

    let pop = p[POP] + p[POP + 1] + p[POP + 2];
    let path = p[FPATH] + p[AUTH];
    let fors = pop + p[FPATH] + p[FT];
    let w = p[BEGIN] + p[WORK];
    let same = fors - p[FIRST] + p[WM] - p[ASCEND] + w + p[AUTH];
    for i in 0..2 {
        emit(same * (n[20 + i] - x[20 + i]) + p[FIRST] * (n[20 + i] - x[56 + i]));
    }
    emit(p[ASCEND] * (x[20] - c(512) * n[20] - n[21]));
    emit(p[FINISH] * x[20]);
    for i in 0..3 {
        emit(
            fors * (x[24 + i] - n[24 + i]) + p[FIRST] * (x[53 + i] - x[24 + i])
                - p[POP + i] * (n[22] + c(4095) * n[24 + i]),
        );
        emit(p[LAST] * x[24 + i]);
    }
    // Exactly 12 or 9 boolean shifts, ending at zero, range-check the index.
    emit(path * bit(n[23]));
    emit(path * (x[22] - two * n[22] - n[23]) + p[CHECK] * (x[21] - x[22]));
    emit((p[SAVE] + p[FT] + p[ASCEND] + p[FINISH]) * x[22]);
    for i in 0..2 {
        emit(path * (n[4 + i] + n[23] * (n[6 + i] - n[4 + i]) - x[i]));
        emit(p[FINISH] * (x[i] - x[10 + i]));
        emit(pop * n[6 + i]);
        emit(p[WM] * (n[4 + i] - x[i]));
    }
    emit(p[WM] * n[7]);
    let key = n[21] * c(1 << 32);
    let simple = pop + path + p[WM];
    for i in 0..2 {
        emit(simple * (n[i] - n[8 + i]));
    }
    emit(simple * (n[3] - n[20]));
    emit(
        simple * n[2]
            - (p[ADDRESS] - w * p[ADDRESS])
            - (pop + p[FPATH] + p[WM]) * key
            - (pop + p[FPATH] + p[AUTH] * c(1 << 32)) * n[22],
    );

    // T_13. Buffer the first root and feed each pair in order.
    let capacity = |i: usize, tag: F| match i {
        4 | 5 => n[i + 4],
        6 => tag + key,
        7 => n[20],
        _ => F::default(),
    };
    for i in 0..8 {
        emit(
            fors * (n[29 + i] - x[29 + i])
                + p[FIRST] * (x[29 + i] - capacity(i, c(4 << 56)))
                + p[UPDATE] * (x[29 + i] - x[i]),
        );
        let rate = match i {
            0 | 1 => (p[FT] - p[LAST]) * x[27 + i] + p[LAST] * x[i],
            2 | 3 => (p[FT] - p[LAST]) * x[i - 2],
            _ => F::default(),
        };
        emit(p[FT] * (n[i] - x[29 + i]) - rate);
    }
    for i in 0..2 {
        emit(p[SAVE] * (n[27 + i] - x[i]) + p[FPATH] * (n[27 + i] - x[27 + i]));
    }

    // WOTS pair machine. Each of the 256 blocks is A, B or T.
    let [a, b, t] = [n[37], n[38], n[39]];
    for v in [a, b, t, n[47], n[48]] {
        emit(w * bit(v));
    }
    emit(w * (a + b + t - one));
    for &v in &n[40..46] {
        emit(w * quad(v));
    }
    let digits = |r: &Row<F>| [r[40] + c(4) * r[41], r[42] + c(4) * r[43]];
    let [da, db] = digits(n);
    let step = n[44] + c(4) * n[45];
    let old_step = x[44] + c(4) * x[45];
    let prev_a = p[WORK] * x[37];
    let prev_b = p[WORK] * x[38];
    let advance = p[WORK] * x[39];
    let start = p[BEGIN] + advance;
    emit(w * (a + b) * ((step - c(15)) * n[46] - one));
    emit(prev_b * a);
    emit(start * (one - a) * (da - c(15)));
    emit((start + prev_a) * t * (db - c(15)));
    emit(start * a * (step - da));
    emit((start + prev_a) * b * (step - db));
    for (prev, now) in [(prev_a, a), (prev_b, b)] {
        emit(prev * now * (step - old_step - one));
        emit(prev * (one - now) * (old_step - c(14)));
    }
    for i in 40..44 {
        emit((prev_a + prev_b) * (n[i] - x[i]));
    }
    let pos = |r: &Row<F>| r[47] + two * r[48];
    let rollover = x[47] * x[48];
    emit(w * pos(n) - p[WORK] * pos(x) - advance * (one - c(4) * rollover));
    emit(advance * rollover * x[52]);
    let group = |r: &Row<F>| r[50] + two * r[51] + c(3) * r[52];
    for i in 0..4 {
        let first = if i == 0 { one } else { F::default() };
        let shifted = if i == 0 { F::default() } else { x[48 + i] };
        emit(
            w * n[49 + i]
                - p[BEGIN] * first
                - p[WORK] * x[49 + i]
                - advance * rollover * (shifted - x[49 + i]),
        );
    }
    let chain = two * (pos(n) + c(4) * group(n)) + b;
    for i in 0..2 {
        emit(w * (a + b) * (n[i] - n[8 + i]));
        emit(w * (a + b) * n[i + 6]);
        emit((prev_a * a + prev_b * b) * (n[4 + i] - x[i]));
        emit(prev_a * (one - a) * (n[27 + i] - x[i]) + prev_b * (n[27 + i] - x[27 + i]));
        emit(w * t * (n[i] - n[29 + i] - n[27 + i]));
        emit(prev_b * t * (n[2 + i] - n[31 + i] - x[i]));
        emit(w * n[57 + i] - p[BEGIN] * x[i] - p[WORK] * x[57 + i]);
    }
    emit(w * (a + b) * (n[2] - p[ADDRESS] - key - c(65536) * chain - step));
    emit(w * (a + b) * (n[3] - n[20]));
    for i in 0..8 {
        emit(
            w * n[29 + i]
                - p[BEGIN] * capacity(i, c(1 << 56) + p[ADDRESS])
                - p[WORK] * x[29 + i]
                - advance * (x[i] - x[29 + i]),
        );
        if i >= 4 {
            emit(w * t * (n[i] - n[29 + i]));
        }
    }
    // Big-endian bytes accumulated into four 32-bit words. Update on T.
    for i in 0..4 {
        emit(
            w * n[53 + i]
                - p[WORK] * x[53 + i]
                - t * n[49 + i] * (p[WORK] * c(255) * x[53 + i] + w * (c(16) * da + db)),
        );
    }
    emit(w * n[59] - p[WORK] * x[59] - w * t * (da + db));
    emit(p[CHECK] * (x[39] - one));
    emit(p[CHECK] * (x[52] * rollover - one));
    emit(p[CHECK] * (x[59] - c(240)));
    for i in 0..2 {
        let (hi, lo) = (x[53 + 2 * i], x[54 + 2 * i]);
        emit(p[CHECK] * (x[57 + i] - hi * c(1 << 32) - lo));
        emit(p[CHECK] * canonical(lo, hi, x[60 + i]));
    }
}
