//! Quartic (`Fp4`) LogUp single-assignment memory bus and 13-bit range check.

use crate::{
    engine::{
        CONTROL, Engine, LINK_ADDR, LINK_COUNT, LITERAL, MAIN_WIDTH, OPCODE, OPERAND, RANGE,
        RANGE13, RESULT_COUNT, Spec,
    },
    fp,
    fp4_alu::{self, Op},
    schedule::{
        ABS, CHALLENGE, DRAW, HI, INDEX, LO, MAIN, PATH, POINT, PUBLIC3, PUBLIC6, REM, ROOT, SHORT,
    },
};
use air::Field;
use pq_field::{Fp, Fp4};
use stark_core::{Columns, Error, Frame, Result};

/// Two 4-limb bridge ports per row (`port(period, r, 0)` and `port(period, r, 1)`).
pub fn bridge<S: Spec, F: Field>(c: &[F], n: &[F], s: &[F]) -> [[F; 4]; 2] {
    let mut v: [[F; 4]; 2] = core::array::from_fn(|j| {
        core::array::from_fn(|i| {
            if i == 3 {
                return if j == 0 {
                    s[CHALLENGE] * c[121]
                } else {
                    F::default()
                };
            }
            let k = j * 3 + i;
            s[ABS] * c[130 + k] + s[ROOT] * (c[118 + k] + c[k])
        })
    });
    for i in 0..3 {
        v[0][i] = v[0][i] + s[CHALLENGE] * c[118 + i];
        v[1][i] = v[1][i] + s[LO] * c[139 + i] + s[HI] * c[142 + i] + s[SHORT] * c[170 + i];
    }
    let lift = |x| F::lift(fp(x));
    let rem_bits = 32 - S::BITS;
    let rem_lo_shift = 13usize.saturating_sub(rem_bits);
    let rem_hi_bits = rem_bits.saturating_sub(13);
    let rem_hi_shift = 13 - rem_hi_bits;
    v[0][0] = v[0][0] + s[PATH] * c[136] + s[INDEX] * c[137];
    v[1][0] =
        v[1][0] + s[MAIN] * c[137] + s[POINT] * n[13] + s[REM] * lift(1 << rem_lo_shift) * c[170];
    v[1][1] = v[1][1]
        + s[DRAW] * lift(1 << (26 - S::BITS)) * c[171]
        + if rem_hi_bits > 0 {
            s[REM] * lift(1 << rem_hi_shift) * c[171]
        } else {
            s[REM] * c[171]
        };
    v[1][2] = v[1][2] + s[INDEX] * lift(128) * c[172] + s[REM] * c[172];
    v
}

pub fn top<F: Field>(c: &[F]) -> F {
    c[170] + F::lift(fp(8192)) * c[171] + F::lift(fp(1 << 26)) * c[172]
}

fn terms<S: Spec, F: Field>(
    c: &[F],
    n: &[F],
    opcodes: &fp4_alu::Opcodes<F>,
    [gamma, beta]: [F; 2],
) -> ([(F, F); 8], [F; 4]) {
    let fixed = &c[MAIN_WIDTH..S::AUX_START];
    let k = |v| F::lift(fp(v));
    let one = k(1);
    let b2 = beta * beta;
    let b3 = b2 * beta;
    let b4 = b3 * beta;
    let b5 = b4 * beta;
    let common = gamma + beta * (one + k(1 << 16) * c[174]);
    let word = |addr: F, v: [F; 4], m: F| {
        (
            common + beta * k(1 << 32) * addr + b2 * v[0] + b3 * v[1] + b4 * v[2] + b5 * v[3],
            m,
        )
    };
    let mut bus = [(F::default(), F::default()); 8];
    for (j, ops) in opcodes.iter().enumerate() {
        let v = |reg| fp4_alu::register(c, j, reg);
        let skip = ops[Op::Literal as usize];
        let words = ops[Op::Word0 as usize] + ops[Op::Word1 as usize] + ops[Op::Word2 as usize];
        let unary =
            ops[Op::Inv as usize] + ops[Op::Scale as usize] + words - fixed[LITERAL + j] * words;
        bus[j * 3] = word(fixed[OPERAND + 2 * j], v(0), skip - one);
        bus[j * 3 + 1] = word(fixed[OPERAND + 2 * j + 1], v(1), skip + unary - one);
        bus[j * 3 + 2] = word(
            fixed[RANGE] + fixed[RANGE] + k(1 + j as u64),
            v(2),
            fixed[RESULT_COUNT + j],
        );
    }
    for (j, v) in bridge::<S, _>(c, n, &fixed[CONTROL..OPCODE])
        .into_iter()
        .enumerate()
    {
        bus[6 + j] = word(fixed[LINK_ADDR + j], v, fixed[LINK_COUNT + j]);
    }
    let d = |x| gamma + beta * (k(2) + x);
    (
        bus,
        [
            d(fixed[if S::PERIOD > 8192 { RANGE13 } else { RANGE }]),
            d(c[170]),
            d(c[171]),
            d(c[172]),
        ],
    )
}

pub fn eval<S: Spec, F: Field>(
    f: &Frame<'_, F>,
    ops: &fp4_alu::Opcodes<F>,
    emit: &mut impl FnMut(F),
) {
    let c = f.current;
    let (bus, [t, a, b, d]) = terms::<S, _>(c, f.next, ops, f.challenges);
    let mut sum = F::default();
    for (i, &[(x, u), (y, v)]) in bus.as_chunks::<2>().0.iter().enumerate() {
        let h = c[S::AUX_START + 1 + i];
        emit(h * x * y - u * y - v * x);
        sum = sum + h;
    }
    emit(f.next[29] - c[S::AUX_START] - sum);
    emit(
        (f.next[30] - c[S::AUX_START + 5]) * t * a * b * d - c[169] * a * b * d
            + t * (a * b + b * d + a * d),
    );
}

pub fn auxiliary<const M: usize, const D: usize, S: Spec>(
    air: &Engine<M, D, S>,
    cols: &Columns<Fp>,
    challenges: [Fp4; 2],
) -> Result<Columns<Fp4>> {
    let n = M * S::PERIOD;
    if cols.len() != MAIN_WIDTH || cols.iter().any(|c| c.len() != n) {
        return Err(Error::Shape);
    }
    let mut aux = vec![vec![Fp4::ZERO; n]; 7];
    let mut public = Fp4::ZERO;
    let mut memory = Fp4::ZERO;
    let mut range = Fp4::ZERO;
    for r in 0..n {
        let mut storage = [Fp4::ZERO; MAIN_WIDTH + crate::engine::FIXED_WIDTH + 1];
        let c = &mut storage[..S::AUX_START];
        for (x, col) in c.iter_mut().zip(cols) {
            *x = Fp4::from_base(col[r]);
        }
        for (x, &v) in c[MAIN_WIDTH..].iter_mut().zip(&air.fixed[r % S::PERIOD]) {
            *x = Fp4::from_base(v);
        }
        let mut next = [Fp4::ZERO; 14];
        next[13] = Fp4::from_base(cols[138][(r + 1) % n]);
        let (bus, [t, a, b, d]) =
            terms::<S, _>(c, &next, &fp4_alu::decode(&c[MAIN_WIDTH..]), challenges);
        let inv = |v: Fp4| v.inv().ok_or(Error::Witness);
        aux[0][r] = memory;
        aux[5][r] = range;
        aux[6][r] = public;
        let step = &air.steps[r % S::PERIOD];
        if step.has(PUBLIC6) {
            for &word in &c[130..136] {
                public = public * challenges[1] + word;
            }
        } else if step.has(PUBLIC3) {
            for &word in &c[130..133] {
                public = public * challenges[1] + word;
            }
        }
        for (i, &[(x, u), (y, v)]) in bus.as_chunks::<2>().0.iter().enumerate() {
            let h = (u * y + v * x) * inv(x * y)?;
            aux[1 + i][r] = h;
            memory += h;
        }
        range += (c[169] * a * b * d - t * (a * b + b * d + a * d)) * inv(t * a * b * d)?;
    }
    Ok(aux)
}
