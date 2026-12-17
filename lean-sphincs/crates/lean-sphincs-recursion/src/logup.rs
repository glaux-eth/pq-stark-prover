use super::*;
use fp3_alu::Op;

/// The two bridge ports carry a pair of cubic words or scalar wires.
/// Each address has exactly one producer per slot.
pub fn bridge<S: Spec, F: Field>(c: &[F], n: &[F], s: &[F]) -> [[F; 3]; 2] {
    let mut v = core::array::from_fn(|j| {
        core::array::from_fn(|i| {
            let k = j * 3 + i;
            s[ABS] * c[130 + k] + s[ROOT] * (c[118 + k] + c[k])
        })
    });
    for i in 0..3 {
        v[0][i] = v[0][i] + s[CHALLENGE] * c[118 + i];
        v[1][i] = v[1][i] + s[LO] * c[139 + i] + s[HI] * c[142 + i] + s[SHORT] * c[170 + i];
    }
    // With no grinding the nonce is still absorbed, without a PoW link.
    let shift = if S::PARAMS.grinding == 0 {
        0
    } else {
        32 - S::PARAMS.grinding
    };
    let lift = |x| F::lift(fp(x));
    v[0][0] = v[0][0]
        + s[PATH] * c[136]
        + s[INDEX] * c[137]
        + s[POW] * c[118]
        + s[POW_END] * (c[137] + lift(1 << shift) * top(c));
    v[1][0] =
        v[1][0] + s[MAIN] * c[137] + s[POINT] * n[13] + s[NONCE] * lift(1 << (13 - shift)) * c[170];
    // Columns 170..173 have direct 13-bit lookups. A fourth limb
    // uses the spare inverse column on DRAW only. Copy that limb and
    // every partial limb scaled to 13 bits into the SHORT row.
    let mut j = 0;
    for (i, w) in draw_widths(S::BITS as u8).into_iter().enumerate() {
        if i == 3 && w != 0 {
            v[1][j] = v[1][j] + s[DRAW] * c[170 + i];
            j += 1;
        }
        if w != 0 && w < 13 {
            v[1][j] = v[1][j] + s[DRAW] * lift(1 << (13 - w)) * c[170 + i];
            j += 1;
        }
    }
    v[1][1] = v[1][1] + s[POW] * lift(4) * c[171];
    v[1][2] =
        v[1][2] + ((s[INDEX] + s[HIGH] + s[POW_END]) * lift(128) + s[POW] * lift(32)) * c[172];
    v
}
pub fn top<F: Field>(c: &[F]) -> F {
    c[170] + F::lift(fp(8192)) * c[171] + F::lift(fp(1 << 26)) * c[172]
}

fn terms<S: Spec, F: Field>(
    c: &[F],
    n: &[F],
    opcodes: &fp3_alu::Opcodes<F>,
    [gamma, beta]: [F; 2],
) -> ([(F, F); 8], [F; 4]) {
    let fixed = &c[MAIN_WIDTH..S::AUX_START];
    let k = |v| F::lift(fp(v));
    let one = k(1);
    let b2 = beta * beta;
    let b3 = b2 * beta;
    let b4 = b3 * beta;
    let common = gamma + beta * (one + k(1 << 16) * c[174]);
    let word = |addr: F, v: [F; 3], m: F| {
        (
            common + beta * k(1 << 32) * addr + b2 * v[0] + b3 * v[1] + b4 * v[2],
            m,
        )
    };
    let mut bus = [(F::default(), F::default()); 8];
    for (j, ops) in opcodes.iter().enumerate() {
        let base = 145 + 12 * j;
        let v = |i| c[base + i..base + i + 3].try_into().unwrap();
        let skip = ops[Op::Literal as usize];
        let unary = ops[Op::Inv as usize]
            + ops[Op::Scale as usize]
            + ops[Op::Word0 as usize]
            + ops[Op::Word1 as usize]
            + ops[Op::Word2 as usize];
        bus[j * 3] = word(fixed[OPERAND + 2 * j], v(0), skip - one);
        bus[j * 3 + 1] = word(fixed[OPERAND + 2 * j + 1], v(3), skip + unary - one);
        bus[j * 3 + 2] = word(
            fixed[RANGE] + fixed[RANGE] + k(1 + j as u64),
            v(6),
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
    ops: &fp3_alu::Opcodes<F>,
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
    emit(f.next[27] - c[S::AUX_START] - sum);
    emit(
        (f.next[28] - c[S::AUX_START + 5]) * t * a * b * d - c[169] * a * b * d
            + t * (a * b + b * d + a * d),
    );
}

pub fn auxiliary<const M: usize, const D: usize, S: Spec>(
    air: &Engine<M, D, S>,
    cols: &Columns<Fp>,
    challenges: [Fp3; 2],
) -> Result<Columns<Fp3>> {
    let n = M * S::PERIOD;
    if cols.len() != MAIN_WIDTH || cols.iter().any(|c| c.len() != n) {
        return Err(Error::Shape);
    }
    let mut aux = vec![vec![Fp3::ZERO; n]; 7];
    let mut public = Fp3::ZERO;
    let mut memory = Fp3::ZERO;
    let mut range = Fp3::ZERO;
    for r in 0..n {
        let mut storage = [Fp3::ZERO; MAIN_WIDTH + FIXED_WIDTH + 1];
        let c = &mut storage[..S::AUX_START];
        for (x, col) in c.iter_mut().zip(cols) {
            *x = Fp3::from_base(col[r]);
        }
        for (x, &v) in c[MAIN_WIDTH..].iter_mut().zip(&air.fixed[r % S::PERIOD]) {
            *x = Fp3::from_base(v);
        }
        let mut next = [Fp3::ZERO; 14];
        next[13] = Fp3::from_base(cols[138][(r + 1) % n]);
        let (bus, [t, a, b, d]) =
            terms::<S, _>(c, &next, &fp3_alu::decode(&c[MAIN_WIDTH..]), challenges);
        let inv = |v: Fp3| v.inv().ok_or(Error::Witness);
        aux[0][r] = memory;
        aux[5][r] = range;
        aux[6][r] = public;
        if air.steps[r % S::PERIOD].has(PUBLIC) {
            let count = if air.steps[r % S::PERIOD].has(PAD2) {
                2
            } else {
                6
            };
            for &word in &c[130..130 + count] {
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
