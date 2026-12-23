use super::*;
use fp3_alu::Op;

/// The two bridge ports carry a pair of triples or scalar wires.
/// Each address has exactly one producer per slot.
pub fn bridge<S: ChildSpec<E>, E: ExtField, F: Field>(c: &[F], n: &[F], s: &[F]) -> [[F; 4]; 2] {
    let mut v = core::array::from_fn(|j| {
        core::array::from_fn(|i| {
            if i == 3 {
                return if E::LIMBS == 4 && j == 0 {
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
    let shift = 32 - S::PARAMS.grinding;
    let lift = |x| F::lift(fp(x));
    v[0][0] = v[0][0]
        + s[PATH] * c[136]
        + s[INDEX] * c[137]
        + s[POW] * c[118]
        + s[POW_END] * (c[137] + lift(1 << shift) * top(c));
    v[1][0] =
        v[1][0] + s[MAIN] * c[137] + s[POINT] * n[13] + s[NONCE] * lift(1 << (13 - shift)) * c[170];
    v[1][1] = v[1][1] + (s[DRAW] * lift(1 << (26 - S::BITS)) + s[POW] * lift(4)) * c[171];
    v[1][2] = v[1][2]
        + ((s[INDEX] + s[HIGH] + s[POW_END]) * lift(128)
            + s[DRAW] * lift(1 << (S::BITS - 19))
            + s[POW] * lift(32))
            * c[172];
    v
}
pub fn top<F: Field>(c: &[F]) -> F {
    c[170] + F::lift(fp(8192)) * c[171] + F::lift(fp(1 << 26)) * c[172]
}

fn terms<S: ChildSpec<E>, E: ExtField, F: Field>(
    c: &[F],
    n: &[F],
    opcodes: &fp3_alu::Opcodes<F>,
    [gamma, beta]: [F; 2],
) -> ([(F, F); 8], [F; 4]) {
    let fixed = &c[S::WIDTH..];
    let k = |v| F::lift(fp(v));
    let one = k(1);
    let b2 = beta * beta;
    let b3 = b2 * beta;
    let b4 = b3 * beta;
    let common = gamma + beta * (one + k(1 << 16) * c[174]);
    let word = |addr: F, v: [F; 4], m: F| {
        let d = common + beta * k(1 << 32) * addr + b2 * v[0] + b3 * v[1] + b4 * v[2];
        (
            if E::LIMBS == 4 {
                d + b4 * beta * v[3]
            } else {
                d
            },
            m,
        )
    };
    let mut bus = [(F::default(), F::default()); 8];
    for (j, ops) in opcodes.iter().enumerate() {
        let v = |i| fp3_alu::register::<F, E>(c, j, i);
        let skip = ops[Op::Literal as usize];
        let unary = ops[Op::Inv as usize]
            + ops[Op::Scale as usize]
            + ops[Op::Word0 as usize]
            + ops[Op::Word1 as usize]
            + ops[Op::Word2 as usize];
        let unary = if E::LIMBS == 4 {
            unary
                - fixed[LITERAL + j]
                    * (ops[Op::Word0 as usize] + ops[Op::Word1 as usize] + ops[Op::Word2 as usize])
        } else {
            unary
        };
        bus[j * 3] = word(fixed[OPERAND + 2 * j], v(0), skip - one);
        bus[j * 3 + 1] = word(fixed[OPERAND + 2 * j + 1], v(1), skip + unary - one);
        bus[j * 3 + 2] = word(
            fixed[RANGE] + fixed[RANGE] + k(1 + j as u64),
            v(2),
            fixed[RESULT_COUNT + j],
        );
    }
    for (j, v) in bridge::<S, E, _>(c, n, &fixed[CONTROL..OPCODE])
        .into_iter()
        .enumerate()
    {
        bus[6 + j] = word(fixed[LINK_ADDR + j], v, fixed[LINK_COUNT + j]);
    }
    let d = |x| gamma + beta * (k(2) + x);
    (
        bus,
        [
            d(fixed[if S::PERIOD == 8192 {
                RANGE
            } else if S::HORNER_PUBLIC {
                CONTROL + PAD5
            } else {
                RANGE13
            }]),
            d(c[170]),
            d(c[171]),
            d(c[172]),
        ],
    )
}
pub fn eval<S: ChildSpec<E>, E: ExtField, F: Field, const D: usize>(
    f: &Frame<'_, F>,
    ops: &fp3_alu::Opcodes<F>,
    emit: &mut impl FnMut(F),
) {
    let c = f.current;
    let aux_start = S::WIDTH + D;
    let (bus, [t, a, b, d]) = terms::<S, E, _>(c, f.next, ops, f.challenges);
    let mut sum = F::default();
    for (i, &[(x, u), (y, v)]) in bus.as_chunks::<2>().0.iter().enumerate() {
        let h = c[aux_start + 1 + i];
        emit(h * x * y - u * y - v * x);
        sum = sum + h;
    }
    emit(f.next[NEXT_AUX + 2 * (E::LIMBS - 3)] - c[aux_start] - sum);
    emit(
        (f.next[(NEXT_AUX + 2 * (E::LIMBS - 3)) + 1] - c[aux_start + 5]) * t * a * b * d
            - c[169] * a * b * d
            + t * (a * b + b * d + a * d),
    );
}

pub fn auxiliary<S: ChildSpec<E>, E: ExtField, const M: usize, const D: usize>(
    air: &Engine<S, M, D, E>,
    cols: &Columns<Fp>,
    public_eval: E,
    challenges: [E; 2],
) -> Result<Columns<E>> {
    let n = M * S::PERIOD;
    let aux_start = S::WIDTH + D;
    if cols.len() != S::WIDTH || cols.iter().any(|c| c.len() != n) {
        return Err(Error::Shape);
    }
    let mut aux = vec![vec![E::ZERO; n]; 7];
    let mut public_acc = E::ZERO;
    let mut memory = E::ZERO;
    let mut range = E::ZERO;
    for r in 0..n {
        let mut storage = [E::ZERO; AUX_START + 8];
        let c = &mut storage[..aux_start];
        for (x, col) in c.iter_mut().zip(cols) {
            *x = E::lift(col[r]);
        }
        for (x, &v) in c[S::WIDTH..].iter_mut().zip(&air.fixed[r % S::PERIOD]) {
            *x = E::lift(v);
        }
        let mut next = [E::ZERO; 14];
        next[13] = E::lift(cols[138][(r + 1) % n]);
        let (bus, [t, a, b, d]) =
            terms::<S, E, _>(c, &next, &fp3_alu::decode(&c[S::WIDTH..]), challenges);
        let inv = |v: E| v.inv().ok_or(Error::Witness);
        aux[0][r] = memory;
        aux[5][r] = range;
        aux[6][r] = public_acc;
        if c[S::WIDTH + outer(S::HORNER_PUBLIC)] == E::ONE {
            for &word in &c[130..136] {
                public_acc = public_acc * challenges[1] + word;
            }
        }
        if air.steps[r % S::PERIOD].has(END) {
            public_acc -= public_eval;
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
