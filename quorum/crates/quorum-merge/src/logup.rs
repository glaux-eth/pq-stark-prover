use super::*;
use alu::Op;

/// The two bridge ports carry a pair of triples or scalar wires.
/// Each address has exactly one producer per slot.
pub fn bridge<E: ExtField, F: Field>(c: &[F], n: &[F], s: &[F]) -> [[F; 4]; 2] {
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
        v[1][i] = v[1][i] + s[LO] * c[139 + i] + s[HI] * c[142 + i];
    }
    v[0][0] = v[0][0] + s[PATH] * c[136] + s[INDEX] * c[137];
    v[1][0] = v[1][0] + s[MAIN] * c[137] + s[POINT] * n[13];
    v
}

fn terms<E: ExtField, F: Field>(
    c: &[F],
    n: &[F],
    opcodes: &alu::Opcodes<F>,
    [gamma, beta]: [F; 2],
) -> [(F, F); 8] {
    let fixed = &c[MAIN_WIDTH..];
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
        let v = |i| alu::register::<F, E>(c, j, i);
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
    for (j, v) in bridge::<E, _>(c, n, &fixed[CONTROL..OPCODE])
        .into_iter()
        .enumerate()
    {
        bus[6 + j] = word(fixed[LINK_ADDR + j], v, fixed[LINK_COUNT + j]);
    }
    bus
}

pub fn eval<E: ExtField, F: Field>(
    f: &Frame<'_, F>,
    ops: &alu::Opcodes<F>,
    emit: &mut impl FnMut(F),
) {
    let c = f.current;
    let bus = terms::<E, _>(c, f.next, ops, f.challenges);
    let mut sum = F::default();
    for (i, &[(x, u), (y, v)]) in bus.as_chunks::<2>().0.iter().enumerate() {
        let h = c[AUX_START + 1 + i];
        emit(h * x * y - u * y - v * x);
        sum = sum + h;
    }
    emit(f.next[NEXT_AUX] - c[AUX_START] - sum);
}

pub fn auxiliary<E: ExtField>(
    air: &Merge4Air<E>,
    cols: &Columns<Fp>,
    challenges: [E; 2],
) -> Result<Columns<E>> {
    let n = air.slots * air.steps.len();
    let mut aux = vec![vec![E::ZERO; n]; 5];
    let mut memory = E::ZERO;

    for r in 0..n {
        let mut storage = [E::ZERO; AUX_START];
        let c = &mut storage[..AUX_START];
        for (x, col) in c.iter_mut().zip(cols) {
            *x = E::lift(col[r]);
        }
        for (x, &v) in c[MAIN_WIDTH..]
            .iter_mut()
            .zip(&air.fixed[r % air.steps.len()])
        {
            *x = E::lift(v);
        }
        let mut next = [E::ZERO; 14];
        next[13] = E::lift(cols[138][(r + 1) % n]);
        let bus = terms::<E, _>(c, &next, &alu::decode(&c[MAIN_WIDTH..]), challenges);
        let inv = |v: E| v.inv().ok_or(Error::Witness);
        aux[0][r] = memory;
        for (i, &[(x, u), (y, v)]) in bus.as_chunks::<2>().0.iter().enumerate() {
            let h = (u * y + v * x) * inv(x * y)?;
            aux[1 + i][r] = h;
            memory += h;
        }
    }
    Ok(aux)
}
