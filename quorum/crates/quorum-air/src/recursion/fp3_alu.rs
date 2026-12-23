//! Two independent extension arithmetic lanes. The accumulator is local to a lane.
use super::*;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
#[repr(usize)]
pub enum Op {
    #[default]
    Literal,
    Add,
    Sub,
    Mul,
    Inv,
    Scale,
    Equal,
    Mac,
    Horner,
    Pack3,
    Pack2,
    Butterfly,
    Mux,
    Word0,
    Word1,
    Word2,
}
pub const BITS: usize = 4;
const OPS: usize = 1 << BITS;
pub type Opcodes<F> = [[F; OPS]; 2];

/// Split each partial indicator into the two possible values of the
/// next little-endian bit. Pack3 adds four more factors, for degree eight.
pub fn decode<F: Field>(fixed: &[F]) -> Opcodes<F> {
    core::array::from_fn(|lane| {
        let mut flags = [F::default(); OPS];
        flags[0] = F::lift(Fp::ONE);
        for bit in 0..BITS {
            let b = fixed[OPCODE + lane * BITS + bit];
            let stride = 1 << bit;
            for i in 0..stride {
                flags[i + stride] = flags[i] * b;
                flags[i] = flags[i] - flags[i + stride];
            }
        }
        flags
    })
}
use Op::*;
#[derive(Clone, Copy, Default)]
pub struct Inst {
    pub op: Op,
    pub a: usize,
    pub b: usize,
    pub k: Fp,
}
impl Inst {
    pub fn execute<E: ExtField>(self, a: E, b: E, acc: E) -> E {
        let lift = E::lift;
        match self.op {
            Literal => lift(self.k),
            Add => a + b,
            Sub => a - b,
            Mul => a * b,
            Inv => a.inv().unwrap_or_default(),
            Scale => a.scale(self.k),
            Equal => a,
            Mac => acc + a * b,
            Horner => acc * a + b,
            Pack3 | Pack2 => {
                let t = if self.op == Pack3 {
                    acc * b + lift(a.limbs()[2])
                } else {
                    acc
                };
                (t * b + lift(a.limbs()[1])) * b + lift(a.limbs()[0])
            }
            Butterfly => a + b + (acc * (a - b)).scale(self.k),
            Mux => a + acc * (b - a),
            Word0 | Word1 | Word2 => {
                let j = self.op as usize - Word0 as usize;
                if E::LIMBS == 4 && self.k == Fp::ONE {
                    E::from_fn(|i| {
                        if j + i < 3 {
                            a.limbs()[j + i]
                        } else {
                            b.limbs()[j + i - 3]
                        }
                    })
                } else {
                    lift(a.limbs()[j])
                }
            }
        }
    }
    pub fn keep(self) -> bool {
        matches!(self.op, Butterfly | Mux)
    }
}

// Keep the cubic column order. The extra columns store the high
// coefficients of a, b, result and accumulator for each lane.
pub fn register<F: Field, E: ExtField>(row: &[F], lane: usize, reg: usize) -> [F; 4] {
    let i = 145 + 12 * lane + 3 * reg;
    [
        row[i],
        row[i + 1],
        row[i + 2],
        if E::LIMBS == 4 {
            row[185 + 4 * lane + reg]
        } else {
            F::default()
        },
    ]
}

fn add<F: Field>(a: [F; 4], b: [F; 4]) -> [F; 4] {
    core::array::from_fn(|i| a[i] + b[i])
}
pub fn eval<F: Field, E: ExtField>(
    row: &[F],
    next: &[F],
    lane: usize,
    flags: &[F],
    k: F,
    emit: &mut impl FnMut(F),
) {
    let [a, b, c, acc] = core::array::from_fn(|i| register::<F, E>(row, lane, i));
    let mul = |a: [F; 4], b: [F; 4]| {
        if E::LIMBS == 3 {
            let [x, y, z, _] = b;
            let [a, b, c, _] = a;
            let t = b * z + c * y;
            return [
                a * x + t + t,
                a * y + b * x + c * z + c * z,
                a * z + b * y + c * x,
                F::default(),
            ];
        }
        let mut v = [F::default(); 4];
        let nonresidue = F::lift(W);
        for (i, &x) in a[..E::LIMBS].iter().enumerate() {
            for (j, &y) in b[..E::LIMBS].iter().enumerate() {
                let pos = (i + j) % E::LIMBS;
                let xy = x * y;
                v[pos] = v[pos]
                    + if i + j < E::LIMBS {
                        xy
                    } else {
                        xy * nonresidue
                    };
            }
        }
        v
    };
    let s = |op: Op| flags[op as usize];
    let one = F::lift(Fp::ONE);
    let lift = |a| [a, F::default(), F::default(), F::default()];
    let ab = mul(a, b);
    let ac = mul(a, c);
    let horner = add(mul(acc, a), b);
    let diff = core::array::from_fn(|i| a[i] - b[i]);
    let t = mul(acc, diff);
    // Three base-field leaf words at a time, coefficients in ascending order.
    let pack = |v| add(mul(add(mul(v, b), lift(a[1])), b), lift(a[0]));
    let p3 = pack(add(mul(acc, b), lift(a[2])));
    let p2 = pack(acc);
    let keep = s(Butterfly) + s(Mux);
    for i in 0..E::LIMBS {
        let shifted = if i == 3 {
            next[35 + lane]
        } else {
            next[20 + 3 * lane + i]
        };
        let target = s(Literal) * lift(k)[i]
            + s(Add) * (a[i] + b[i])
            + s(Sub) * diff[i]
            + s(Mul) * ab[i]
            + s(Scale) * a[i] * k
            + s(Mac) * (acc[i] + ab[i])
            + s(Horner) * horner[i]
            + s(Pack3) * p3[i]
            + s(Pack2) * p2[i]
            + s(Butterfly) * (a[i] + b[i] + k * t[i])
            + s(Mux) * (a[i] - t[i])
            + if E::LIMBS == 3 {
                lift(s(Word0) * a[0] + s(Word1) * a[1] + s(Word2) * a[2])[i]
            } else {
                [Word0, Word1, Word2]
                    .into_iter()
                    .enumerate()
                    .fold(F::default(), |v, (j, op)| {
                        let scalar = lift(a[j])[i];
                        let joined = if i + j < 3 { a[i + j] } else { b[i + j - 3] };
                        v + s(op) * (scalar + k * (joined - scalar))
                    })
            };
        emit(
            (one - s(Inv) - s(Equal)) * c[i] - target
                + s(Inv) * (ac[i] - lift(one)[i])
                + s(Equal) * (a[i] - b[i]),
        );
        emit(shifted - c[i] - keep * (acc[i] - c[i]));
    }
}
