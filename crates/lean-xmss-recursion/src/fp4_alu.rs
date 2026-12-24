//! Two independent quartic (`Fp4`, `w^4 = 7`) arithmetic lanes per recursive row.

use crate::engine::OPCODE;
use air::Field;
use pq_field::{Fp, Fp4, W};
use stark_core::Scalar;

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

/// Degree-4 indicator decoder from the 4 opcode bits of each lane.
/// Combined with `Pack3` (`acc * b^3`), maximum row degree is `4 + 4 = 8`.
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

#[derive(Clone, Copy, Debug, Default)]
pub struct Inst {
    pub op: Op,
    pub a: usize,
    pub b: usize,
    pub k: Fp,
}

impl Inst {
    pub fn execute(self, a: Fp4, b: Fp4, acc: Fp4) -> Fp4 {
        let lift = Fp4::from_base;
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
                    acc * b + lift(a.0[2])
                } else {
                    acc
                };
                (t * b + lift(a.0[1])) * b + lift(a.0[0])
            }
            Butterfly => a + b + (acc * (a - b)).scale(self.k),
            Mux => a + acc * (b - a),
            Word0 | Word1 | Word2 => {
                let j = self.op as usize - Word0 as usize;
                if self.k == Fp::ONE {
                    Fp4(core::array::from_fn(|i| {
                        if j + i < 3 {
                            a.0[j + i]
                        } else {
                            b.0[j + i - 3]
                        }
                    }))
                } else {
                    lift(a.0[j])
                }
            }
        }
    }

    pub fn keep(self) -> bool {
        matches!(self.op, Butterfly | Mux)
    }
}

/// Low three limbs of `[a, b, c, acc]` sit at `145 + 12*lane + 3*reg`;
/// the fourth (`w^3`) limb sits at `177 + 4*lane + reg`.
pub fn register<F: Field>(row: &[F], lane: usize, reg: usize) -> [F; 4] {
    let i = 145 + 12 * lane + 3 * reg;
    [row[i], row[i + 1], row[i + 2], row[177 + 4 * lane + reg]]
}

fn add<F: Field>(a: [F; 4], b: [F; 4]) -> [F; 4] {
    core::array::from_fn(|i| a[i] + b[i])
}

fn mul<F: Field>(a: [F; 4], b: [F; 4]) -> [F; 4] {
    let mut v = [F::default(); 4];
    let nonresidue = F::lift(W);
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            let pos = (i + j) % 4;
            let xy = x * y;
            v[pos] = v[pos] + if i + j < 4 { xy } else { xy * nonresidue };
        }
    }
    v
}

pub fn eval<F: Field>(
    row: &[F],
    next: &[F],
    lane: usize,
    flags: &[F],
    k: F,
    emit: &mut impl FnMut(F),
) {
    let [a, b, c, acc] = core::array::from_fn(|i| register(row, lane, i));
    let s = |op: Op| flags[op as usize];
    let one = F::lift(Fp::ONE);
    let lift = |x| [x, F::default(), F::default(), F::default()];
    let ab = mul(a, b);
    let ac = mul(a, c);
    let horner = add(mul(acc, a), b);
    let diff: [F; 4] = core::array::from_fn(|i| a[i] - b[i]);
    let t = mul(acc, diff);
    let pack = |v| add(mul(add(mul(v, b), lift(a[1])), b), lift(a[0]));
    let p3 = pack(add(mul(acc, b), lift(a[2])));
    let p2 = pack(acc);
    let keep = s(Butterfly) + s(Mux);
    for i in 0..4 {
        let shifted = if i == 3 {
            next[27 + lane]
        } else {
            next[20 + 3 * lane + i]
        };
        let words =
            [Word0, Word1, Word2]
                .into_iter()
                .enumerate()
                .fold(F::default(), |v, (j, op)| {
                    let scalar = lift(a[j])[i];
                    let joined = if i + j < 3 { a[i + j] } else { b[i + j - 3] };
                    v + s(op) * (scalar + k * (joined - scalar))
                });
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
            + words;
        emit(
            (one - s(Inv) - s(Equal)) * c[i] - target
                + s(Inv) * (ac[i] - lift(one)[i])
                + s(Equal) * (a[i] - b[i]),
        );
        emit(shifted - c[i] - keep * (acc[i] - c[i]));
    }
}
