//! Two independent cubic arithmetic lanes. The accumulator is local to a lane.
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
    pub fn execute(self, a: Fp3, b: Fp3, acc: Fp3) -> Fp3 {
        let lift = Fp3::from_base;
        match self.op {
            Literal => lift(self.k),
            Add => a + b,
            Sub => a - b,
            Mul => a * b,
            Inv => a.inv().unwrap_or_default(),
            Scale => a.mul_base(self.k),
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
            Butterfly => a + b + (acc * (a - b)).mul_base(self.k),
            Mux => a + acc * (b - a),
            Word0 | Word1 | Word2 => lift(a.0[self.op as usize - Word0 as usize]),
        }
    }
    pub fn keep(self) -> bool {
        matches!(self.op, Butterfly | Mux)
    }
}

type Triple<F> = [F; 3];
fn mul<F: Field>([a, b, c]: Triple<F>, [x, y, z]: Triple<F>) -> Triple<F> {
    let t = b * z + c * y;
    [
        a * x + t + t,
        a * y + b * x + c * z + c * z,
        a * z + b * y + c * x,
    ]
}
fn add<F: Field>(a: Triple<F>, b: Triple<F>) -> Triple<F> {
    core::array::from_fn(|i| a[i] + b[i])
}
pub fn eval<F: Field>(row: &[F], next: &[F], flags: &[F], k: F, emit: &mut impl FnMut(F)) {
    let [a, b, c, acc]: [[F; 3]; 4] = row.as_chunks::<3>().0.try_into().unwrap();
    let s = |op: Op| flags[op as usize];
    let one = F::lift(Fp::ONE);
    let lift = |a| [a, F::default(), F::default()];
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
    for i in 0..3 {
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
            + lift(s(Word0) * a[0] + s(Word1) * a[1] + s(Word2) * a[2])[i];
        emit(
            (one - s(Inv) - s(Equal)) * c[i] - target
                + s(Inv) * (ac[i] - lift(one)[i])
                + s(Equal) * (a[i] - b[i]),
        );
        emit(next[i] - c[i] - keep * (acc[i] - c[i]));
    }
}
