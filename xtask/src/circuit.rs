//! Trace air::evaluate over register indices. Each instruction is a big-endian
//! u32 (opcode:2, lhs:15, rhs:15). Arithmetic appends a register, emit (3)
//! consumes the next alpha power without allocating a register.
use air::{CHUNKS, FIXED, Field, WIDTH};
use pq_field::Fp;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    ops::{Add, Mul, Sub},
};

const OOD: usize = 2 * WIDTH + CHUNKS + FIXED;
const LITERALS: usize = OOD + 9 + 12;
const TEMP: usize = 256;
#[derive(Default)]
struct Circuit {
    ops: Vec<u8>,
    arithmetic: BTreeMap<u32, Reg>,
    literals: Vec<u64>,
}
thread_local! {static CIRCUIT:RefCell<Circuit> = RefCell::default();}
#[derive(Clone, Copy)]
struct Reg(usize);
impl Reg {
    fn binary(self, op: u32, rhs: Self) -> Self {
        CIRCUIT.with_borrow_mut(|c| {
            assert!(self.0 < 32768 && rhs.0 < 32768);
            let word = (op << 30) | ((self.0 as u32) << 15) | rhs.0 as u32;
            let next = Reg(TEMP + c.arithmetic.len());
            *c.arithmetic.entry(word).or_insert_with(|| {
                c.ops.extend(word.to_be_bytes());
                next
            })
        })
    }
}
impl Add for Reg {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        self.binary(0, rhs)
    }
}
impl Sub for Reg {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        self.binary(1, rhs)
    }
}
impl Mul for Reg {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        self.binary(2, rhs)
    }
}
impl Default for Reg {
    fn default() -> Self {
        Self::lift(Fp::ZERO)
    }
}
impl Field for Reg {
    fn lift(x: Fp) -> Self {
        CIRCUIT.with_borrow_mut(|c| {
            let v = x.as_u64();
            let index = c.literals.iter().position(|&n| n == v).unwrap_or_else(|| {
                c.literals.push(v);
                c.literals.len() - 1
            });
            assert!(LITERALS + index < TEMP);
            Reg(LITERALS + index)
        })
    }
}

fn inputs<const N: usize>(base: usize) -> [Reg; N] {
    std::array::from_fn(|i| Reg(base + i))
}
pub fn compile() -> (usize, Vec<u8>, Vec<u8>) {
    air::evaluate(
        &inputs(0),
        &inputs(WIDTH),
        &inputs(OOD - FIXED),
        &inputs(OOD),
        &inputs(OOD + 9),
        |v| {
            CIRCUIT.with_borrow_mut(|c| c.ops.extend((0xc0000000 | v.0 as u32).to_be_bytes()));
        },
    );
    let c = CIRCUIT.take();
    assert_eq!(c.ops.len() / 4 - c.arithmetic.len(), 242);
    (
        TEMP + c.arithmetic.len(),
        c.literals.into_iter().flat_map(u64::to_be_bytes).collect(),
        c.ops,
    )
}

#[test]
fn emits_native_residuals_in_order() {
    use pq_field::Fp2;
    let (size, literals, code) = compile();
    let mut r = vec![Fp2::ZERO; size];
    for (i, v) in r[..LITERALS].iter_mut().enumerate() {
        *v = Fp2([Fp::from(i as u32 + 1), Fp::from(i as u32 + 9)]);
    }
    for (i, b) in literals.as_chunks::<8>().0.iter().enumerate() {
        r[LITERALS + i] = Fp2::lift(Fp::from_be_bytes_checked(*b).unwrap());
    }
    let mut expected = Vec::new();
    air::evaluate(
        r[..WIDTH].try_into().unwrap(),
        r[WIDTH..2 * WIDTH].try_into().unwrap(),
        r[OOD - FIXED..OOD].try_into().unwrap(),
        r[OOD..OOD + 9].try_into().unwrap(),
        r[OOD + 9..LITERALS].try_into().unwrap(),
        |v: Fp2| expected.push(v),
    );
    let mut actual = Vec::new();
    let mut dest = TEMP;
    for ins in code.as_chunks::<4>().0 {
        let w = u32::from_be_bytes(*ins) as usize;
        let a = r[(w >> 15) & 32767];
        let b = r[w & 32767];
        r[dest] = match w >> 30 {
            0 => a + b,
            1 => a - b,
            2 => a * b,
            _ => {
                actual.push(b);
                continue;
            }
        };
        dest += 1;
    }
    assert_eq!(dest, size);
    assert_eq!(expected, actual);
}
