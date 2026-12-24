//! Emit the straight-line cubic register evaluator `MlDsa65L2AirEval.sol` from `SingleSlot`.

#![forbid(unsafe_code)]

use air::Field;
use ml_dsa_65_recursion::{MlDsa65WrapAir as Wrap, SingleSlot as Slot, l2_fixed_root, l2_key};
use pq_field::Fp;
use stark_core::{Air, Frame, ood_len, root};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fmt::Write,
    fs,
    ops::{Add, Mul, Sub},
    path::Path,
};

const OOD: usize = ood_len::<Wrap>();
const INPUTS: usize = OOD + 4;

#[derive(Default)]
struct Program {
    constants: Vec<u64>,
    ops: Vec<(u8, Reg, Reg)>,
    cache: BTreeMap<(u8, Reg, Reg), Reg>,
    degree: Vec<usize>,
}

thread_local! {
    static PROGRAM: RefCell<Program> = RefCell::default();
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
enum Reg {
    Input(usize),
    Constant(u64),
    Output(usize),
}

impl Default for Reg {
    fn default() -> Self {
        Self::Constant(0)
    }
}

impl Field for Reg {
    fn lift(x: Fp) -> Self {
        Self::Constant(x.as_u64())
    }
}

impl Reg {
    fn degree(self, p: &Program) -> usize {
        match self {
            Self::Constant(_) => 0,
            Self::Input(i) => usize::from(i <= OOD),
            Self::Output(i) => p.degree[i],
        }
    }

    fn id(self, p: &Program) -> usize {
        match self {
            Self::Input(i) => i,
            Self::Output(i) => INPUTS + p.constants.len() + i,
            Self::Constant(x) => INPUTS + p.constants.iter().position(|&k| k == x).unwrap(),
        }
    }

    fn op(self, op: u8, b: Self) -> Self {
        use Reg::Constant;
        match (self, op, b) {
            (Constant(x), _, Constant(y)) => {
                let x = Fp::from_canonical_checked(x).unwrap();
                let y = Fp::from_canonical_checked(y).unwrap();
                return Constant(match op {
                    0 => (x + y).as_u64(),
                    1 => (x - y).as_u64(),
                    2 => (x * y).as_u64(),
                    _ => unreachable!(),
                });
            }
            (Constant(0), 0, _) | (Constant(1), 2, _) => return b,
            (_, 0 | 1, Constant(0)) | (_, 2, Constant(1)) => return self,
            (Constant(0), 2, _) | (_, 2, Constant(0)) => return Constant(0),
            _ => {}
        }
        PROGRAM.with_borrow_mut(|p| {
            let key = (op, self, b);
            if let Some(&v) = p.cache.get(&key) {
                return v;
            }
            let v = Reg::Output(p.ops.len());
            let (x, y) = (self.degree(p), b.degree(p));
            p.degree.push(if op == 2 { x + y } else { x.max(y) });
            p.ops.push(key);
            p.cache.insert(key, v);
            v
        })
    }
}

impl Add for Reg {
    type Output = Self;
    fn add(self, b: Self) -> Self {
        self.op(0, b)
    }
}

impl Sub for Reg {
    type Output = Self;
    fn sub(self, b: Self) -> Self {
        self.op(1, b)
    }
}

impl Mul for Reg {
    type Output = Self;
    fn mul(self, b: Self) -> Self {
        self.op(2, b)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, v| {
        write!(s, "{v:02x}").unwrap();
        s
    })
}

pub(crate) fn generate() -> String {
    assert_eq!(
        (Wrap::MAIN_COLS, Wrap::PREP_COLS, Wrap::AUX_COLS, OOD),
        (177, 56, 7, 277)
    );
    let input: Vec<_> = (0..INPUTS).map(Reg::Input).collect();
    let mut residuals = Vec::new();
    Slot::new().unwrap().eval_constraints(
        Frame {
            current: &input[..240],
            next: &input[247..OOD],
            x: input[OOD],
            public: &[],
            challenges: [input[OOD + 1], input[OOD + 2]],
            public_eval: input[OOD + 3],
        },
        |v| residuals.push(v),
    );
    assert_eq!(residuals.len(), Wrap::NUM_CONSTRAINTS);
    let mut p = PROGRAM.take();
    assert_eq!(
        residuals.iter().map(|v| v.degree(&p)).max(),
        Some(Wrap::MAX_DEGREE)
    );
    for &(_, a, b) in &p.ops {
        for v in [a, b] {
            if let Reg::Constant(k) = v
                && !p.constants.contains(&k)
            {
                p.constants.push(k);
            }
        }
    }
    for &v in &residuals {
        if let Reg::Constant(k) = v
            && !p.constants.contains(&k)
        {
            p.constants.push(k);
        }
    }
    let start = INPUTS + p.constants.len();
    let end = start + p.ops.len();
    assert!(end < 1 << 15);
    let mut code = Vec::new();
    for &(op, a, b) in &p.ops {
        let word = ((op as u32) << 30) | ((a.id(&p) as u32) << 15) | b.id(&p) as u32;
        code.extend(word.to_be_bytes());
    }
    let outputs: Vec<_> = residuals
        .iter()
        .rev()
        .flat_map(|v| (v.id(&p) as u16).to_be_bytes())
        .collect();
    let constants: Vec<_> = p.constants.iter().flat_map(|k| k.to_be_bytes()).collect();
    let next: Vec<_> = Wrap::NEXT_COLS
        .iter()
        .map(|&i| u8::try_from(i).unwrap())
        .collect();
    let key = l2_key().unwrap();
    let fixed_root = l2_fixed_root().unwrap();
    eprintln!(
        "{} operations, {} constants",
        p.ops.len(),
        p.constants.len()
    );
    include_str!("../solidity/AirEval.sol.in")
        .replace("@OPS", &hex(&code))
        .replace("@OUTPUTS", &hex(&outputs))
        .replace("@CONSTANTS", &hex(&constants))
        .replace("@END", &end.to_string())
        .replace("@NEXT", &hex(&next))
        .replace("@FIXED", &hex(&fixed_root))
        .replace("@PREFIX", &hex(&key.prefix::<Wrap>().unwrap().state()))
        .replace("@TRACE", &root(key.n).as_u64().to_string())
        .replace(
            "@LDE",
            &root(key.n * key.params.blowup).as_u64().to_string(),
        )
}

#[cfg_attr(test, allow(dead_code))]
fn main() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../quorum/examples/mldsa65-stark-l2/MlDsa65L2AirEval.sol");
    let source = generate();
    match std::env::args().nth(1).as_deref() {
        Some("--check") => assert!(
            fs::read_to_string(path).unwrap() == source,
            "stale MlDsa65L2AirEval.sol"
        ),
        None => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, source).unwrap();
        }
        _ => panic!("usage: codegen [--check]"),
    }
}
