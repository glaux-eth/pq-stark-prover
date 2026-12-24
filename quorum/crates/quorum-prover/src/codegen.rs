//! Solidity generation for the split quorum L1b identity.
use crate::{
    Capacity,
    keys::{QUORUM_L1B_PREP_ROOTS, QUORUM_L1B_VK_DIGESTS},
    wire::PROGRAM_ID,
};
use air::Field;
use pq_field::{Fp, P};
use pq_hash::{keccak256, poseidon2_w12};
use quorum_air::{
    QuorumL1bAir,
    l1b::{
        L1B_AUX, L1B_AUX_START, L1B_BASE_RESIDUALS, L1B_NEXT, L1B_OOD, L1B_PERIOD, L1B_RESIDUALS,
    },
    wrap::{self, QuorumWrapAir},
};
use stark_core::{Air, Frame, root};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fmt::Write,
    fs, io,
    ops::{Add, Mul, Sub},
    path::{Path, PathBuf},
    process::Command,
};

const SOLC_VERSION: &str = "0.8.30";
pub(crate) const HEADER: &str = "// SPDX-License-Identifier: MIT\npragma solidity =0.8.30;\n\n";
const CUBIC: &str = include_str!("../../../../xtask/src/cubic.yul");
const POSEIDON: &str = include_str!("../../../../xtask/src/poseidon.yul");
const HORNER: &str = include_str!("../../../../xtask/src/residuals.yul");
const RECURSIVE_AIR: &str = include_str!("../../../../contracts/src/lib/RecursiveAir.sol");
// The sum of two products with a single packing and one reduction per lane.
const DOT2: &str =
    "            // Each lane sums at most ten products of 85-bit factors, below 2^174.
            // The guard keeps one shared copy, as in times.
            function dot2(v, w, s, t) -> r {
                if iszero(or(v, s)) { leave }
                let a := shr(170, v)
                let b := and(shr(85, v), WIDE)
                let c := and(v, WIDE)
                let x := shr(170, w)
                let y := and(shr(85, w), WIDE)
                let z := and(w, WIDE)
                let e := add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))
                let f := add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))
                let g := add(add(mul(a, z), mul(b, y)), mul(c, x))
                a := shr(170, s)
                b := and(shr(85, s), WIDE)
                c := and(s, WIDE)
                x := shr(170, t)
                y := and(shr(85, t), WIDE)
                z := and(t, WIDE)
                r := or(shl(170,
                    mod(add(e, add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)),or(shl(85,
                    mod(add(f, add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))), P)),
                    mod(add(g, add(add(mul(a, z), mul(b, y)), mul(c, x))), P)))
            }
";
const QUOTIENT8: &str = r#"    // Techniques adapted from MuncleUscles/pq-ratchets (#983, #984, #988, #990, MIT).
    function isCanonicalFp3(uint256 value) internal pure returns (bool valid) {
        assembly ("memory-safe") {
            // Subtract from three packed copies of P - 1. The lowest limb
            // exceeding P - 1 borrows from the next limb, flipping its low
            // bit relative to value because every bound limb is even.
            let bound := 0xffffffff00000000ffffffff00000000ffffffff00000000
            let borrows := 0x1000000000000000100000000000000010000000000000000
            valid := iszero(or(shr(192, value), and(xor(sub(bound, value), value), borrows)))
        }
    }

    // Horner on eight low-to-high chunks, then multiply by zn - 1.
    function quotient8(bytes calldata ood, uint256 start, uint256 zn) internal pure returns (uint256 value) {
        assembly ("memory-safe") {
            let d := add(ood.offset, mul(24, start))
            let x := shr(128, zn)
            let y := and(shr(64, zn), MASK)
            let z := and(zn, MASK)
            let twiceY := shl(1, y)
            let twiceZ := shl(1, z)
            let c := calldataload(add(d, 168))
            let a := shr(192, c)
            let b := and(shr(128, c), MASK)
            c := and(shr(64, c), MASK)
            // squareN supplies 64-bit zn limbs. With M = 2^64 - 1,
            // one step bounds (a,b,c) by (5M^2+M, 4M^2+M, 3M^2+M).
            // The second step is at most 19M^3+5M^2+M < 2^197.
            for { let ptr := add(d, 168) } gt(ptr, add(d, 24)) {} {
                ptr := sub(ptr, 48)
                {
                    let k := calldataload(add(ptr, 24))
                    let u := add(shr(192, k), add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY)))
                    let h := add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)))
                    c := add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                    a := u
                    b := h
                }
                {
                    let k := calldataload(ptr)
                    let u := mod(add(shr(192, k), add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY))), P)
                    let h := mod(add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ))), P)
                    c := mod(add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                    a := u
                    b := h
                }
            }
            {
                let k := calldataload(d)
                let u := add(shr(192, k), add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY)))
                let h := add(and(shr(128, k), MASK), add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)))
                c := add(and(shr(64, k), MASK), add(add(mul(a, z), mul(b, y)), mul(c, x)))
                // x + P - 1 <= 2M, so the final product is at most
                // 24M^3+6M^2 < 2^197 even without reducing x first.
                x := add(x, sub(P, 1))
                value := or(shl(128,
                    mod(add(add(mul(u, x), mul(h, twiceZ)), mul(c, twiceY)), P)), or(shl(64,
                    mod(add(add(mul(u, y), mul(h, x)), mul(c, twiceZ)), P)),
                    mod(add(add(mul(u, z), mul(h, y)), mul(c, x)), P)))
            }
        }
    }
"#;
const QUOTIENT_START: usize = L1B_AUX_START + L1B_AUX;
const NEXT_START: usize = L1B_OOD - L1B_NEXT.len();
const Z: usize = L1B_OOD;
const GAMMA: usize = Z + 1;
const BETA: usize = Z + 2;
const PUBLIC_EVAL: usize = Z + 3;
const GROUPS: usize = Z + 4;
const LAST_X: usize = Z + 5;
const INPUTS: usize = Z + 6;
const TAPS: usize = 118;
const FOLD_RESIDUALS: usize = L1B_RESIDUALS - L1B_BASE_RESIDUALS;
// The leading wrap residuals belong to the phase-gated Poseidon chip.
const WRAP_PHASE_RESIDUALS: usize = 36;
const REC: &str = "QuorumRecAirEval";
const FOLD: &str = "QuorumFoldEval";
const PRECOMPUTED: &str = "QuorumPrecomputed.sol";
const RUNTIME: &str = "QuorumRuntime.sol";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Reg(pub(crate) usize);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Op {
    Add,
    Sub,
    Mul,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Expr {
    Literal(u64),
    Binary(Op, Reg, Reg),
}

#[derive(Default)]
pub(crate) struct Trace {
    pub(crate) inputs: Option<usize>,
    pub(crate) nodes: Vec<Expr>,
    pub(crate) ids: BTreeMap<Expr, Reg>,
    pub(crate) lifts: Vec<u64>,
    pub(crate) dynamic: BTreeMap<usize, Reg>,
    pub(crate) residuals: Vec<Reg>,
}

thread_local! {
    pub(crate) static TRACE: RefCell<Trace> = RefCell::default();
}

impl Trace {
    fn intern(&mut self, expr: Expr) -> Reg {
        *self.ids.entry(expr).or_insert_with(|| {
            let reg = Reg(self.inputs.unwrap_or(INPUTS) + self.nodes.len());
            self.nodes.push(expr);
            reg
        })
    }

    fn literal(&self, reg: Reg) -> Option<u64> {
        match reg
            .0
            .checked_sub(self.inputs.unwrap_or(INPUTS))
            .map(|i| self.nodes[i])
        {
            Some(Expr::Literal(value)) => Some(value),
            _ => None,
        }
    }

    fn binary(&mut self, op: Op, mut a: Reg, mut b: Reg) -> Reg {
        if op != Op::Sub && a > b {
            core::mem::swap(&mut a, &mut b);
        }
        let x = self.literal(a);
        let y = self.literal(b);
        match op {
            Op::Add if x == Some(0) => b,
            Op::Add | Op::Sub if y == Some(0) => a,
            Op::Sub if a == b => self.intern(Expr::Literal(0)),
            Op::Mul if x == Some(0) => a,
            Op::Mul if y == Some(0) => b,
            Op::Mul if x == Some(1) => b,
            Op::Mul if y == Some(1) => a,
            _ => self.intern(Expr::Binary(op, a, b)),
        }
    }
}

impl Add for Reg {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        TRACE.with_borrow_mut(|trace| trace.binary(Op::Add, self, rhs))
    }
}

impl Sub for Reg {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        TRACE.with_borrow_mut(|trace| trace.binary(Op::Sub, self, rhs))
    }
}

impl Mul for Reg {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        TRACE.with_borrow_mut(|trace| trace.binary(Op::Mul, self, rhs))
    }
}

impl Default for Reg {
    fn default() -> Self {
        Self::lift(Fp::ZERO)
    }
}

impl Field for Reg {
    fn lift(value: Fp) -> Self {
        TRACE.with_borrow_mut(|trace| {
            let index = trace.lifts.len();
            trace.lifts.push(value.as_u64());
            if let Some(&reg) = trace.dynamic.get(&index) {
                reg
            } else {
                trace.intern(Expr::Literal(value.as_u64()))
            }
        })
    }
}

fn last_x(groups: usize) -> u64 {
    root(groups * L1B_PERIOD).inv().unwrap().as_u64()
}

fn trace(air: &impl Air, dynamic: BTreeMap<usize, Reg>) -> Trace {
    TRACE.set(Trace {
        dynamic,
        ..Trace::default()
    });
    let current: [Reg; QUOTIENT_START] = core::array::from_fn(Reg);
    let next: [Reg; L1B_NEXT.len()] = core::array::from_fn(|i| Reg(NEXT_START + i));
    air.eval_constraints(
        Frame {
            x: Reg(Z),
            current: &current,
            next: &next,
            public: &[],
            challenges: [Reg(GAMMA), Reg(BETA)],
            public_eval: Reg(PUBLIC_EVAL),
        },
        |reg| TRACE.with_borrow_mut(|trace| trace.residuals.push(reg)),
    );
    let trace = TRACE.take();
    assert_eq!(trace.residuals.len(), L1B_RESIDUALS);
    trace
}

fn circuit() -> Trace {
    let a = QuorumL1bAir::<4>::new().unwrap();
    let b = QuorumL1bAir::<16>::new().unwrap();
    let c = QuorumL1bAir::<32>::new().unwrap();
    let [a_lifts, b_lifts, c_lifts] = [
        trace(&a, BTreeMap::new()),
        trace(&b, BTreeMap::new()),
        trace(&c, BTreeMap::new()),
    ]
    .map(|trace| trace.lifts);
    assert_eq!(a_lifts.len(), b_lifts.len());
    assert_eq!(a_lifts.len(), c_lifts.len());
    let last = [4, 16, 32].map(last_x);
    let dynamic: BTreeMap<_, _> = a_lifts
        .into_iter()
        .zip(b_lifts)
        .zip(c_lifts)
        .enumerate()
        .filter_map(|(i, ((a, b), c))| match [a, b, c] {
            _ if a == b && b == c => None,
            [4, 16, 32] => Some((i, Reg(GROUPS))),
            values if values == last => Some((i, Reg(LAST_X))),
            values => panic!("unexpected capacity-dependent AIR literal {values:?}"),
        })
        .collect();
    let common = trace(&a, dynamic.clone());
    for candidate in [trace(&b, dynamic.clone()), trace(&c, dynamic)] {
        assert_eq!(common.nodes, candidate.nodes);
        assert_eq!(common.residuals, candidate.residuals);
    }
    common
}

// The first allocation has its length at 128 and its elements at 160,
// matching the baseline evaluator's constant-offset register file.
fn addr(index: usize) -> usize {
    160 + 32 * index
}

fn ood_range() -> (usize, usize) {
    let end = wrap::CONTEXT_BYTES - 8 - 24 * quorum_air::l1b::L1_PARAMS.final_len;
    (end - 24 * L1B_OOD, end)
}

fn last_x_by_capacity() -> String {
    let [last4, last16, last32] = [4, 16, 32].map(last_x);
    format!("uint256(m == 4 ? 0x{last4:016x} : m == 16 ? 0x{last16:016x} : 0x{last32:016x}) << 170")
}

// The wrap totals are four registers that receive the ungated phase sums.
fn poseidon_taps(out: &mut String, wrap_totals: Option<usize>) {
    let total = (0..12)
        .map(|i| format!("mload(add(p,{}))", 32 * i))
        .reduce(|a, b| format!("add({a},{b})"))
        .unwrap();
    let mut diagonal = String::new();
    for (i, d) in poseidon2_w12::DIAG.into_iter().enumerate() {
        let offset = 32 * i;
        let mut v = format!("mload(add(p,{offset}))");
        if i == 7 || i == 8 {
            v = format!("reduce({v})");
        }
        let term = match d {
            1 => v,
            2 => format!("shl(1,{v})"),
            3 => format!("mul(3,{v})"),
            4 => format!("shl(2,{v})"),
            d if d == P - 2 => format!("sub(shr(3,BIAS_32P),shl(1,{v}))"),
            d if d == P - 3 => format!("sub(shr(3,BIAS_32P),mul(3,{v}))"),
            d if d == P - 4 => format!("sub(shr(3,BIAS_32P),shl(2,{v}))"),
            _ => format!("scale({v},{d})"),
        };
        writeln!(
            diagonal,
            "                    mstore(add(p,{offset}),add(total,{term}))"
        )
        .unwrap();
    }
    // Both evaluators store ungated differences. The packed P in every partial
    // round comes from the existing bias.
    out.push_str(
        &POSEIDON
            .replace(",gate)", ")")
            .replace("save(", "mstore(")
            .replace("wide(P,P,P)", "shr(5,BIAS_32P)")
            .replace("@SUM@", &total)
            .replace("@DIAG@", diagonal.trim_end()),
    );
    if let Some(totals) = wrap_totals {
        horner_function(out);
        let next = addr(QuorumWrapAir::<4>::MAIN_COLS + 8);
        let p = addr(INPUTS + QuorumWrapAir::<4>::NUM_CONSTRAINTS);
        let taps = |i: usize| addr(12 + i);
        let slot = |i: usize| addr(INPUTS + i);
        let total = |i: usize| addr(totals + i);
        // Every phase reuses the same 36 slots. The third phase has no
        // residuals 22 and 23, and the last one ends at residual 24.
        writeln!(
            out,
            "            {{
                let rc := add(rounds,32)
                mcopy({p},160,384)
                mix({p})
                full({p},rc)
                capture({p},{t0},{d0})
                full({p},add(rc,96))
                capture({p},{t12},{d12})
                full({p},add(rc,192))
                capture({p},{next},{d24})
                mstore({h0},horner({d36},{d0},alpha))
                mcopy({p},160,384)
                full({p},add(rc,288))
                capture({p},{t0},{d0})
                partial({p},add(rc,384),{t12},{d12},12)
                capture({p},{next},{d24})
                mstore({h1},horner({d36},{d0},alpha))
                mcopy({p},160,384)
                partial({p},add(rc,480),{t0},{d0},10)
                full({p},add(rc,560))
                capture({p},{t10},{d10})
                full({p},add(rc,656))
                mstore({d22},0)
                mstore({d23},0)
                capture({p},{next},{d24})
                mstore({h2},horner({d36},{d0},alpha))
                mcopy({p},160,384)
                full({p},add(rc,752))
                capture({p},{t0},{d0})
                full({p},add(rc,848))
                capture({p},{t12},{d12})
                mstore({h3},horner({d24},{d0},alpha))
            }}",
            t0 = taps(0),
            t10 = taps(10),
            t12 = taps(12),
            d0 = slot(0),
            d10 = slot(10),
            d12 = slot(12),
            d22 = slot(22),
            d23 = slot(23),
            d24 = slot(24),
            d36 = slot(WRAP_PHASE_RESIDUALS),
            h0 = total(0),
            h1 = total(1),
            h2 = total(2),
            h3 = total(3),
        )
        .unwrap();
        return;
    }
    writeln!(
        out,
        "            {{
                let p := {}
                let dst := {}
                let rc := add(rounds,32)
                mcopy(p,160,384)
                mix(p)
                for {{let j := 0}} lt(j,1536) {{j := add(j,384)}} {{
                    full(p,rc)
                    capture(p,add({},j),add(dst,j))
                    rc := add(rc,96)
                }}
                partial(p,rc,{},add(dst,1536),22)
                rc := add(rc,176)
                for {{let j := 0}} lt(j,1536) {{j := add(j,384)}} {{
                    full(p,rc)
                    capture(p,add({},j),add(add(dst,2240),j))
                    rc := add(rc,96)
                }}
            }}",
        addr(INPUTS + L1B_BASE_RESIDUALS),
        addr(INPUTS),
        addr(12),
        addr(60),
        addr(82),
    )
    .unwrap();
}

fn quorum_horner() -> String {
    HORNER
        .replace(
            "// The leading residual starts Horner. Pairs of steps fit\n                // without an intermediate reduction (less than 2^220).",
            "// Techniques adapted from MuncleUscles/pq-ratchets (#983, #984, #988, #990, MIT).\n                // For M = 2^64 - 1 and L = 2^85 - 1, the point limbs are at\n                // most M and residual limbs at most L. Starting with lanes <= L,\n                // the first step bounds the lanes by L*(5M+1, 4M+1, 3M+1).\n                // The second is bounded by L*(19M^2+5M+1) < 2^218.",
        )
        .replace(
            "let z := and(alpha,WIDE)",
            "let z := and(alpha,WIDE)\n                let twiceY := shl(1,y)\n                let twiceZ := shl(1,z)",
        )
        .replace(
            "add(mul(a,x),shl(1,add(mul(b,z),mul(c,y))))",
            "add(add(mul(a,x),mul(b,twiceZ)),mul(c,twiceY))",
        )
        .replace("shl(1,mul(c,z))", "mul(c,twiceZ)")
}

// The wrapping evaluator uses the same loop over [end, ptr) and packs its
// result in 85-bit lanes for the following products.
fn horner_function(out: &mut String) {
    const SUM: &str = "sum := or(shl(128,a),or(shl(64,b),c))";
    assert!(HORNER.contains(SUM));
    out.push_str("            function horner(ptr,end,point) -> out {\n");
    out.push_str(
        &quorum_horner()
            .replace("10784", "end")
            .replace("alpha", "point")
            .replace(SUM, "out := or(shl(170,a),or(shl(85,b),c))"),
    );
    out.push_str("            }\n");
}

/// A scheduled value, kept inline until it is stored. Products stay apart from
/// the other summands so that additions can fuse them in pairs. The bound counts
/// multiples of P per lane and every rendered product is reduced.
#[derive(Default)]
struct Value {
    rest: Option<String>,
    rest_bound: u32,
    products: Vec<(String, String)>,
    cost: u32,
}

impl Value {
    fn new(expr: String, bound: u32, cost: u32) -> Self {
        Self {
            rest: Some(expr),
            rest_bound: bound,
            products: Vec::new(),
            cost,
        }
    }

    fn bound(&self) -> u32 {
        self.rest_bound + u32::try_from(self.products.len().div_ceil(2)).unwrap()
    }

    fn render(&self) -> String {
        let products = self.products.chunks(2).map(|pair| match pair {
            [(a, b), (c, d)] => format!("dot2({a},{b},{c},{d})"),
            [(a, b)] => format!("times({a},{b})"),
            _ => unreachable!(),
        });
        self.rest
            .iter()
            .cloned()
            .chain(products)
            .reduce(|a, b| format!("add({a},{b})"))
            .unwrap()
    }
}

// Lower the live arithmetic to baseline 85-bit lanes. One subtraction bias per
// lane prevents cross-lane borrows. Also return the use count of each register.
fn schedule(
    trace: &Trace,
    residuals: &[Reg],
    first_residual: usize,
    scratch: usize,
) -> (String, usize, Vec<usize>) {
    let mut uses = vec![0; INPUTS + trace.nodes.len()];
    for &Reg(reg) in residuals {
        uses[reg] += 1;
    }
    for (i, node) in trace.nodes.iter().enumerate().rev() {
        if uses[INPUTS + i] != 0
            && let Expr::Binary(_, Reg(a), Reg(b)) = *node
        {
            uses[a] += 1;
            uses[b] += 1;
        }
    }

    let mut code = String::from("            let pad := wide(P,P,P)\n");
    let mut values: Vec<_> = (0..INPUTS)
        .map(|i| Value::new(format!("mload({})", addr(i)), 1, 0))
        .collect();
    let mut words = scratch;
    for (i, node) in trace.nodes.iter().enumerate() {
        let value = match *node {
            _ if uses[INPUTS + i] == 0 => Value::default(),
            Expr::Literal(value) => Value::new(format!("shl(170,{value})"), 1, 0),
            Expr::Binary(op, a, b) => {
                let (x, y) = (&values[a.0], &values[b.0]);
                let cost = 1 + x.cost + y.cost;
                let value = match op {
                    Op::Add if x.bound() + y.bound() <= 1 << 21 => Value {
                        rest: match (&x.rest, &y.rest) {
                            (Some(x), Some(y)) => Some(format!("add({x},{y})")),
                            (x, y) => x.as_ref().or(y.as_ref()).cloned(),
                        },
                        rest_bound: x.rest_bound + y.rest_bound,
                        products: x.products.iter().chain(&y.products).cloned().collect(),
                        cost,
                    },
                    Op::Add => Value::new(
                        format!("add(reduce({}),reduce({}))", x.render(), y.render()),
                        2,
                        cost,
                    ),
                    Op::Sub if x.bound() + y.bound().next_power_of_two() <= 1 << 21 => {
                        let multiple = y.bound().next_power_of_two();
                        let bias = match multiple.ilog2() {
                            0 => "pad".to_owned(),
                            bits => format!("shl({bits},pad)"),
                        };
                        Value::new(
                            format!("sub(add({},{bias}),{})", x.render(), y.render()),
                            x.bound() + multiple,
                            cost,
                        )
                    }
                    Op::Sub => Value::new(
                        format!(
                            "sub(add(reduce({}),pad),reduce({}))",
                            x.render(),
                            y.render()
                        ),
                        2,
                        cost,
                    ),
                    Op::Mul => match (trace.literal(a), trace.literal(b)) {
                        (Some(k), _) => Value::new(format!("scale({},{k})", y.render()), 1, cost),
                        (_, Some(k)) => Value::new(format!("scale({},{k})", x.render()), 1, cost),
                        _ if a == b => Value::new(format!("square({})", x.render()), 1, cost),
                        _ => Value {
                            products: vec![(x.render(), y.render())],
                            cost,
                            ..Value::default()
                        },
                    },
                };
                if uses[INPUTS + i] == 1 && cost <= 3 {
                    value
                } else {
                    let ptr = addr(words);
                    writeln!(code, "            mstore({ptr},{})", value.render()).unwrap();
                    words += 1;
                    Value::new(format!("mload({ptr})"), value.bound(), 0)
                }
            }
        };
        values.push(value);
    }
    for (i, &Reg(reg)) in residuals.iter().enumerate() {
        writeln!(
            code,
            "            mstore({},{})",
            addr(first_residual + i),
            values[reg].render()
        )
        .unwrap();
    }
    (code, words, uses)
}

// Load only the registers read by the fold residuals.
fn fold_loads(uses: &[usize], words: usize) -> String {
    assert!([GAMMA, BETA, GROUPS].iter().all(|&i| uses[i] == 0));
    assert!([Z, PUBLIC_EVAL, LAST_X].iter().all(|&i| uses[i] != 0));
    let (_, open) = RECURSIVE_AIR
        .split_once("            function open(")
        .unwrap();
    let (open, _) = open.split_once("\n            }\n").unwrap();
    let mut out = format!(
        "    function _load(bytes calldata context, uint256 m, uint256 z, uint256 publicEval)
        private pure returns (uint256[] memory r)
    {{
        r = A.allocate({words});
        z = A.wide(z);
        publicEval = A.wide(publicEval);
        uint256 last = {};
        assembly (\"memory-safe\") {{
            function open({open}
            }}
",
        last_x_by_capacity()
    );
    let (start, _) = ood_range();
    for i in (0..L1B_OOD).filter(|&i| uses[i] != 0) {
        writeln!(
            out,
            "            mstore({},open(add(context.offset,{})))",
            addr(i),
            start + 24 * i
        )
        .unwrap();
    }
    for (i, name) in [(Z, "z"), (PUBLIC_EVAL, "publicEval"), (LAST_X, "last")] {
        writeln!(out, "            mstore({},{name})", addr(i)).unwrap();
    }
    out.push_str("        }\n    }\n\n");
    out
}

fn evaluator(trace: &Trace, base: bool) -> String {
    let (name, start, end, taps) = if base {
        (REC, 0, L1B_BASE_RESIDUALS, TAPS)
    } else {
        (FOLD, L1B_BASE_RESIDUALS, L1B_RESIDUALS, 0)
    };
    let residual_count = end - start;
    let (code, words, uses) = schedule(
        trace,
        &trace.residuals[start + taps..end],
        INPUTS + taps,
        INPUTS + residual_count + if base { 12 } else { 0 },
    );
    let mut out = format!(
        "{HEADER}import {{QuorumPrecomputed as A}} from \"./{PRECOMPUTED}\";\n\ncontract {name} {{\n"
    );
    out.push_str(
        "    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant WIDE = 0x1fffffffffffffffffffff;
",
    );
    if base {
        out.push_str("    uint256 private constant BIAS_32P = 0x7fffffff80000000800003fffffffc0000000400001fffffffe000000020;\n");
    }
    out.push_str("\n    /// The verifier supplies canonical openings and derives the challenges and public evaluation.\n");
    if !base {
        out.push_str("    /// The verifier supplies base and rhs from the base evaluator for the same inputs.\n");
        out.push_str("    /// The unnamed gamma and beta do not occur in the fold residuals.\n");
    }
    let [gamma, beta] = if base { [" gamma", " beta"] } else { [""; 2] };
    writeln!(
        out,
        "    function evaluate(
        bytes calldata context,
        uint256 m,
        uint256{gamma},
        uint256{beta},
        uint256 alpha,
        uint256 z,"
    )
    .unwrap();
    if base {
        // The quotient helper uses no memory, so the register file is still
        // the first allocation made by either entry point.
        out.push_str(
            "        uint256 publicEval
    ) external pure returns (uint256 base, uint256 rhs) {
        require(A.validInput(context, m, z));
",
        );
        writeln!(
            out,
            "        {{\n            uint256 zn = A.squareN(z, A.traceBits(m));\n            bytes calldata ood = A.openings(context);\n            rhs = A.quotient8(ood, {QUOTIENT_START}, zn);\n        }}"
        )
        .unwrap();
    } else {
        out.push_str(
            "        uint256 publicEval,
        uint256 base,
        uint256 rhs
    ) external pure returns (bool) {
        if (!A.validInput(context, m, z)) return false;
",
        );
    }
    if base {
        writeln!(
            out,
            "        uint256[] memory r = A.allocate({words});
        A.prepare(r, context, m, z, gamma, beta, publicEval);
        base = _evaluate(r, alpha);"
        )
        .unwrap();
    } else {
        out.push_str(
            "        uint256[] memory r = _load(context, m, z, publicEval);
        return A.checkFold(base, _evaluate(r, alpha), rhs, alpha);
",
        );
    }

    out.push_str(
        "    }

    // forgefmt: disable-start
",
    );
    if !base {
        out.push_str(&fold_loads(&uses, words));
    }
    writeln!(
        out,
        "    // Residuals [{start}, {end}) in reverse Horner order.
    function _evaluate(uint256[] memory registers, uint256 alpha) private pure returns (uint256 sum) {{"
    )
    .unwrap();
    if base {
        out.push_str("        bytes memory rounds = A.ROUNDS;\n");
    }
    out.push_str("        assembly (\"memory-safe\") {\n");
    out.push_str(CUBIC);
    out.push_str(DOT2);
    out.push_str("            if iszero(eq(registers,128)) { revert(0,0) }\n");
    if base {
        poseidon_taps(&mut out, None);
    } else {
        let (_, arithmetic) = POSEIDON.split_once("            function square").unwrap();
        let (arithmetic, _) = arithmetic.split_once("            function quad").unwrap();
        out.push_str("            function square");
        out.push_str(arithmetic);
    }
    out.push_str(&code);
    out.push_str("            alpha := expand(alpha)\n");
    writeln!(
        out,
        "            {{ let ptr := {}",
        addr(INPUTS + residual_count)
    )
    .unwrap();
    out.push_str(&quorum_horner().replace("10784", &addr(INPUTS).to_string()));
    out.push_str("            }\n        }\n    }\n    // forgefmt: disable-end\n}\n");
    out
}

type Wrap = QuorumWrapAir<4>;

fn wrap_trace() -> Trace {
    let ood = quorum_zk::stark::ood_len::<Wrap>();
    let shift = Wrap::MAIN_COLS + quorum_zk::CHUNKS;
    assert!(ood + 119 <= INPUTS);
    TRACE.set(Trace::default());
    let current: Vec<_> = (0..Wrap::MAIN_COLS).map(Reg).collect();
    let next: Vec<_> = (shift..ood).map(Reg).collect();
    let binding = core::array::from_fn(|i| Reg(ood + i));
    Wrap::eval_bound(
        &Frame {
            x: Reg(0),
            current: &current,
            next: &next,
            public: &[],
            challenges: [Reg(0); 2],
            public_eval: Reg(0),
        },
        &binding,
        |r| TRACE.with_borrow_mut(|t| t.residuals.push(r)),
    );
    let trace = TRACE.take();
    assert_eq!(trace.residuals.len(), Wrap::NUM_CONSTRAINTS);
    trace
}

fn wrap_evaluator() -> String {
    let ood = quorum_zk::stark::ood_len::<Wrap>();
    let count = Wrap::NUM_CONSTRAINTS;
    let trace = wrap_trace();
    // The first 36 residuals are the phase-gated Poseidon chip. Lower those
    // with the same native round kernels as L1b, then schedule the live DAG.
    let (code, totals, _) = schedule(
        &trace,
        &trace.residuals[WRAP_PHASE_RESIDUALS..],
        INPUTS + WRAP_PHASE_RESIDUALS,
        INPUTS + count + 12,
    );
    let words = totals + 4;
    let mut out = format!(
        r#"{HEADER}import {{QuorumPrecomputed as A}} from "./QuorumPrecomputed.sol";

contract QuorumWrapAirEval {{
    // forgefmt: disable-start
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant WIDE = 0x1fffffffffffffffffffff;
    uint256 private constant BIAS_32P = 0x7fffffff80000000800003fffffffc0000000400001fffffffe000000020;
    function evaluate(uint256[119] calldata binding, bytes calldata ood, uint256 z, uint256 alpha)
        external pure returns (bool)
    {{
        if (ood.length != {} || uint64(z) == 0 || !A.isCanonicalFp3(z) || !A.isCanonicalFp3(alpha)) return false;
        uint256[] memory registers = A.allocate({words});
        A.loadWide(registers, ood);
        assembly ("memory-safe") {{
            if iszero(eq(registers,128)) {{ revert(0,0) }}
            calldatacopy(add(registers,{}), binding, 3808)
        }}
        return _evaluate(registers,alpha) == A.quotient8(ood,{},A.squareN(z,15));
    }}
    function _evaluate(uint256[] memory registers, uint256 alpha) private pure returns (uint256 sum) {{
        bytes memory rounds = A.ROUNDS;
        assembly ("memory-safe") {{
{CUBIC}{DOT2}            if iszero(eq(registers,128)) {{ revert(0,0) }}
            alpha := expand(alpha)
"#,
        24 * ood,
        32 * (ood + 1),
        Wrap::MAIN_COLS
    );
    poseidon_taps(&mut out, Some(totals));
    out.push_str(&code);
    // With H_k the ungated Horner sum of phase k, the 36 gated residuals
    // contribute sum_k g_k H_k and the others start at alpha^36 = (alpha^9)^4.
    assert_eq!(WRAP_PHASE_RESIDUALS, 36);
    let gated = |k| format!("mload({}),mload({})", addr(ood + k), addr(totals + k));
    writeln!(
        out,
        "            let high := horner({},{},alpha)
            let power := square(square(square(alpha)))
            power := square(square(times(power,alpha)))
            sum := narrow(add(times(high,power),add(dot2({},{}),dot2({},{}))))
        }}
    }}
    // forgefmt: disable-end
}}",
        addr(INPUTS + count),
        addr(INPUTS + WRAP_PHASE_RESIDUALS),
        gated(0),
        gated(1),
        gated(2),
        gated(3),
    )
    .unwrap();
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

pub(crate) fn data(out: &mut String, name: &str, bytes: &[u8]) {
    writeln!(out, "    bytes internal constant {name} =").unwrap();
    for line in bytes.chunks(48) {
        writeln!(out, "        hex\"{}\"", hex(line)).unwrap();
    }
    out.pop();
    out.push_str(";\n");
}

fn number(out: &mut String, name: &str, value: usize) {
    writeln!(out, "    uint256 internal constant {name} = {value};").unwrap();
}

fn l2_prefix<const M: usize>() -> [u8; 48] {
    wrap::l2_key().prefix::<QuorumWrapAir<M>>().unwrap().state()
}

fn precomputed() -> String {
    let mut out = format!("{HEADER}library QuorumPrecomputed {{\n    // forgefmt: disable-start\n");
    for (i, capacity) in Capacity::ALL.into_iter().enumerate() {
        let m = capacity.m();
        let root = QUORUM_L1B_PREP_ROOTS[i].map(u64::to_be_bytes);
        data(&mut out, &format!("QUORUM_VK_{m}"), root.as_flattened());
        data(
            &mut out,
            &format!("QUORUM_L1B_VK_DIGEST_{m}"),
            &QUORUM_L1B_VK_DIGESTS[i],
        );
    }
    data(
        &mut out,
        "L1B_NEXT",
        &L1B_NEXT.map(|i| u8::try_from(i).unwrap()),
    );
    let prefix = l2_prefix::<4>();
    assert_eq!(prefix, l2_prefix::<16>());
    assert_eq!(prefix, l2_prefix::<32>());
    data(&mut out, "L2_PREFIX", &prefix);
    let next: Vec<_> = QuorumWrapAir::<4>::NEXT_COLS
        .iter()
        .map(|&i| u8::try_from(i).unwrap())
        .collect();
    data(&mut out, "L2_NEXT", &next);
    let l2 = wrap::L2_PARAMS;
    for (name, value) in [
        ("L2_ROWS", wrap::ROWS),
        ("L2_MAIN", QuorumWrapAir::<4>::MAIN_COLS),
        ("L2_OOD", quorum_zk::stark::ood_len::<QuorumWrapAir<4>>()),
        ("L2_RESIDUALS", QuorumWrapAir::<4>::NUM_CONSTRAINTS),
        ("L2_BLOWUP", l2.blowup),
        ("L2_QUERIES", l2.queries),
        ("L2_GRINDING", l2.grinding.into()),
        ("L2_ARITY", l2.arity),
        ("L2_FINAL_LEN", l2.final_len),
        ("L1B_CONTEXT_BYTES", wrap::CONTEXT_BYTES),
    ] {
        number(&mut out, name, value);
    }
    writeln!(
        out,
        "    bytes32 internal constant PROGRAM_ID = 0x{};\n",
        hex(&PROGRAM_ID)
    )
    .unwrap();
    let rounds: Vec<_> = poseidon2_w12::EXTERNAL_INITIAL
        .into_iter()
        .flatten()
        .chain(poseidon2_w12::INTERNAL)
        .chain(poseidon2_w12::EXTERNAL_FINAL.into_iter().flatten())
        .flat_map(u64::to_be_bytes)
        .collect();
    data(&mut out, "ROUNDS", &rounds);

    let (ood_start, ood_end) = ood_range();
    let last = last_x_by_capacity();
    let [bits4, bits16, bits32] = [4usize, 16, 32].map(|m| (m * L1B_PERIOD).ilog2());
    writeln!(
        out,
        "
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant WIDE = 0x1fffffffffffffffffffff;

    function validInput(bytes calldata context, uint256 m, uint256 z) internal pure returns (bool) {{
        return context.length == L1B_CONTEXT_BYTES && (m == 4 || m == 16 || m == 32) && uint64(z) != 0;
    }}

    function openings(bytes calldata context) internal pure returns (bytes calldata) {{
        return context[{ood_start}:{ood_end}];
    }}

    function traceBits(uint256 m) internal pure returns (uint256) {{
        return m == 4 ? {bits4} : m == 16 ? {bits16} : {bits32};
    }}

    function prepare(
        uint256[] memory r,
        bytes calldata context,
        uint256 m,
        uint256 z,
        uint256 gamma,
        uint256 beta,
        uint256 publicEval
    ) internal pure {{
        loadWide(r, openings(context));
        r[{Z}] = wide(z);
        r[{GAMMA}] = wide(gamma);
        r[{BETA}] = wide(beta);
        r[{PUBLIC_EVAL}] = wide(publicEval);
        r[{GROUPS}] = m << 170;
        r[{LAST_X}] = {last};
    }}

    // Reserve the register file at its fixed address without clearing it. The
    // evaluators allocate it first and store every register before reading it.
    function allocate(uint256 words) internal pure returns (uint256[] memory r) {{
        assembly (\"memory-safe\") {{
            if iszero(eq(mload(64), 128)) {{ revert(0, 0) }}
            r := 128
            mstore(r, words)
            mstore(64, add(160, shl(5, words)))
        }}
    }}
"
    )
    .unwrap();
    for name in ["squareN", "wide", "loadWide"] {
        let signature = format!("    function {name}(");
        let start = RECURSIVE_AIR.find(&signature).unwrap();
        let body = &RECURSIVE_AIR[start..];
        let end = body.find("\n    }\n").unwrap() + "\n    }\n".len();
        let helper=body[..end].replace("for { let src := ood.offset } lt(src, add(ood.offset, ood.length))", "let src := ood.offset\n            let end := add(src, ood.length)\n            for {} iszero(gt(add(src, 96), end))")
 .replace("d := add(d, 128)\n            }","d := add(d, 128)\n            }\n            for {} lt(src, end) { src := add(src, 24) } {\n                mstore(d, open(src))\n                d := add(d, 32)\n            }");
        out.push_str(&helper);
        out.push('\n');
    }
    assert_eq!(quorum_zk::CHUNKS, 8);
    out.push_str(QUOTIENT8);
    out.push('\n');
    writeln!(
        out,
        "    function checkFold(uint256 base, uint256 quorum, uint256 rhs, uint256 alpha) internal pure returns (bool valid) {{
        assembly (\"memory-safe\") {{
{CUBIC}            let power := shl(170, 1)
            alpha := expand(alpha)
            for {{ let e := {L1B_BASE_RESIDUALS} }} e {{ e := shr(1, e) }} {{
                if and(e, 1) {{ power := times(power, alpha) }}
                alpha := times(alpha, alpha)
            }}
            valid := eq(narrow(add(expand(base), times(power, expand(quorum)))), rhs)
        }}
    }}
    // forgefmt: disable-end
}}"
    )
    .unwrap();
    out
}

pub(crate) type Sources = Vec<(&'static str, String)>;

fn sources() -> Sources {
    assert_eq!(quorum_zk::stark::ood_len::<QuorumL1bAir<4>>(), L1B_OOD);
    assert_eq!(NEXT_START - QUOTIENT_START, 8);
    assert_eq!(L1B_OOD % 4, 1);
    assert_eq!(NEXT_START, 259);
    assert_eq!(FOLD_RESIDUALS, 43);
    let trace = circuit();
    vec![
        ("QuorumRecAirEval.sol", evaluator(&trace, true)),
        ("QuorumFoldEval.sol", evaluator(&trace, false)),
        (PRECOMPUTED, precomputed()),
        ("QuorumWrapAirEval.sol", wrap_evaluator()),
    ]
}

pub(crate) fn output(dir: &Path, sources: &Sources, check: bool) -> io::Result<()> {
    if !check {
        fs::create_dir_all(dir)?;
    }
    for (name, expected) in sources {
        let path = dir.join(name);
        let result = if check {
            fs::read(&path).and_then(|actual| {
                if actual == expected.as_bytes() {
                    Ok(())
                } else {
                    Err(io::Error::other("generated contents differ"))
                }
            })
        } else {
            fs::write(&path, expected)
        };
        result.map_err(|error| {
            io::Error::new(error.kind(), format!("{}: {error}", path.display()))
        })?;
    }
    Ok(())
}

pub(crate) fn quorum_dir() -> io::Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
}

pub(crate) fn dependencies(quorum: &Path, destination: &Path) -> io::Result<()> {
    let baseline = quorum.parent().unwrap().join("contracts/src");
    for (directory, files) in [
        (
            "lib",
            &[
                "Cubic.sol",
                "GoldilocksExt2.sol",
                "GoldilocksExt3.sol",
                "K384.sol",
                "K384Multiproof.sol",
                "OuterFri.sol",
                "RecursiveAir.sol",
            ][..],
        ),
        ("generated", &["P2SpxRecursivePrecomputed.sol"][..]),
    ] {
        fs::create_dir_all(destination.join(directory))?;
        for file in files {
            let source = fs::read_to_string(baseline.join(directory).join(file))?;
            let Some((before, after)) = source.split_once("pragma solidity 0.8.28;") else {
                return Err(io::Error::other(format!(
                    "{file}: unexpected baseline compiler pragma"
                )));
            };
            fs::write(
                destination.join(directory).join(file),
                format!("{before}pragma solidity {SOLC_VERSION};{after}"),
            )?;
        }
    }
    Ok(())
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        fs::create_dir_all(&target)?;
        loop {
            let path = target.join(format!(
                "quorum-codegen-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn runtime(sources: &mut Sources, quartic: bool) -> io::Result<()> {
    let profile = |name: &str| {
        if quartic {
            name.replace("Quorum", "QuorumFp4")
        } else {
            name.to_string()
        }
    };
    let program = if quartic {
        crate::wire::fp4::PROGRAM_ID
    } else {
        PROGRAM_ID
    };
    let scratch = Scratch::new()?;
    let quorum = quorum_dir()?;
    dependencies(&quorum, &scratch.0.join("dependencies"))?;
    let src = scratch.0.join("src");
    let generated = src.join("generated");
    output(&generated, sources, false)?;
    for source in [
        "IQuorumEvaluator.sol",
        "QuorumWire.sol",
        "QuorumTranscriptAndFri.sol",
        "QuorumWrapBinding.sol",
        "QuorumSaltedFri.sol",
    ] {
        let source = profile(source);
        fs::copy(quorum.join("contracts/src").join(&source), src.join(source))?;
    }
    if quartic {
        for source in [
            "QuorumFp4Field.sol",
            "QuorumFp4Air.sol",
            "QuorumFp4WindowEval.sol",
            "QuorumCompact128Fri.sol",
            "QuorumCompact128V2Wire.sol",
            "QuorumCompact128V2Fri.sol",
            "QuorumCompact128V2TranscriptAndFri.sol",
        ] {
            fs::copy(quorum.join("contracts/src").join(source), src.join(source))?;
        }
    }
    fs::write(
        scratch.0.join("foundry.toml"),
        format!(
            "[profile.default]\nsolc = \"{SOLC_VERSION}\"\nevm_version = \"prague\"\nvia_ir = false\noptimizer = true\noptimizer_runs = 10000\nbytecode_hash = \"none\"\ncbor_metadata = false\nremappings = [\"stark-lib/=dependencies/lib/\", \"stark-generated/=dependencies/generated/\"]\n",
        ),
    )?;
    let mut out = format!("{HEADER}library {} {{\n", profile("QuorumRuntime"));
    writeln!(
        out,
        "    bytes32 internal constant PROGRAM_ID = 0x{};\n",
        hex(&program)
    )
    .unwrap();
    fs::write(generated.join(profile(RUNTIME)), format!("{out}}}\n"))?;
    let inspect = |name: &str| -> io::Result<String> {
        let result = Command::new("forge")
            .current_dir(&scratch.0)
            .env("FOUNDRY_CONFIG", "foundry.toml")
            .env("FOUNDRY_PROFILE", "default")
            .args([
                "inspect",
                "--root",
                ".",
                "--offline",
                name,
                "deployedBytecode",
            ])
            .output()
            .map_err(|error| io::Error::new(error.kind(), format!("forge inspect: {error}")))?;
        if !result.status.success() {
            return Err(io::Error::other(format!(
                "forge inspect {name}: {}{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            )));
        }
        let bytecode = String::from_utf8_lossy(&result.stdout);
        let bytecode = bytecode.trim().strip_prefix("0x").unwrap_or("");
        if bytecode.is_empty() || !bytecode.len().is_multiple_of(2) || bytecode.len() / 2 > 24_576 {
            return Err(io::Error::other(format!(
                "{name}: invalid runtime size ({} bytes)",
                bytecode.len() / 2
            )));
        }
        let bytes = (0..bytecode.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&bytecode[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        Ok(hex(&keccak256(&bytes)))
    };
    for (name, constant) in [
        ("QuorumTranscriptAndFri", "TRANSCRIPT_HASH"),
        ("QuorumWrapBinding", "WRAP_BINDING_HASH"),
        ("QuorumWrapAirEval", "WRAP_AIR_HASH"),
        (REC, "REC_HASH"),
        (FOLD, "FOLD_HASH"),
    ]
    .into_iter()
    .chain(quartic.then_some(("QuorumWindowEval", "WINDOW_EVAL_HASH")))
    {
        let name = profile(name);
        writeln!(
            out,
            "    bytes32 internal constant {constant} = 0x{};",
            inspect(&name)?
        )
        .unwrap();
    }
    out.push_str("}\n");
    sources.push((
        if quartic {
            "QuorumFp4Runtime.sol"
        } else {
            RUNTIME
        },
        out,
    ));
    if quartic {
        let hash = inspect("QuorumCompact128V2TranscriptAndFri")?;
        sources.push((
            "QuorumCompact128V2Runtime.sol",
            format!("{HEADER}library QuorumCompact128V2Runtime {{\n    bytes32 internal constant TRANSCRIPT_HASH = 0x{hash};\n}}\n"),
        ));
    }
    Ok(())
}

/// Generate the evaluator sources and deployed runtime pins using local Foundry
/// and Solidity 0.8.30 in offline mode. Checking never writes to the output path.
pub fn generate(dir: &Path, check: bool) -> io::Result<()> {
    let mut sources = sources();
    if check {
        output(dir, &sources, true)?;
    }
    runtime(&mut sources, false)?;
    if !check {
        let quorum = quorum_dir()?;
        dependencies(&quorum, &quorum.join("target/solidity-deps"))?;
    }
    output(dir, &sources, check)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_field::Fp3;

    #[test]
    fn foundry_dot2_matches_codegen() {
        let harness = include_str!("../../../contracts/test/QuorumCodegen.t.sol");
        assert!(harness.contains(DOT2), "refresh the Foundry dot2 harness");
    }

    #[test]
    fn codegen_deterministic_sources_and_check() {
        let scratch = Scratch::new().unwrap();
        let first = scratch.0.join("first");
        let second = scratch.0.join("second");
        let expected = sources();
        assert_eq!(expected.len(), 4);
        assert!(output(&first, &expected, true).is_err());
        assert!(!first.exists());
        output(&first, &expected, false).unwrap();
        output(&second, &sources(), false).unwrap();
        output(&first, &sources(), true).unwrap();

        for (name, source) in &expected {
            assert_eq!(
                fs::read(first.join(name)).unwrap(),
                fs::read(second.join(name)).unwrap()
            );
            assert!(source.contains(&format!("pragma solidity ={SOLC_VERSION};")));

            let path = first.join(name);
            let mut changed = source.as_bytes().to_vec();
            changed.extend(b"\n");
            fs::write(&path, &changed).unwrap();
            let error = output(&first, &expected, true).unwrap_err();
            assert!(error.to_string().contains(name));
            assert_eq!(fs::read(&path).unwrap(), changed);
            fs::write(path, source).unwrap();
        }
        output(&first, &expected, true).unwrap();
    }

    #[test]
    fn codegen_constants_and_evaluator_shape() {
        let generated = sources();
        let [(_, rec), (_, fold), (_, constants), (_, outer)] = generated.as_slice() else {
            panic!("expected three evaluators and the constants library");
        };
        assert_eq!(
            (L1B_BASE_RESIDUALS, FOLD_RESIDUALS, L1B_RESIDUALS),
            (249, 43, 292)
        );
        assert!(rec.contains("Residuals [0, 249)"));
        assert!(fold.contains("Residuals [249, 292)"));
        assert!(rec.contains("A.quotient8(ood, 251,"));
        for source in [rec, fold, constants, outer] {
            for word in source.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                assert!(!matches!(
                    word,
                    "sload"
                        | "sstore"
                        | "tload"
                        | "tstore"
                        | "call"
                        | "staticcall"
                        | "callcode"
                        | "delegatecall"
                ));
            }
        }
        let bytes = |name: &str| -> Vec<u8> {
            let declaration = format!("bytes internal constant {name} =");
            let (_, rest) = constants.split_once(&declaration).unwrap();
            rest.split_once(';')
                .unwrap()
                .0
                .split('"')
                .skip(1)
                .step_by(2)
                .flat_map(|part| {
                    part.as_bytes().as_chunks::<2>().0.iter().map(|digits| {
                        u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap()
                    })
                })
                .collect()
        };
        for (i, capacity) in Capacity::ALL.into_iter().enumerate() {
            let m = capacity.m();
            assert_eq!(
                bytes(&format!("QUORUM_VK_{m}")),
                QUORUM_L1B_PREP_ROOTS[i]
                    .map(u64::to_be_bytes)
                    .as_flattened()
            );
            assert_eq!(
                bytes(&format!("QUORUM_L1B_VK_DIGEST_{m}")),
                QUORUM_L1B_VK_DIGESTS[i]
            );
        }
        assert_eq!(bytes("L1B_NEXT"), L1B_NEXT.map(|i| i as u8));
        assert_eq!(bytes("L2_PREFIX"), l2_prefix::<4>());
        assert!(constants.contains(&format!("PROGRAM_ID = 0x{};", hex(&PROGRAM_ID))));
    }

    fn sample(i: usize) -> Fp3 {
        Fp3(core::array::from_fn(|j| {
            -Fp::from((3 * i + j + 1) as u32).pow(31)
        }))
    }

    fn evaluate_nodes(trace: &Trace, values: &mut Vec<Fp3>) {
        for node in &trace.nodes {
            let value = match *node {
                Expr::Literal(value) => Fp3::from_base(Fp::from_canonical_checked(value).unwrap()),
                Expr::Binary(Op::Add, Reg(a), Reg(b)) => values[a] + values[b],
                Expr::Binary(Op::Sub, Reg(a), Reg(b)) => values[a] - values[b],
                Expr::Binary(Op::Mul, Reg(a), Reg(b)) => values[a] * values[b],
            };
            values.push(value);
        }
    }

    type Lanes = [u128; 3];

    fn field(lanes: Lanes) -> Fp3 {
        Fp3(lanes.map(Fp::from_u128_reduced))
    }

    fn lanes(value: Fp3) -> Lanes {
        value.0.map(|v| u128::from(v.as_u64()))
    }

    // Evaluate one scheduled expression on separate lanes. This also rejects
    // every borrow and every sum that would leave its 85-bit lane.
    fn expression(input: &mut &str, memory: &BTreeMap<usize, Lanes>) -> Lanes {
        let text = *input;
        let (name, mut rest) = text.split_at(text.find(['(', ',', ')']).unwrap_or(text.len()));
        if !rest.starts_with('(') {
            *input = rest;
            return match name {
                "pad" => [P.into(); 3],
                _ => [name.parse().unwrap(), 0, 0],
            };
        }
        let mut args = Vec::new();
        while !rest.starts_with(')') {
            rest = &rest[1..];
            args.push(expression(&mut rest, memory));
        }
        *input = &rest[1..];
        let value: Lanes = match (name, args.as_slice()) {
            ("mload", &[[at, ..]]) => memory[&usize::try_from(at).unwrap()],
            ("shl", &[[170, ..], value]) => value,
            ("shl", &[[bits, ..], value]) => value.map(|v| v << bits),
            ("add", &[a, b]) => core::array::from_fn(|i| a[i] + b[i]),
            ("sub", &[a, b]) => core::array::from_fn(|i| a[i].checked_sub(b[i]).unwrap()),
            ("reduce", &[a]) => lanes(field(a)),
            ("scale", &[a, k]) => lanes(field(a) * field(k)),
            ("square", &[a]) => lanes(field(a) * field(a)),
            ("times", &[a, b]) => lanes(field(a) * field(b)),
            ("dot2", &[a, b, c, d]) => lanes(field(a) * field(b) + field(c) * field(d)),
            _ => panic!("unexpected scheduled operation {name}"),
        };
        assert!(value.iter().all(|&v| v < 1 << 85));
        value
    }

    fn check_schedule(trace: &Trace, residuals: &[Reg], expect_dot2: bool) {
        let mut values: Vec<_> = (0..INPUTS).map(sample).collect();
        evaluate_nodes(trace, &mut values);
        let (code, _, uses) = schedule(trace, residuals, INPUTS, INPUTS + residuals.len());
        if expect_dot2 {
            assert!(code.contains("dot2("));
        }
        // An input missing from the use counts is also missing from memory.
        let mut memory: BTreeMap<_, _> = (0..INPUTS)
            .filter(|&i| uses[i] != 0)
            .map(|i| (addr(i), lanes(values[i])))
            .collect();
        let mut lines = code.lines().map(str::trim);
        assert_eq!(lines.next(), Some("let pad := wide(P,P,P)"));
        for line in lines {
            let store = line.strip_prefix("mstore(").unwrap();
            let (at, mut value) = store.strip_suffix(')').unwrap().split_once(',').unwrap();
            let result = expression(&mut value, &memory);
            assert!(value.is_empty());
            memory.insert(at.parse().unwrap(), result);
        }
        for (i, &Reg(reg)) in residuals.iter().enumerate() {
            assert_eq!(field(memory[&addr(INPUTS + i)]), values[reg]);
        }
    }

    #[test]
    fn codegen_schedule_matches_symbolic_residuals() {
        let trace = circuit();
        check_schedule(&trace, &trace.residuals[TAPS..L1B_BASE_RESIDUALS], true);
        check_schedule(&trace, &trace.residuals[L1B_BASE_RESIDUALS..], false);
        let trace = wrap_trace();
        check_schedule(&trace, &trace.residuals[WRAP_PHASE_RESIDUALS..], true);
    }

    fn check_residuals<const M: usize>(trace: &Trace) {
        let air = QuorumL1bAir::<M>::new().unwrap();
        let mut values: Vec<_> = (0..INPUTS).map(sample).collect();
        values[GROUPS] = Fp3::from_base(Fp::from(M as u32));
        values[LAST_X] = Fp3::from_base(Fp::from_canonical_checked(last_x(M)).unwrap());
        let mut native = Vec::new();
        air.eval_constraints(
            Frame {
                x: values[Z],
                current: &values[..QUOTIENT_START],
                next: &values[NEXT_START..L1B_OOD],
                public: &[],
                challenges: [values[GAMMA], values[BETA]],
                public_eval: values[PUBLIC_EVAL],
            },
            |value| native.push(value),
        );
        evaluate_nodes(trace, &mut values);
        let compiled: Vec<_> = trace.residuals.iter().map(|&Reg(i)| values[i]).collect();
        assert_eq!(compiled, native);

        let alpha = sample(INPUTS);
        let horner = |residuals: &[Fp3]| {
            residuals
                .iter()
                .rev()
                .fold(Fp3::ZERO, |sum, &value| sum * alpha + value)
        };
        let (base, fold) = compiled.split_at(L1B_BASE_RESIDUALS);
        let weighted = native
            .iter()
            .enumerate()
            .fold(Fp3::ZERO, |sum, (i, &v)| sum + v * alpha.pow(i as u64));
        assert_eq!(horner(base) + alpha.pow(249) * horner(fold), weighted);
    }

    #[test]
    fn codegen_symbolic_residuals_match_native_air() {
        let trace = circuit();
        check_residuals::<4>(&trace);
        check_residuals::<16>(&trace);
        check_residuals::<32>(&trace);
    }
}
