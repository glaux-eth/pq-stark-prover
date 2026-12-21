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
const HEADER: &str = "// SPDX-License-Identifier: MIT\npragma solidity =0.8.30;\n\n";
const CUBIC: &str = include_str!("../../../../xtask/src/cubic.yul");
const POSEIDON: &str = include_str!("../../../../xtask/src/poseidon.yul");
const HORNER: &str = include_str!("../../../../xtask/src/residuals.yul");
const RECURSIVE_AIR: &str = include_str!("../../../../contracts/src/lib/RecursiveAir.sol");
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
const REC: &str = "QuorumRecAirEval";
const FOLD: &str = "QuorumFoldEval";
const PRECOMPUTED: &str = "QuorumPrecomputed.sol";
const RUNTIME: &str = "QuorumRuntime.sol";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Reg(usize);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Op {
    Add,
    Sub,
    Mul,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Expr {
    Literal(u64),
    Binary(Op, Reg, Reg),
}

#[derive(Default)]
struct Trace {
    nodes: Vec<Expr>,
    ids: BTreeMap<Expr, Reg>,
    lifts: Vec<u64>,
    dynamic: BTreeMap<usize, Reg>,
    residuals: Vec<Reg>,
}

thread_local! {
    static TRACE: RefCell<Trace> = RefCell::default();
}

impl Trace {
    fn intern(&mut self, expr: Expr) -> Reg {
        *self.ids.entry(expr).or_insert_with(|| {
            let reg = Reg(INPUTS + self.nodes.len());
            self.nodes.push(expr);
            reg
        })
    }

    fn literal(&self, reg: Reg) -> Option<u64> {
        match reg.0.checked_sub(INPUTS).map(|i| self.nodes[i]) {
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

fn poseidon_taps(out: &mut String, wrap: bool) {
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
            3 => format!("add({v},shl(1,{v}))"),
            4 => format!("shl(2,{v})"),
            d if d == P - 2 => format!("sub(shr(3,BIAS_32P),shl(1,{v}))"),
            d if d == P - 3 => format!("sub(shr(3,BIAS_32P),add({v},shl(1,{v})))"),
            d if d == P - 4 => format!("sub(shr(3,BIAS_32P),shl(2,{v}))"),
            _ => format!("scale({v},{d})"),
        };
        writeln!(
            diagonal,
            "                    mstore(add(p,{offset}),add(total,{term}))"
        )
        .unwrap();
    }
    out.push_str(
        &POSEIDON
            .replace("@SUM@", &total)
            .replace("@DIAG@", diagonal.trim_end()),
    );
    if wrap {
        out.push_str("            function save(d,v,g) { mstore(d,add(mload(d),times(g,v))) }\n");
        writeln!(
            out,
            "            {{
                let base := 160
                let p := {}
                let dst := {}
                let rc := add(rounds,32)
                mcopy(p,base,384)
                mix(p)",
            addr(INPUTS + QuorumWrapAir::<4>::NUM_CONSTRAINTS),
            addr(INPUTS)
        )
        .unwrap();
        let next = 32 * (QuorumWrapAir::<4>::MAIN_COLS + 8);
        let phase = next + 32 * QuorumWrapAir::<4>::NEXT_COLS.len();
        writeln!(
            out,
            "                let taps := add(base,384)
                let shifted := add(base,{next})
                let phases := add(base,{phase})
                let g := mload(phases)
                full(p,rc)
                capture(p,taps,dst,g)
                full(p,add(rc,96))
                capture(p,add(taps,384),add(dst,384),g)
                full(p,add(rc,192))
                capture(p,shifted,add(dst,768),g)
                g := mload(add(phases,32))
                mcopy(p,base,384)
                full(p,add(rc,288))
                capture(p,taps,dst,g)
                partial(p,add(rc,384),add(taps,384),add(dst,384),12,g)
                capture(p,shifted,add(dst,768),g)
                g := mload(add(phases,64))
                mcopy(p,base,384)
                partial(p,add(rc,480),taps,dst,10,g)
                full(p,add(rc,560))
                capture(p,add(taps,320),add(dst,320),g)
                full(p,add(rc,656))
                capture(p,shifted,add(dst,768),g)
                g := mload(add(phases,96))
                mcopy(p,base,384)
                full(p,add(rc,752))
                capture(p,taps,dst,g)
                full(p,add(rc,848))
                capture(p,add(taps,384),add(dst,384),g)"
        )
        .unwrap();
        out.push_str("            }\n");
        return;
    }
    out.push_str("            function save(d,v,unused) { mstore(d,v) }\n");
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
                    capture(p,add({},j),add(dst,j),0)
                    rc := add(rc,96)
                }}
                partial(p,rc,{},add(dst,1536),22,0)
                rc := add(rc,176)
                for {{let j := 0}} lt(j,1536) {{j := add(j,384)}} {{
                    full(p,rc)
                    capture(p,add({},j),add(add(dst,2240),j),0)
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

// Lower the live arithmetic to baseline 85-bit lanes. Bounds count multiples
// of P per lane. One subtraction bias per lane prevents cross-lane borrows.
fn schedule(
    trace: &Trace,
    residuals: &[Reg],
    first_residual: usize,
    scratch: usize,
) -> (String, usize) {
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
        .map(|i| (format!("mload({})", addr(i)), 1u32, 0))
        .collect();
    let mut words = scratch;
    for (i, node) in trace.nodes.iter().enumerate() {
        let value = match *node {
            _ if uses[INPUTS + i] == 0 => (String::new(), 0, 0),
            Expr::Literal(value) => (format!("shl(170,{value})"), 1, 0),
            Expr::Binary(op, a, b) => {
                let (x, x_bound, x_cost) = &values[a.0];
                let (y, y_bound, y_cost) = &values[b.0];
                let (expr, bound) = match op {
                    Op::Add if x_bound + y_bound <= 1 << 21 => {
                        (format!("add({x},{y})"), x_bound + y_bound)
                    }
                    Op::Add => (format!("add(reduce({x}),reduce({y}))"), 2),
                    Op::Sub if x_bound + y_bound.next_power_of_two() <= 1 << 21 => (
                        format!(
                            "sub(add({x},shl({},pad)),{y})",
                            y_bound.next_power_of_two().ilog2()
                        ),
                        x_bound + y_bound.next_power_of_two(),
                    ),
                    Op::Sub => (format!("sub(add(reduce({x}),pad),reduce({y}))"), 2),
                    Op::Mul => {
                        let expr = match (trace.literal(a), trace.literal(b)) {
                            (Some(k), _) => format!("scale({y},{k})"),
                            (_, Some(k)) => format!("scale({x},{k})"),
                            _ if a == b => format!("square({x})"),
                            _ => format!("times({x},{y})"),
                        };
                        (expr, 1)
                    }
                };
                let cost = 1 + x_cost + y_cost;
                if uses[INPUTS + i] == 1 && cost <= 3 {
                    (expr, bound, cost)
                } else {
                    let ptr = addr(words);
                    writeln!(code, "            mstore({ptr},{expr})").unwrap();
                    words += 1;
                    (format!("mload({ptr})"), bound, 0)
                }
            }
        };
        values.push(value);
    }
    for (i, &Reg(reg)) in residuals.iter().enumerate() {
        let (expr, _, _) = &values[reg];
        writeln!(
            code,
            "            mstore({},{expr})",
            addr(first_residual + i)
        )
        .unwrap();
    }
    (code, words)
}

fn evaluator(trace: &Trace, base: bool) -> String {
    let (name, start, end, taps) = if base {
        (REC, 0, L1B_BASE_RESIDUALS, TAPS)
    } else {
        (FOLD, L1B_BASE_RESIDUALS, L1B_RESIDUALS, 0)
    };
    let residual_count = end - start;
    let (code, words) = schedule(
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
    }
    out.push_str(
        "    function evaluate(
        bytes calldata context,
        uint256 m,
        uint256 gamma,
        uint256 beta,
        uint256 alpha,
        uint256 z,
",
    );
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
    writeln!(
        out,
        "        uint256[] memory r = new uint256[]({words});
        A.prepare(r, context, m, z, gamma, beta, publicEval);"
    )
    .unwrap();
    if base {
        out.push_str("        base = _evaluate(r, alpha);\n");
    } else {
        out.push_str("        return A.checkFold(base, _evaluate(r, alpha), rhs, alpha);\n");
    }

    out.push_str(
        "    }

    // forgefmt: disable-start
",
    );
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
    out.push_str("            if iszero(eq(registers,128)) { revert(0,0) }\n");
    if base {
        poseidon_taps(&mut out, false);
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
    out.push_str(&HORNER.replace("10784", &addr(INPUTS).to_string()));
    out.push_str("            }\n        }\n    }\n    // forgefmt: disable-end\n}\n");
    out
}

fn wrap_evaluator() -> String {
    type Wrap = QuorumWrapAir<4>;
    let ood = quorum_zk::stark::ood_len::<Wrap>();
    let shift = Wrap::MAIN_COLS + quorum_zk::CHUNKS;
    let count = Wrap::NUM_CONSTRAINTS;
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
    assert_eq!(trace.residuals.len(), count);
    // The first 36 residuals are the phase-gated Poseidon chip. Lower those
    // with the same native round kernels as L1b, then schedule the live DAG.
    let (code, words) = schedule(
        &trace,
        &trace.residuals[36..],
        INPUTS + 36,
        INPUTS + count + 12,
    );
    let mut out = format!(
        r#"{HEADER}import {{QuorumPrecomputed as A}} from "./QuorumPrecomputed.sol";
import {{GoldilocksExt3 as F}} from "stark-lib/GoldilocksExt3.sol";

contract QuorumWrapAirEval {{
    // forgefmt: disable-start
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant WIDE = 0x1fffffffffffffffffffff;
    uint256 private constant BIAS_32P = 0x7fffffff80000000800003fffffffc0000000400001fffffffe000000020;
    function evaluate(uint256[119] calldata binding, bytes calldata ood, uint256 z, uint256 alpha)
        external pure returns (bool)
    {{
        if (ood.length != {} || uint64(z) == 0 || !F.isCanonical(z) || !F.isCanonical(alpha)) return false;
        uint256[] memory registers = new uint256[]({words});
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
{CUBIC}            if iszero(eq(registers,128)) {{ revert(0,0) }}
"#,
        24 * ood,
        32 * (ood + 1),
        Wrap::MAIN_COLS
    );
    poseidon_taps(&mut out, true);
    out.push_str(&code);
    writeln!(
        out,
        "            alpha := expand(alpha)\n            {{ let ptr := {}",
        addr(INPUTS + count)
    )
    .unwrap();
    out.push_str(&HORNER.replace("10784", &addr(INPUTS).to_string()));
    out.push_str("            }\n        }\n    }\n    // forgefmt: disable-end\n}\n");
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn data(out: &mut String, name: &str, bytes: &[u8]) {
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

    let ood_end = wrap::CONTEXT_BYTES - 8 - 24 * quorum_air::l1b::L1_PARAMS.final_len;
    let ood_start = ood_end - 24 * L1B_OOD;
    let [last4, last16, last32] = [4, 16, 32].map(last_x);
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
        r[{LAST_X}] = uint256(m == 4 ? 0x{last4:016x} : m == 16 ? 0x{last16:016x} : 0x{last32:016x}) << 170;
    }}
"
    )
    .unwrap();
    for name in ["squareN", "wide", "loadWide", "quotient"] {
        let signature = format!("    function {name}(");
        let start = RECURSIVE_AIR.find(&signature).unwrap();
        let body = &RECURSIVE_AIR[start..];
        let end = body.find("\n    }\n").unwrap() + "\n    }\n".len();
        let helper=body[..end].replace("function quotient(","function quotient8(")
 .replace("add(begin, 144)","add(begin, 168)")
 .replace("for { let src := ood.offset } lt(src, add(ood.offset, ood.length))", "let src := ood.offset\n            let end := add(src, ood.length)\n            for {} iszero(gt(add(src, 96), end))")
 .replace("d := add(d, 128)\n            }","d := add(d, 128)\n            }\n            for {} lt(src, end) { src := add(src, 24) } {\n                mstore(d, open(src))\n                d := add(d, 32)\n            }");
        out.push_str(&helper);
        out.push('\n');
    }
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

type Sources = Vec<(&'static str, String)>;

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

fn output(dir: &Path, sources: &Sources, check: bool) -> io::Result<()> {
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

fn quorum_dir() -> io::Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
}

fn dependencies(quorum: &Path, destination: &Path) -> io::Result<()> {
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

fn runtime(sources: &Sources) -> io::Result<String> {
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
        fs::copy(quorum.join("contracts/src").join(source), src.join(source))?;
    }
    fs::write(
        scratch.0.join("foundry.toml"),
        format!(
            "[profile.default]\nsolc = \"{SOLC_VERSION}\"\nevm_version = \"prague\"\nvia_ir = false\noptimizer = true\noptimizer_runs = 10000\nbytecode_hash = \"none\"\ncbor_metadata = false\nremappings = [\"stark-lib/=dependencies/lib/\", \"stark-generated/=dependencies/generated/\"]\n",
        ),
    )?;
    let mut out = format!("{HEADER}library QuorumRuntime {{\n");
    writeln!(
        out,
        "    bytes32 internal constant PROGRAM_ID = 0x{};\n",
        hex(&PROGRAM_ID)
    )
    .unwrap();
    fs::write(generated.join(RUNTIME), format!("{out}}}\n"))?;
    for (name, constant) in [
        ("QuorumTranscriptAndFri", "TRANSCRIPT_HASH"),
        ("QuorumWrapBinding", "WRAP_BINDING_HASH"),
        ("QuorumWrapAirEval", "WRAP_AIR_HASH"),
        (REC, "REC_HASH"),
        (FOLD, "FOLD_HASH"),
    ] {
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
        writeln!(
            out,
            "    bytes32 internal constant {constant} = 0x{};",
            hex(&keccak256(&bytes))
        )
        .unwrap();
    }
    out.push_str("}\n");
    Ok(out)
}

/// Generate the evaluator sources and deployed runtime pins using local Foundry
/// and Solidity 0.8.30 in offline mode. Checking never writes to the output path.
pub fn generate(dir: &Path, check: bool) -> io::Result<()> {
    let mut sources = sources();
    if check {
        output(dir, &sources, true)?;
    }
    sources.push((RUNTIME, runtime(&sources)?));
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
        for node in &trace.nodes {
            let value = match *node {
                Expr::Literal(value) => Fp3::from_base(Fp::from_canonical_checked(value).unwrap()),
                Expr::Binary(Op::Add, Reg(a), Reg(b)) => values[a] + values[b],
                Expr::Binary(Op::Sub, Reg(a), Reg(b)) => values[a] - values[b],
                Expr::Binary(Op::Mul, Reg(a), Reg(b)) => values[a] * values[b],
            };
            values.push(value);
        }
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
