//! Compile the native slot to QuorumFp4Air's topologically ordered register format.
//! The register interner follows quorum-prover/src/codegen.rs.
use super::*;
use pq_field::Fp4;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fmt::Write,
    fs, io,
    ops::{Add, Mul, Sub},
    path::Path,
};
type AirL2 = MergeWrapAir<'static>;
const OOD: usize = stark_core::ood_len_ext::<AirL2, Fp4>();
const Z: usize = OOD + 118;
const PUBLIC_START: usize = Z + 3;
const VK: usize = PUBLIC_START + WORDS;
const GEOMETRY: usize = VK + 12;
const INPUTS: usize = GEOMETRY + 3;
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
        TRACE.with_borrow_mut(|trace| trace.intern(Expr::Literal(value.as_u64())))
    }
}

fn trace() -> Trace {
    TRACE.set(Trace::default());
    // Map the exact 118 chip taps to A.poseidon(r,false). The AIR still
    // emits every tap residual using the committed wire as the next input.
    p2w12_chip::run(core::array::from_fn(Reg), |i, Reg(id)| {
        TRACE.with_borrow_mut(|t| {
            let expr = t.nodes[id - INPUTS];
            assert_eq!(t.ids.insert(expr, Reg(OOD + i - 12)), Some(Reg(id)));
        });
        Reg(i)
    });
    let frame = Frame {
        x: Reg(Z),
        current: &core::array::from_fn::<_, 354, _>(Reg),
        next: &core::array::from_fn::<_, 51, _>(|i| Reg(361 + i)),
        challenges: [Reg(Z + 1), Reg(Z + 2)],
        public: &[],
        public_eval: Reg::default(),
    };
    MergeWrapAir::evaluate(
        Geometry {
            slots: Reg::lift(Fp::ONE),
            last_x: Reg(GEOMETRY),
            child_bits: Reg(GEOMETRY + 1),
            low: LowBits::Register(Reg(GEOMETRY + 2)),
        },
        &frame,
        &core::array::from_fn::<_, WORDS, _>(|i| Reg(PUBLIC_START + i)),
        &core::array::from_fn(|i| Reg(VK + i)),
        &core::array::from_fn(|i| Reg(VK + 6 + i)),
        &mut |v| TRACE.with_borrow_mut(|t| t.residuals.push(v)),
    );
    let t = TRACE.take();
    assert_eq!(t.residuals.len(), AirL2::NUM_CONSTRAINTS);
    t
}

struct Program {
    constants: Vec<u64>,
    ops: Vec<u32>,
    outputs: Vec<u16>,
}
fn compile() -> Program {
    let t = trace();
    let mut live = vec![false; INPUTS + t.nodes.len()];
    for &Reg(i) in &t.residuals {
        live[i] = true;
    }
    for (i, node) in t.nodes.iter().enumerate().rev() {
        if live[INPUTS + i]
            && let Expr::Binary(_, Reg(a), Reg(b)) = *node
        {
            live[a] = true;
            live[b] = true;
        }
    }
    let mut map: Vec<_> = (0..live.len()).collect();
    let mut constants = Vec::new();
    let mut ops = Vec::new();
    for (i, &node) in t.nodes.iter().enumerate() {
        if live[INPUTS + i]
            && let Expr::Literal(v) = node
        {
            map[INPUTS + i] = INPUTS + constants.len();
            constants.push(v);
        }
    }
    let start = INPUTS + constants.len();
    let scalar = |j| (INPUTS..start).contains(&j);
    for (i, &node) in t.nodes.iter().enumerate() {
        if live[INPUTS + i]
            && let Expr::Binary(op, Reg(a), Reg(b)) = node
        {
            let dst = start + ops.len();
            map[INPUTS + i] = dst;
            let (a, b) = (map[a], map[b]);
            assert!(a < dst && b < dst && dst < 32768);
            let (op, x, y) = match op {
                Op::Add => (0, a, b),
                Op::Sub => (1, a, b),
                Op::Mul if scalar(b) => (3, a, b),
                Op::Mul if scalar(a) => (3, b, a),
                Op::Mul => (2, a, b),
            };
            ops.push((op << 30) | ((x as u32) << 15) | y as u32);
        }
    }
    let outputs = t.residuals.iter().map(|r| map[r.0] as u16).collect();
    Program {
        constants,
        ops,
        outputs,
    }
}

fn data(out: &mut String, name: &str, bytes: impl Iterator<Item = u8>) {
    write!(out, "    bytes internal constant {name} =").unwrap();
    for chunk in bytes.collect::<Vec<_>>().chunks(48) {
        out.push_str("\n        hex\"");
        for byte in chunk {
            write!(out, "{byte:02x}").unwrap();
        }
        out.push('"');
    }
    out.push_str(";\n");
}

pub fn solidity() -> String {
    assert_eq!(
        (MAIN_WIDTH, FIXED_WIDTH, AUX_START, BITS, OOD, Z, INPUTS),
        (278, 71, 349, 214, 412, 530, 650)
    );
    assert_eq!(
        (AirL2::AUX_COLS, AirL2::MAX_DEGREE, AirL2::NEXT_COLS.len()),
        (5, 8, 51)
    );
    assert_eq!(AirL2::NEXT_COLS[50], AUX_START);
    assert!(AirL2::NEXT_COLS[..50].iter().all(|&x| x < MAIN_WIDTH));
    let p = compile();
    let mut out = String::from(
        r#"// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

// Generated by quorum-merge. Run the codegen example to regenerate.
import {QuorumFp4Air as A} from "../../contracts/src/QuorumFp4Air.sol";
import {QuorumFp4Field as F} from "../../contracts/src/QuorumFp4Field.sol";

// forgefmt: disable-start
library MergeLayout {
"#,
    );
    data(
        &mut out,
        "NEXT",
        AirL2::NEXT_COLS[..50]
            .iter()
            .flat_map(|&v| (v as u16).to_be_bytes()),
    );
    for i in [12, 15] {
        let w = root(1 << i);
        writeln!(
            out,
            "    uint256 internal constant ROOT_{i} = {};",
            w.as_u64()
        )
        .unwrap();
        writeln!(
            out,
            "    uint256 internal constant LAST_{i} = {};",
            w.inv().unwrap().as_u64()
        )
        .unwrap();
    }
    out.push_str("}\n\ncontract MergeTreeL2AirEval {\n");
    writeln!(
        out,
        "    uint256 private constant WORDS = {};",
        INPUTS + p.constants.len() + p.ops.len()
    )
    .unwrap();
    data(
        &mut out,
        "LITERALS",
        p.constants.into_iter().flat_map(u64::to_be_bytes),
    );
    data(
        &mut out,
        "OPS",
        p.ops.into_iter().flat_map(u32::to_be_bytes),
    );
    data(
        &mut out,
        "OUTPUTS",
        p.outputs.into_iter().flat_map(u16::to_be_bytes),
    );
    out.push_str(r#"
    // The pinned verifier checks all field encodings and supplies the trusted
    // geometry and child key. The public words are followed by 12 key limbs.
    function evaluate(bytes calldata ood, bytes calldata words, uint256[4] calldata challenges, bool smoke)
        external pure returns (bool)
    {
        if (ood.length != 13184 || words.length != 912) return false;
        uint256[] memory r = new uint256[](WORDS);
        assembly ("memory-safe") { calldatacopy(add(r, 32), ood.offset, 4160) }
        A.poseidon(r, false);
        assembly ("memory-safe") {
            let base := add(r, 32)
            // Move taps out of the shared evaluator's scratch registers.
            mcopy(add(base, 13184), add(base, 10016), 3776)
            calldatacopy(base, ood.offset, 13184)
            calldatacopy(add(base, 16960), challenges, 96)
            let dst := add(base, 17056)
            for { let j := 0 } lt(j, 912) { j := add(j, 8) } {
                mstore(dst, shl(192, shr(192, calldataload(add(words.offset, j)))))
                dst := add(dst, 32)
            }
        }
        r[647] = F.fromBase(smoke ? MergeLayout.LAST_12 : MergeLayout.LAST_15);
        uint256 bits = smoke ? 17 : 21;
        r[648] = F.fromBase(bits);
        for (uint256 i = bits; i != 0;) {
            r[649] = F.add(F.add(r[649], r[649]), r[214 + --i]);
        }
        uint256 lhs = A.run(r, challenges[3], 650, LITERALS, OPS, OUTPUTS);
        uint256 zn = F.pow(r[530], smoke ? 4096 : 32768);
        uint256 q;
        for (uint256 i = 361; i > 354;) q = F.add(F.mul(q, zn), r[--i]);
        return lhs == F.mul(q, F.sub(zn, F.ONE));
    }
}
// forgefmt: disable-end
"#);
    out
}

pub fn generate(check: bool) -> io::Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/merge-tree-l2/MergeTreeL2AirEval.sol");
    let source = solidity();
    if check {
        if fs::read_to_string(path)? != source {
            return Err(io::Error::other("stale MergeTreeL2AirEval.sol"));
        }
        Ok(())
    } else {
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, source)
    }
}

#[test]
fn checked_in_evaluator_matches() {
    generate(true).unwrap();
}

/// Check every residual before alpha batching, including profile-dependent
/// draw packing. Non-base samples exercise all four lanes of the VM.
#[test]
fn program_matches_air() {
    let program = compile();
    for profile in [Profile::Smoke, Profile::Compact, Profile::Research] {
        let mut r: Vec<_> = (0..INPUTS)
            .map(|i| Fp4(core::array::from_fn(|j| Fp::from((4 * i + j + 1) as u32))))
            .collect();
        p2w12_chip::run(core::array::from_fn(|i| r[i]), |i, v| {
            r[OOD + i - 12] = v;
            r[i]
        });
        let bits = (4 * profile.period() * profile.params(false).blowup).ilog2() as usize;
        let lift = Fp4::from_base;
        r[GEOMETRY] = lift(root(profile.period()).inv().unwrap());
        r[GEOMETRY + 1] = lift(fp(bits as u64));
        r[GEOMETRY + 2] = pack(&r[BITS..BITS + bits]);
        let mut expected = Vec::new();
        MergeWrapAir::evaluate(
            Geometry {
                last_x: r[GEOMETRY],
                slots: Fp4::ONE,
                child_bits: r[GEOMETRY + 1],
                low: LowBits::Pack(bits),
            },
            &Frame {
                x: r[Z],
                current: &r[..354],
                next: &r[361..OOD],
                public: &[],
                challenges: [r[Z + 1], r[Z + 2]],
                public_eval: Fp4::ZERO,
            },
            &r[PUBLIC_START..VK],
            r[VK..VK + 6].try_into().unwrap(),
            r[VK + 6..GEOMETRY].try_into().unwrap(),
            &mut |v| expected.push(v),
        );
        r.extend(program.constants.iter().map(|&v| lift(fp(v))));
        for &op in &program.ops {
            let a = r[((op >> 15) & 32767) as usize];
            let b = r[(op & 32767) as usize];
            r.push(match op >> 30 {
                0 => a + b,
                1 => a - b,
                2 => a * b,
                3 => a.mul_base(b.0[0]),
                _ => unreachable!(),
            });
        }
        let actual: Vec<_> = program.outputs.iter().map(|&i| r[i as usize]).collect();
        assert_eq!(actual, expected);
    }
}
