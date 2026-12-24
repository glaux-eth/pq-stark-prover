//! Deterministic symbolic DAG compiler for `quorum/examples/lean-xmss-stark-l2/LeanXmssL2AirEval.sol`.
//!
//! Compiles all 242 quartic (`Fp4`) constraints of `LeanXmssL2Air` into a compact topologically
//! ordered register VM (`0 = add`, `1 = sub`, `2 = mul`, `3 = scale_base`) with specialized
//! Poseidon2-W12 S-box precomputation (`118` tap registers) and supports `--check` parity verification.

use crate::{
    engine::{L2_FIXED_WIDTH, L2_PERIOD, LeanXmssL2Air, MAIN_WIDTH, ProverContext},
    fp,
    wire::L2_OOD_LEN,
};
use air::Field;
use core::{
    cell::RefCell,
    ops::{Add, Mul, Sub},
};
use pq_field::{Fp, Fp4};
use pq_hash::poseidon2_w12 as p2;
use stark_core::{Air, Frame, Scalar, root};
use std::{collections::BTreeMap, fmt::Write, fs, io, path::Path};

pub const BASE_INPUTS: usize = L2_OOD_LEN + 4; // 289 OOD + (z, gamma, beta, publicEval) = 293
pub const POSEIDON_TAPS: usize = 118;
pub const VM_INPUTS: usize = BASE_INPUTS + POSEIDON_TAPS; // 411
pub const WIDTH: usize = MAIN_WIDTH + L2_FIXED_WIDTH + 7; // 250
pub const SPLIT: usize = WIDTH + 7; // 257

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum BinOp {
    Add,
    Sub,
    Mul,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Expr {
    Literal(u64),
    Binary(BinOp, usize, usize),
}

#[derive(Default)]
struct Trace {
    nodes: Vec<Expr>,
    ids: BTreeMap<Expr, usize>,
    residuals: Vec<usize>,
}

impl Trace {
    fn intern(&mut self, expr: Expr) -> usize {
        if let Some(&id) = self.ids.get(&expr) {
            return id;
        }
        let id = BASE_INPUTS + self.nodes.len();
        self.nodes.push(expr);
        self.ids.insert(expr, id);
        id
    }
}

#[derive(Clone, Copy)]
struct Sym<'a> {
    trace: Option<&'a RefCell<Trace>>,
    id: usize,
    lit: Fp,
}

impl Default for Sym<'_> {
    fn default() -> Self {
        Self::lift(Fp::ZERO)
    }
}

impl Field for Sym<'_> {
    fn lift(x: Fp) -> Self {
        Self {
            trace: None,
            id: 0,
            lit: x,
        }
    }
}

impl<'a> Sym<'a> {
    fn input(trace: &'a RefCell<Trace>, id: usize) -> Self {
        Self {
            trace: Some(trace),
            id,
            lit: Fp::ZERO,
        }
    }

    fn resolve(self, trace: &'a RefCell<Trace>) -> usize {
        if self.trace.is_some() {
            self.id
        } else {
            trace.borrow_mut().intern(Expr::Literal(self.lit.as_u64()))
        }
    }

    fn binary(self, rhs: Self, op: BinOp, fold: impl FnOnce(Fp, Fp) -> Fp) -> Self {
        let Some(trace) = self.trace.or(rhs.trace) else {
            return Self::lift(fold(self.lit, rhs.lit));
        };
        if self.trace.is_none() && self.lit == Fp::ZERO {
            if op == BinOp::Add {
                return rhs;
            }
            if op == BinOp::Mul {
                return Self::lift(Fp::ZERO);
            }
        }
        if rhs.trace.is_none() && rhs.lit == Fp::ZERO {
            match op {
                BinOp::Add | BinOp::Sub => return self,
                BinOp::Mul => return Self::lift(Fp::ZERO),
            }
        }
        if self.trace.is_none() && self.lit == Fp::ONE && op == BinOp::Mul {
            return rhs;
        }
        if rhs.trace.is_none() && rhs.lit == Fp::ONE && op == BinOp::Mul {
            return self;
        }
        let a = self.resolve(trace);
        let b = rhs.resolve(trace);
        let expr = match op {
            BinOp::Add | BinOp::Mul if a > b => Expr::Binary(op, b, a),
            _ => Expr::Binary(op, a, b),
        };
        let id = trace.borrow_mut().intern(expr);
        Self {
            trace: Some(trace),
            id,
            lit: Fp::ZERO,
        }
    }
}

impl Add for Sym<'_> {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        self.binary(rhs, BinOp::Add, |a, b| a + b)
    }
}

impl Sub for Sym<'_> {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        self.binary(rhs, BinOp::Sub, |a, b| a - b)
    }
}

impl Mul for Sym<'_> {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        self.binary(rhs, BinOp::Mul, |a, b| a * b)
    }
}

/// Evaluate the 118 Poseidon2-W12 S-box outputs matching `LeanXmssL2AirEval._poseidon`.
pub fn poseidon_taps<F: Field>(input: &[F]) -> Vec<F> {
    fn mix<F: Field>(s: [F; 12]) -> [F; 12] {
        let b: [F; 12] = core::array::from_fn(|i| {
            let k = i & !3;
            let next = s[k + (i + 1) % 4];
            s[k] + s[k + 1] + s[k + 2] + s[k + 3] + s[i] + next + next
        });
        core::array::from_fn(|i| {
            let j = i % 4;
            b[i] + b[j] + b[j + 4] + b[j + 8]
        })
    }
    let lift = |v| F::lift(fp(v));
    let seventh = |x: F| {
        let y = x * x;
        y * y * (y * x)
    };
    let mut out = Vec::with_capacity(POSEIDON_TAPS);
    let mut state = mix(input[..12].try_into().unwrap());
    for r in p2::EXTERNAL_INITIAL {
        state = mix(core::array::from_fn(|i| seventh(state[i] + lift(r[i]))));
        out.extend(state);
        state.copy_from_slice(&input[out.len()..out.len() + 12]);
    }
    for (i, c) in p2::INTERNAL.into_iter().enumerate() {
        out.push(seventh(state[0] + lift(c)));
        state[0] = input[60 + i];
        let sum = state.into_iter().fold(F::default(), |a, b| a + b);
        state = core::array::from_fn(|k| sum + state[k] * lift(p2::DIAG[k]));
    }
    for (i, r) in p2::EXTERNAL_FINAL.into_iter().enumerate() {
        state = mix(core::array::from_fn(|k| seventh(state[k] + lift(r[k]))));
        out.extend(state);
        let start = 82 + 12 * i;
        state.copy_from_slice(&input[start..start + 12]);
    }
    assert_eq!(out.len(), POSEIDON_TAPS);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledProgram {
    pub inputs: usize,
    pub constants: Vec<u64>,
    pub ops: Vec<u32>,
    pub outputs: Vec<u16>,
}

impl CompiledProgram {
    pub fn total_words(&self) -> usize {
        self.inputs + self.constants.len() + self.ops.len()
    }

    /// Execute the exact Solidity register VM in Rust for cross-checking against `eval_constraints`.
    pub fn execute(&self, base_inputs: &[Fp4; BASE_INPUTS]) -> Vec<Fp4> {
        let mut r = Vec::with_capacity(self.total_words());
        r.extend_from_slice(base_inputs);
        r.extend(poseidon_taps(base_inputs));
        assert_eq!(r.len(), self.inputs);
        for &c in &self.constants {
            r.push(Fp4::from_base(fp(c)));
        }
        for &op in &self.ops {
            let a = r[((op >> 15) & 0x7fff) as usize];
            let b = r[(op & 0x7fff) as usize];
            r.push(match op >> 30 {
                0 => a + b,
                1 => a - b,
                2 => a * b,
                3 => a.scale(b.0[0]),
                _ => unreachable!(),
            });
        }
        self.outputs.iter().map(|&idx| r[idx as usize]).collect()
    }
}

pub fn compile_l2_program(air: &LeanXmssL2Air) -> CompiledProgram {
    let cell = RefCell::new(Trace::default());
    let inputs: Vec<Sym<'_>> = (0..BASE_INPUTS).map(|i| Sym::input(&cell, i)).collect();
    air.eval_constraints(
        Frame {
            x: inputs[L2_OOD_LEN],
            current: &inputs[..WIDTH],
            next: &inputs[SPLIT..L2_OOD_LEN],
            public: &[],
            challenges: [inputs[L2_OOD_LEN + 1], inputs[L2_OOD_LEN + 2]],
            public_eval: inputs[L2_OOD_LEN + 3],
        },
        |v| {
            let id = v.resolve(&cell);
            cell.borrow_mut().residuals.push(id);
        },
    );
    let fast: Vec<usize> = poseidon_taps(&inputs)
        .into_iter()
        .map(|s| s.resolve(&cell))
        .collect();
    let trace = cell.into_inner();
    assert_eq!(trace.residuals.len(), LeanXmssL2Air::NUM_CONSTRAINTS);

    let total_nodes = BASE_INPUTS + trace.nodes.len();
    let mut map: Vec<usize> = (0..total_nodes).collect();
    let mut specialized = vec![false; total_nodes];
    let mut next_input = BASE_INPUTS;
    for id in fast {
        assert!((BASE_INPUTS..total_nodes).contains(&id));
        specialized[id] = true;
        map[id] = next_input;
        next_input += 1;
    }
    assert_eq!(next_input, VM_INPUTS);

    let mut live = vec![false; total_nodes];
    for &id in &trace.residuals {
        live[id] = true;
    }
    for (i, node) in trace.nodes.iter().enumerate().rev() {
        let id = BASE_INPUTS + i;
        if live[id]
            && !specialized[id]
            && let Expr::Binary(_, a, b) = *node
        {
            live[a] = true;
            live[b] = true;
        }
    }

    let mut constants = Vec::new();
    for (i, node) in trace.nodes.iter().enumerate() {
        let id = BASE_INPUTS + i;
        if live[id]
            && !specialized[id]
            && let Expr::Literal(v) = *node
        {
            map[id] = next_input + constants.len();
            constants.push(v);
        }
    }

    let mut ops = Vec::new();
    for (i, node) in trace.nodes.iter().enumerate() {
        let id = BASE_INPUTS + i;
        if live[id]
            && !specialized[id]
            && let Expr::Binary(op, a, b) = *node
        {
            let dst = next_input + constants.len() + ops.len();
            assert!(map[a] < dst && map[b] < dst && dst < (1 << 15));
            map[id] = dst;
            let is_lit = |reg| (next_input..next_input + constants.len()).contains(&reg);
            let (opcode, lhs, rhs) = match op {
                BinOp::Add => (0u32, map[a], map[b]),
                BinOp::Sub => (1u32, map[a], map[b]),
                BinOp::Mul if is_lit(map[b]) => (3u32, map[a], map[b]),
                BinOp::Mul if is_lit(map[a]) => (3u32, map[b], map[a]),
                BinOp::Mul => (2u32, map[a], map[b]),
            };
            ops.push((opcode << 30) | ((lhs as u32) << 15) | (rhs as u32));
        }
    }

    let outputs: Vec<u16> = trace
        .residuals
        .iter()
        .map(|&id| u16::try_from(map[id]).expect("register fits in u16"))
        .collect();

    CompiledProgram {
        inputs: next_input,
        constants,
        ops,
        outputs,
    }
}

fn hex_str(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

fn write_hex_constant(out: &mut String, visibility: &str, name: &str, bytes: &[u8]) {
    if bytes.len() <= 36 {
        writeln!(
            out,
            "    bytes {visibility} constant {name} = hex\"{}\";",
            hex_str(bytes)
        )
        .unwrap();
        return;
    }
    writeln!(out, "    bytes {visibility} constant {name} =").unwrap();
    let chunks: Vec<&[u8]> = bytes.chunks(36).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let suffix = if i + 1 == chunks.len() { ";" } else { "" };
        writeln!(out, "        hex\"{}\"{suffix}", hex_str(chunk)).unwrap();
    }
}

/// Render the complete deterministic `LeanXmssL2AirEval.sol` file from a live `ProverContext`.
pub fn render_solidity(ctx: &ProverContext) -> String {
    let dummy_sh = [0u8; 32];
    let l2_air = ctx.l2_air(dummy_sh);
    let prog = compile_l2_program(&l2_air);

    let l2_key = ctx.l2_key();
    let fixed_root = l2_key.root.expect("L2 fixed root");
    let prefix_state = l2_key
        .prefix_ext::<LeanXmssL2Air, Fp4>()
        .expect("L2 prefix")
        .state();

    let fixed_hi = hex_str(&fixed_root[..32]);
    let fixed_lo = u64::from_be_bytes(fixed_root[32..40].try_into().unwrap());
    let prefix_hi = hex_str(&prefix_state[..32]);
    let prefix_lo = u128::from_be_bytes(prefix_state[32..48].try_into().unwrap());
    let pid = hex_str(&crate::program_id());

    let rounds: Vec<u8> = p2::EXTERNAL_INITIAL
        .into_iter()
        .flatten()
        .chain(p2::INTERNAL)
        .chain(p2::EXTERNAL_FINAL.into_iter().flatten())
        .chain(p2::DIAG)
        .flat_map(u64::to_be_bytes)
        .collect();
    let next_bytes: Vec<u8> = LeanXmssL2Air::NEXT_COLS
        .iter()
        .flat_map(|&c| u16::try_from(c).unwrap().to_be_bytes())
        .collect();
    let const_bytes: Vec<u8> = prog
        .constants
        .iter()
        .flat_map(|&c| c.to_be_bytes())
        .collect();
    let op_bytes: Vec<u8> = prog.ops.iter().flat_map(|&o| o.to_be_bytes()).collect();
    let out_bytes: Vec<u8> = prog.outputs.iter().flat_map(|&o| o.to_be_bytes()).collect();

    let root3 = root(1 << 3).as_u64();
    let root14 = root(1 << 14).as_u64();
    let root23 = root(1 << 23).as_u64();
    let inputs_count = prog.inputs;
    let total_words = prog.total_words();
    let ood_bytes = L2_OOD_LEN * 32;

    let mut s = String::with_capacity(32_768);
    s.push_str(
        "// SPDX-License-Identifier: MIT\n\
         pragma solidity 0.8.30;\n\n\
         import {QuorumFp4Field as F} from \"../../contracts/src/QuorumFp4Field.sol\";\n\n\
         // forgefmt: disable-start\n\
         /// @notice Precomputed constants and verifier-key commitments for the Single-L2 leanXMSS STARK.\n\
         /// @dev Generated deterministically by `crates/lean-xmss-recursion` (`generate_c16`).\n\
         library LeanXmssL2Constants {\n",
    );
    writeln!(s, "    bytes32 internal constant PROGRAM_ID = 0x{pid};").unwrap();
    writeln!(
        s,
        "    bytes32 internal constant L2_FIXED_ROOT_HI = 0x{fixed_hi};"
    )
    .unwrap();
    writeln!(
        s,
        "    uint64 internal constant L2_FIXED_ROOT_LO = 0x{fixed_lo:016x};"
    )
    .unwrap();
    writeln!(
        s,
        "    bytes32 internal constant L2_VK_PREFIX_HI = 0x{prefix_hi};"
    )
    .unwrap();
    writeln!(
        s,
        "    uint128 internal constant L2_VK_PREFIX_LO = 0x{prefix_lo:032x};"
    )
    .unwrap();
    writeln!(s, "    uint256 internal constant ROOT_3 = 0x{root3:016x};").unwrap();
    writeln!(
        s,
        "    uint256 internal constant ROOT_14 = 0x{root14:016x};"
    )
    .unwrap();
    writeln!(
        s,
        "    uint256 internal constant ROOT_23 = 0x{root23:016x};"
    )
    .unwrap();
    write_hex_constant(&mut s, "internal", "L2_NEXT", &next_bytes);
    write_hex_constant(&mut s, "internal", "ROUNDS", &rounds);
    s.push_str("}\n\n");

    s.push_str(
        "interface ILeanXmssL2AirEval {\n\
         \x20   function evaluate(\n\
         \x20       bytes calldata ood,\n\
         \x20       uint256 z,\n\
         \x20       uint256 gamma,\n\
         \x20       uint256 beta,\n\
         \x20       uint256 alpha,\n\
         \x20       uint256 publicEval\n\
         \x20   ) external pure returns (bool);\n\
         }\n\n\
         /// @notice Generated OOD constraint evaluator for `LeanXmssL2Air` (`242` constraints, `Fp4`).\n\
         contract LeanXmssL2AirEval is ILeanXmssL2AirEval {\n\
         \x20   uint256 private constant P = 0xffffffff00000001;\n\
         \x20   uint256 private constant MASK = 0xffffffffffffffff;\n",
    );
    writeln!(s, "    uint256 private constant OOD_BYTES = {ood_bytes};").unwrap();
    writeln!(s, "    uint256 private constant OOD_WORDS = {L2_OOD_LEN};").unwrap();
    writeln!(s, "    uint256 private constant QUOT_START = {WIDTH};").unwrap();
    writeln!(s, "    uint256 private constant TRACE_ROWS = {L2_PERIOD};").unwrap();
    writeln!(s, "    uint256 private constant INPUTS = {inputs_count};").unwrap();
    writeln!(s, "    uint256 private constant WORDS = {total_words};").unwrap();
    write_hex_constant(&mut s, "private", "CONSTANTS", &const_bytes);
    write_hex_constant(&mut s, "private", "OPS", &op_bytes);
    write_hex_constant(&mut s, "private", "OUTPUTS", &out_bytes);
    s.push_str(EVALUATOR_BODY);
    s.push_str("}\n// forgefmt: disable-end\n");
    s
}

const EVALUATOR_BODY: &str = r#"
    function evaluate(
        bytes calldata ood,
        uint256 z,
        uint256 gamma,
        uint256 beta,
        uint256 alpha,
        uint256 publicEval
    ) external pure override returns (bool) {
        if (ood.length != OOD_BYTES || uint64(z) == 0) return false;
        if (
            !_canonicalWords(ood) || !F.isCanonical(z) || !F.isCanonical(gamma)
                || !F.isCanonical(beta) || !F.isCanonical(alpha) || !F.isCanonical(publicEval)
        ) {
            return false;
        }
        uint256[] memory r = new uint256[](WORDS);
        assembly ("memory-safe") {
            calldatacopy(add(r, 32), ood.offset, OOD_BYTES)
        }
        r[OOD_WORDS] = z;
        r[OOD_WORDS + 1] = gamma;
        r[OOD_WORDS + 2] = beta;
        r[OOD_WORDS + 3] = publicEval;
        _poseidon(r);
        uint256 lhs = _runVm(r, alpha);
        uint256 rhs = _quotient7(r, QUOT_START, z, TRACE_ROWS);
        return lhs == rhs;
    }

    function _canonicalWords(bytes calldata slice) private pure returns (bool ok) {
        if ((slice.length & 7) != 0) return false;
        assembly ("memory-safe") {
            ok := 1
            let end := add(slice.offset, slice.length)
            for { let ptr := slice.offset } lt(ptr, end) { ptr := add(ptr, 8) } {
                if iszero(lt(shr(192, calldataload(ptr)), P)) {
                    ok := 0
                    break
                }
            }
        }
    }

    function _quotient7(uint256[] memory r, uint256 start, uint256 z, uint256 n)
        private
        pure
        returns (uint256 q)
    {
        uint256 zn = F.pow(z, n);
        for (uint256 i = 7; i != 0;) {
            --i;
            q = F.add(F.mul(q, zn), r[start + i]);
        }
        return F.mul(q, F.sub(zn, F.ONE));
    }

    function _poseidon(uint256[] memory r) private pure {
        uint256[12] memory s;
        bytes memory rounds = LeanXmssL2Constants.ROUNDS;
        uint256 rc;
        assembly ("memory-safe") {
            rc := add(rounds, 32)
            mcopy(s, add(r, 32), 384)
        }
        _mix(s);
        uint256 dst = OOD_WORDS + 4;
        uint256 tap = 12;
        unchecked {
            for (uint256 i; i < 30; ++i) {
                if (i < 4 || i >= 26) {
                    for (uint256 k; k < 12; ++k) {
                        s[k] = _seventh(s[k], rc);
                        rc += 8;
                    }
                    _mix(s);
                    assembly ("memory-safe") {
                        mcopy(add(add(r, 32), shl(5, dst)), s, 384)
                        mcopy(s, add(add(r, 32), shl(5, tap)), 384)
                    }
                    dst += 12;
                    tap += 12;
                } else {
                    r[dst++] = _seventh(s[0], rc);
                    rc += 8;
                    s[0] = r[tap++];
                    _partialRound(s, rounds);
                }
            }
        }
    }

    function _seventh(uint256 x, uint256 rc) private pure returns (uint256) {
        assembly ("memory-safe") {
            let a := addmod(shr(192, x), shr(192, mload(rc)), P)
            x := or(shl(192, a), shr(64, shl(64, x)))
        }
        uint256 y = F.mul(F.square(x), x);
        return F.mul(F.square(y), x);
    }

    function _mix(uint256[12] memory s) private pure {
        assembly ("memory-safe") {
            function quad(p) {
                let a := mload(p)
                let b := mload(add(p, 32))
                let c := mload(add(p, 64))
                let d := mload(add(p, 96))
                let t := add(add(a, b), add(c, d))
                mstore(p, add(t, add(a, shl(1, b))))
                mstore(add(p, 32), add(t, add(b, shl(1, c))))
                mstore(add(p, 64), add(t, add(c, shl(1, d))))
                mstore(add(p, 96), add(t, add(d, shl(1, a))))
            }
            function column(p) {
                let a := mload(p)
                let b := mload(add(p, 128))
                let c := mload(add(p, 256))
                let t := add(add(a, b), c)
                mstore(p, add(t, a))
                mstore(add(p, 128), add(t, b))
                mstore(add(p, 256), add(t, c))
            }
            function mix12(p) {
                quad(p)
                quad(add(p, 128))
                quad(add(p, 256))
                column(p)
                column(add(p, 32))
                column(add(p, 64))
                column(add(p, 96))
            }
            let lanes := 0xffffffffffffffff0000000000000000ffffffffffffffff
            let p := mload(64)
            for { let i := 0 } lt(i, 384) { i := add(i, 32) } {
                let x := mload(add(s, i))
                mstore(add(p, i), and(x, lanes))
                mstore(add(add(p, 384), i), and(shr(64, x), lanes))
            }
            mix12(p)
            mix12(add(p, 384))
            for { let i := 0 } lt(i, 384) { i := add(i, 32) } {
                let x := mload(add(p, i))
                let y := mload(add(add(p, 384), i))
                let low := 0xffffffffffffffffffffffffffffffff
                mstore(
                    add(s, i),
                    or(
                        or(shl(192, mod(shr(128, y), P)), shl(128, mod(shr(128, x), P))),
                        or(shl(64, mod(and(y, low), P)), mod(and(x, low), P))
                    )
                )
            }
        }
    }

    function _partialRound(uint256[12] memory s, bytes memory rounds) private pure {
        assembly ("memory-safe") {
            let lanes := 0xffffffffffffffff0000000000000000ffffffffffffffff
            let lo := 0
            let hi := 0
            let end := add(s, 384)
            for { let p := s } lt(p, end) { p := add(p, 32) } {
                let x := mload(p)
                lo := add(lo, and(x, lanes))
                hi := add(hi, and(shr(64, x), lanes))
            }
            let a := shr(128, hi)
            let b := shr(128, lo)
            let c := and(hi, 0xffffffffffffffffffffffffffffffff)
            let d := and(lo, 0xffffffffffffffffffffffffffffffff)
            let rc := add(rounds, 976)
            for { let p := s } lt(p, end) { p := add(p, 32) } {
                let t := shr(192, mload(rc))
                rc := add(rc, 8)
                let x := mload(p)
                let v := shl(192, mod(add(a, mul(t, shr(192, x))), P))
                v := or(v, shl(128, mod(add(b, mul(t, and(shr(128, x), MASK))), P)))
                v := or(v, shl(64, mod(add(c, mul(t, and(shr(64, x), MASK))), P)))
                mstore(p, or(v, mod(add(d, mul(t, and(x, MASK))), P)))
            }
        }
    }

    function _runVm(uint256[] memory r, uint256 alpha) private pure returns (uint256 sum) {
        bytes memory constants = CONSTANTS;
        bytes memory ops = OPS;
        bytes memory outputs = OUTPUTS;
        uint256 inputs = INPUTS;
        assembly ("memory-safe") {
            function times(x, y) -> v {
                let a := shr(192, x)
                let b := and(shr(128, x), MASK)
                let c := and(shr(64, x), MASK)
                let d := and(x, MASK)
                let e := shr(192, y)
                let f := and(shr(128, y), MASK)
                let g := and(shr(64, y), MASK)
                let h := and(y, MASK)
                v := shl(192, mod(add(mul(a, e), mul(7, add(add(mul(b, h), mul(c, g)), mul(d, f)))), P))
                v := or(v, shl(128, mod(add(add(mul(a, f), mul(b, e)), mul(7, add(mul(c, h), mul(d, g)))), P)))
                v := or(v, shl(64, mod(add(add(mul(a, g), mul(b, f)), add(mul(c, e), mul(7, mul(d, h)))), P)))
                v := or(v, mod(add(add(mul(a, h), mul(b, g)), add(mul(c, f), mul(d, e))), P))
            }
            function plus(x, y) -> v {
                v := shl(192, addmod(shr(192, x), shr(192, y), P))
                v := or(v, shl(128, addmod(and(shr(128, x), MASK), and(shr(128, y), MASK), P)))
                v := or(v, shl(64, addmod(and(shr(64, x), MASK), and(shr(64, y), MASK), P)))
                v := or(v, addmod(and(x, MASK), and(y, MASK), P))
            }
            let base := add(r, 32)
            let dst := add(base, shl(5, inputs))
            for {
                let k := constants
                let end := add(k, mload(k))
            } lt(k, end) { dst := add(dst, 32) } {
                k := add(k, 8)
                mstore(dst, shl(192, mload(k)))
            }
            for {
                let code := ops
                let end := add(code, mload(code))
            } lt(code, end) { dst := add(dst, 32) } {
                code := add(code, 4)
                let op := mload(code)
                let x := mload(add(base, and(shr(10, op), 0xfffe0)))
                let y := mload(add(base, shl(5, and(op, 0x7fff))))
                switch and(shr(30, op), 3)
                case 0 { mstore(dst, plus(x, y)) }
                case 2 { mstore(dst, times(x, y)) }
                case 1 {
                    mstore(dst, plus(x, sub(0xffffffff00000001ffffffff00000001ffffffff00000001ffffffff00000001, y)))
                }
                default {
                    let t := shr(192, y)
                    let v := shl(192, mulmod(shr(192, x), t, P))
                    v := or(v, shl(128, mulmod(and(shr(128, x), MASK), t, P)))
                    v := or(v, shl(64, mulmod(and(shr(64, x), MASK), t, P)))
                    mstore(dst, or(v, mulmod(and(x, MASK), t, P)))
                }
            }
            for { let i := add(outputs, mload(outputs)) } gt(i, outputs) { i := sub(i, 2) } {
                let ptr := add(base, shl(5, and(mload(i), 0xffff)))
                sum := plus(times(sum, alpha), mload(ptr))
            }
        }
    }
"#;

/// Write or check (`--check`) `LeanXmssL2AirEval.sol` on disk.
pub fn write_or_check_solidity(ctx: &ProverContext, path: &Path, check: bool) -> io::Result<()> {
    let expected = render_solidity(ctx);
    if check {
        let actual = fs::read_to_string(path)?;
        if actual != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}: generated Solidity evaluator out of sync (re-run `cargo run --release -p lean-xmss-recursion --example generate_c16`)",
                    path.display()
                ),
            ));
        }
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, expected)
}
