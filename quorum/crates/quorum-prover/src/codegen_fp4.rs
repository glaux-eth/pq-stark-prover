//! Compile the quartic AIRs to compact, topologically ordered register programs.
use crate::codegen::{
    Expr, HEADER, Op, Reg, Sources, TRACE, Trace, data, dependencies, hex, output, quorum_dir,
    runtime,
};
use air::Field;
use pq_field::{Fp, Fp4};
use pq_hash::poseidon2_w12 as p2;
use quorum_air::fp4::{
    L1B_PERIOD, L1B_ROOTS, QuorumL1bAir, l1b_key,
    single::SingleStatementL2For,
    wrap::{self, QuorumWrapAir},
};
use quorum_zk::stark::ood_len_ext;
use stark_core::{Air, Frame, root};
use std::{collections::BTreeMap, fmt::Write, io, path::Path};

type Inner = QuorumL1bAir<4>;
type Outer = QuorumWrapAir<4>;
const OOD: usize = ood_len_ext::<Inner, Fp4>();
const OUTER: usize = ood_len_ext::<Outer, Fp4>();
const INPUTS: usize = OOD + 6;
// Carry and range constraints follow the recursive engine.
const TAIL: usize = 43;
const BASE: usize = Inner::NUM_CONSTRAINTS - TAIL;

fn last(m: usize) -> u64 {
    root(m * L1B_PERIOD).inv().unwrap().as_u64()
}

fn trace<const M: usize>(dynamic: BTreeMap<usize, Reg>) -> Trace {
    trace_air(QuorumL1bAir::<M>::new().unwrap(), dynamic)
}
fn trace_air<A: Air<Fp4>>(air: A, dynamic: BTreeMap<usize, Reg>) -> Trace {
    trace_with_literals(air, dynamic, Vec::new())
}

fn trace_with_literals<A: Air<Fp4>>(
    air: A,
    dynamic: BTreeMap<usize, Reg>,
    nodes: Vec<Expr>,
) -> Trace {
    assert_eq!(A::NEXT_COLS, Inner::NEXT_COLS);
    assert_eq!(ood_len_ext::<A, Fp4>(), OOD);
    TRACE.set(Trace {
        inputs: Some(INPUTS),
        dynamic,
        nodes,
        ..Trace::default()
    });
    air.eval_constraints(
        Frame {
            x: Reg(OOD),
            current: &(0..259).map(Reg).collect::<Vec<_>>(),
            next: &(267..OOD).map(Reg).collect::<Vec<_>>(),
            public: &[],
            challenges: [Reg(OOD + 1), Reg(OOD + 2)],
            public_eval: Reg(OOD + 3),
        },
        |v| TRACE.with_borrow_mut(|t| t.residuals.push(v)),
    );
    let t = TRACE.take();
    assert_eq!(t.residuals.len(), A::NUM_CONSTRAINTS);
    t
}

fn inner() -> Trace {
    let [a, b, c] = [
        trace::<4>(BTreeMap::new()),
        trace::<16>(BTreeMap::new()),
        trace::<32>(BTreeMap::new()),
    ]
    .map(|t| t.lifts);
    assert_eq!(a.len(), b.len());
    assert_eq!(a.len(), c.len());
    let mut dynamic = BTreeMap::new();
    for i in 0..a.len() {
        let values = [a[i], b[i], c[i]];
        if values == [a[i]; 3] {
            continue;
        }
        let input = if values == [4, 16, 32] {
            OOD + 4
        } else {
            assert_eq!(values, [4, 16, 32].map(last));
            OOD + 5
        };
        dynamic.insert(i, Reg(input));
    }
    let t = trace::<4>(dynamic.clone());
    for other in [trace::<16>(dynamic.clone()), trace::<32>(dynamic)] {
        assert_eq!(other.nodes, t.nodes);
        assert_eq!(other.residuals, t.residuals);
    }
    t
}

fn outer() -> Trace {
    TRACE.set(Trace {
        inputs: Some(INPUTS),
        ..Trace::default()
    });
    Outer::eval_bound(
        &Frame {
            x: Reg(0),
            current: &(0..85).map(Reg).collect::<Vec<_>>(),
            next: &(93..OUTER).map(Reg).collect::<Vec<_>>(),
            public: &[],
            challenges: [Reg(0); 2],
            public_eval: Reg(0),
        },
        Reg(OUTER),
        &core::array::from_fn(|i| Reg(OUTER + 1 + i)),
        |v| TRACE.with_borrow_mut(|t| t.residuals.push(v)),
    );
    let t = TRACE.take();
    assert_eq!(t.residuals.len(), Outer::NUM_CONSTRAINTS);
    t
}

// Mirror the two half-round schedules symbolically. Intern against the
// native AIR graph so only exact expression matches can become fast inputs.
// Every residual, including all tap constraints and phase gates, remains
// in the compiled program. The native tests also evaluate this schedule.
fn taps<F: Field>(input: &[F], wrap: bool) -> Vec<F> {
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
    let lift = |v| F::lift(Fp::from_canonical_checked(v).unwrap());
    let seventh = |x: F| {
        let y = x * x;
        y * y * (y * x)
    };
    let mut out = Vec::new();
    let mut state = mix(input[..12].try_into().unwrap());
    for r in p2::EXTERNAL_INITIAL {
        state = mix(core::array::from_fn(|i| seventh(state[i] + lift(r[i]))));
        out.extend(state);
        state.copy_from_slice(&input[out.len()..out.len() + 12]);
    }
    for (i, c) in p2::INTERNAL.into_iter().enumerate() {
        out.push(seventh(state[0] + lift(c)));
        state[0] = input[if wrap && i >= 11 { i + 1 } else { 60 + i }];
        let sum = state.into_iter().fold(F::default(), |a, b| a + b);
        state = core::array::from_fn(|k| sum + state[k] * lift(p2::DIAG[k]));
        if wrap && i == 10 {
            out.extend(state);
            state.copy_from_slice(&input[..12]);
        }
    }
    for (i, r) in p2::EXTERNAL_FINAL.into_iter().enumerate() {
        state = mix(core::array::from_fn(|k| seventh(state[k] + lift(r[k]))));
        out.extend(state);
        let start = if wrap { 23 } else { 82 } + 12 * i;
        state.copy_from_slice(&input[start..start + 12]);
    }
    out
}

struct Program {
    inputs: usize,
    constants: Vec<u64>,
    ops: Vec<u32>,
    outputs: Vec<u16>,
}
impl Program {
    fn compile(trace: &Trace, residuals: &[Reg]) -> Self {
        let mut map: Vec<_> = (0..INPUTS + trace.nodes.len()).collect();
        let mut inputs = INPUTS;
        let mut specialized = vec![false; map.len()];
        if residuals.len() != TAIL {
            assert!(residuals.len() == BASE || residuals.len() == Outer::NUM_CONSTRAINTS);
            let wrap = residuals.len() == Outer::NUM_CONSTRAINTS;
            TRACE.set(Trace {
                inputs: Some(INPUTS),
                ids: trace.ids.clone(),
                nodes: trace.nodes.clone(),
                ..Trace::default()
            });
            let fast = taps(&(0..INPUTS).map(Reg).collect::<Vec<_>>(), wrap);
            TRACE.take();
            assert_eq!(fast.len(), if wrap { 130 } else { 118 });
            for Reg(i) in fast {
                assert!((INPUTS..map.len()).contains(&i));
                specialized[i] = true;
                map[i] = inputs;
                inputs += 1;
            }
        }
        // Mark only dependencies reachable from this part of the identity.
        let mut live = vec![false; INPUTS + trace.nodes.len()];
        for &Reg(i) in residuals {
            live[i] = true
        }
        for (i, node) in trace.nodes.iter().enumerate().rev() {
            if live[INPUTS + i]
                && !specialized[INPUTS + i]
                && let Expr::Binary(_, Reg(a), Reg(b)) = *node
            {
                live[a] = true;
                live[b] = true;
            }
        }
        let mut constants = Vec::new();
        let mut ops = Vec::new();
        for (i, node) in trace.nodes.iter().enumerate() {
            if live[INPUTS + i]
                && !specialized[INPUTS + i]
                && let Expr::Literal(v) = *node
            {
                map[INPUTS + i] = inputs + constants.len();
                constants.push(v)
            }
        }
        for (i, node) in trace.nodes.iter().enumerate() {
            if live[INPUTS + i]
                && !specialized[INPUTS + i]
                && let Expr::Binary(op, Reg(a), Reg(b)) = *node
            {
                let dst = inputs + constants.len() + ops.len();
                assert!(map[a] < dst && map[b] < dst && dst < 1 << 15);
                map[INPUTS + i] = dst;
                // Opcode 3 has a base-field right operand. We only select it
                // for generated literal registers, never for a witness value.
                let literal = |i| (inputs..inputs + constants.len()).contains(&i);
                let (opcode, a, b) = match op {
                    Op::Add => (0, map[a], map[b]),
                    Op::Sub => (1, map[a], map[b]),
                    Op::Mul if literal(map[b]) => (3, map[a], map[b]),
                    Op::Mul if literal(map[a]) => (3, map[b], map[a]),
                    Op::Mul => (2, map[a], map[b]),
                };
                ops.push((opcode << 30) | ((a as u32) << 15) | b as u32);
            }
        }
        Self {
            inputs,
            constants,
            ops,
            outputs: residuals.iter().map(|r| map[r.0] as u16).collect(),
        }
    }
    fn emit(&self, name: &str, entry: &str) -> String {
        self.emit_contract(&format!("QuorumFp4{name}"), "", entry)
    }
    fn emit_contract(&self, name: &str, imports: &str, entry: &str) -> String {
        format!(
            "{HEADER}import {{QuorumFp4Air as A}} from \"../QuorumFp4Air.sol\";\n\n{imports}{}",
            self.contract(name, entry)
        )
    }
    fn contract(&self, name: &str, entry: &str) -> String {
        let mut s = format!("contract {name} {{\n    // forgefmt: disable-start\n");
        data(
            &mut s,
            "CONSTANTS",
            self.constants
                .iter()
                .flat_map(|x| x.to_be_bytes())
                .collect::<Vec<_>>()
                .as_slice(),
        );
        data(
            &mut s,
            "OPS",
            self.ops
                .iter()
                .flat_map(|x| x.to_be_bytes())
                .collect::<Vec<_>>()
                .as_slice(),
        );
        data(
            &mut s,
            "OUTPUTS",
            self.outputs
                .iter()
                .flat_map(|x| x.to_be_bytes())
                .collect::<Vec<_>>()
                .as_slice(),
        );
        writeln!(
            s,
            "    uint256 private constant INPUTS = {};\n    uint256 private constant WORDS = {};\n{entry}\n    // forgefmt: disable-end\n}}",
            self.inputs, self.inputs + self.constants.len() + self.ops.len()
        )
        .unwrap();
        s
    }
}

fn precomputed() -> String {
    let mut s =
        format!("{HEADER}library QuorumFp4Precomputed {{\n    // forgefmt: disable-start\n");
    let rounds: Vec<_> = p2::EXTERNAL_INITIAL
        .into_iter()
        .flatten()
        .chain(p2::INTERNAL)
        .chain(p2::EXTERNAL_FINAL.into_iter().flatten())
        .chain(p2::DIAG)
        .flat_map(u64::to_be_bytes)
        .collect();
    data(&mut s, "ROUNDS", &rounds);
    let prefixes = [
        l1b_key::<4>()
            .unwrap()
            .prefix_ext::<Inner, Fp4>()
            .unwrap()
            .state(),
        l1b_key::<16>()
            .unwrap()
            .prefix_ext::<QuorumL1bAir<16>, Fp4>()
            .unwrap()
            .state(),
        l1b_key::<32>()
            .unwrap()
            .prefix_ext::<QuorumL1bAir<32>, Fp4>()
            .unwrap()
            .state(),
    ];
    for (i, m) in [4, 16, 32].into_iter().enumerate() {
        data(
            &mut s,
            &format!("QUORUM_VK_{m}"),
            L1B_ROOTS[i].map(u64::to_be_bytes).as_flattened(),
        );
        data(&mut s, &format!("QUORUM_L1B_VK_DIGEST_{m}"), &prefixes[i]);
        writeln!(s, "    uint256 internal constant LAST_{m} = {};", last(m)).unwrap();
    }
    for (name, cols) in [("L1_NEXT", Inner::NEXT_COLS), ("L2_NEXT", Outer::NEXT_COLS)] {
        data(
            &mut s,
            name,
            &cols
                .iter()
                .flat_map(|&x| u16::try_from(x).unwrap().to_be_bytes())
                .collect::<Vec<_>>(),
        );
    }
    data(
        &mut s,
        "L2_PREFIX",
        &wrap::l2_key().prefix_ext::<Outer, Fp4>().unwrap().state(),
    );
    for k in [3, 14, 15, 16, 18, 19, 22, 24, 25, 26] {
        writeln!(
            s,
            "    uint256 internal constant ROOT_{k} = {};",
            root(1 << k).as_u64()
        )
        .unwrap();
    }
    writeln!(
        s,
        "    uint256 internal constant BASE = {BASE};\n    // forgefmt: disable-end\n}}"
    )
    .unwrap();
    s
}

fn compact_v2() -> String {
    use crate::wire::compact128_v2 as wire;
    let key = wrap::compact_v2_key();
    let layer = key.quartic_layer().unwrap();
    assert_eq!(layer.folds(), [8, 8, 4]);
    let prefix = key.prefix_ext::<QuorumWrapAir<16>, Fp4>().unwrap().state();
    assert_eq!(
        prefix,
        key.prefix_ext::<QuorumWrapAir<32>, Fp4>().unwrap().state()
    );
    let params = key.params;
    let domain = key.n * params.blowup;
    let ood = 2 * 40;
    let fri = ood + OUTER * 32;
    let coeffs = fri + layer.folds().len() * 40;
    let nonce = coeffs + params.final_len * 32;
    assert_eq!(nonce + 8, wire::HEADER_BYTES);
    let mut s = format!(
        "{HEADER}library QuorumCompact128V2Precomputed {{\n    // forgefmt: disable-start\n"
    );
    writeln!(
        s,
        "    bytes32 internal constant PROGRAM_ID = 0x{};",
        hex(&wire::PROGRAM_ID)
    )
    .unwrap();
    data(&mut s, "L2_PREFIX", &prefix);
    for (name, value) in [
        ("PROFILE", wire::PROFILE),
        ("BITS", domain.ilog2() as u8),
        ("GRIND", params.grinding),
    ] {
        writeln!(s, "    uint8 internal constant {name} = {value};").unwrap();
    }
    for (name, value) in [
        ("BLOWUP", params.blowup),
        ("QUERIES", params.queries),
        ("ROUNDS", layer.folds().len()),
        ("FINAL_LEN", params.final_len),
        ("OOD_START", ood),
        ("FRI_START", fri),
        ("FINAL_START", coeffs),
        ("NONCE", nonce),
        ("HEADER_BYTES", wire::HEADER_BYTES),
    ] {
        writeln!(s, "    uint256 internal constant {name} = {value};").unwrap();
    }
    for (name, value) in [
        ("ROOT_26", root(domain)),
        ("ROOT_3", root(params.arity)),
        ("OMEGA4", root(4)),
        ("OMEGA4_INV", root(4).inv().unwrap()),
        ("INV4", Fp::from(4u32).inv().unwrap()),
    ] {
        writeln!(
            s,
            "    uint256 internal constant {name} = {};",
            value.as_u64()
        )
        .unwrap();
    }
    s.push_str("    // forgefmt: disable-end\n}\n");
    s
}

const REC_ENTRY: &str = r#"    function evaluate(bytes calldata ctx, uint256 m, uint256 gamma, uint256 beta, uint256 alpha,
        uint256 z, uint256 publicEval) external pure returns (uint256 base, uint256 rhs) {
        uint256[] memory r = A.inner(ctx, m, z, gamma, beta, publicEval, WORDS);
        A.poseidon(r, false);
        base = A.run(r, alpha, INPUTS, CONSTANTS, OPS, OUTPUTS);
        rhs = A.quotient(r, 259, z, m * 16384);
    }"#;

const FOLD_ENTRY: &str = r#"    function evaluate(bytes calldata ctx, uint256 m, uint256 gamma, uint256 beta, uint256 alpha,
        uint256 z, uint256 publicEval, uint256 base, uint256 rhs) external pure returns (bool) {
        uint256[] memory r = A.inner(ctx, m, z, gamma, beta, publicEval, WORDS);
        uint256 tail = A.run(r, alpha, INPUTS, CONSTANTS, OPS, OUTPUTS);
        return A.matches(base, tail, alpha, rhs);
    }"#;

const WRAP_ENTRY: &str = r#"    function evaluate(uint256[86] calldata binding, bytes calldata ood, uint256 z, uint256 alpha)
        external pure returns (bool) {
        uint256[] memory r = A.outer(binding, ood, z, WORDS);
        A.poseidon(r, true);
        return A.run(r, alpha, INPUTS, CONSTANTS, OPS, OUTPUTS) == A.quotient(r, 85, z, 32768);
    }"#;

// A changing literal (child VK, fixed root or draw width) must not be
// interned with an unrelated constant that happens to match at one capacity.
fn capacity_programs(
    trace: impl Fn(usize, BTreeMap<usize, Reg>, Vec<Expr>) -> Trace,
) -> [Program; 3] {
    let lifts: [Vec<u64>; 3] =
        core::array::from_fn(|k| trace(k, BTreeMap::new(), Vec::new()).lifts);
    let [a, b, c] = &lifts;
    assert_eq!(a.len(), b.len());
    assert_eq!(a.len(), c.len());
    let indices: Vec<_> = (0..a.len())
        .filter(|&i| a[i] != b[i] || a[i] != c[i])
        .collect();
    let programs: [Program; 3] = core::array::from_fn(|k| {
        let dynamic = indices
            .iter()
            .enumerate()
            .map(|(i, &j)| (j, Reg(INPUTS + i)))
            .collect();
        let nodes = indices
            .iter()
            .map(|&j| Expr::Literal(lifts[k][j]))
            .collect();
        let t = trace(k, dynamic, nodes);
        Program::compile(&t, &t.residuals)
    });
    for other in &programs[1..] {
        assert_eq!(other.constants.len(), programs[0].constants.len());
        assert_eq!(other.ops, programs[0].ops);
        assert_eq!(other.outputs, programs[0].outputs);
    }
    programs
}

/// Trace one outer AIR at the capacity with the given index.
macro_rules! outer_trace {
    ($air:ident) => {
        |k, dynamic, nodes| match k {
            0 => trace_with_literals($air::<4>::new([0; 32]).unwrap(), dynamic, nodes),
            1 => trace_with_literals($air::<16>::new([0; 32]).unwrap(), dynamic, nodes),
            _ => trace_with_literals($air::<32>::new([0; 32]).unwrap(), dynamic, nodes),
        }
    };
}

pub mod falcon;

fn single_programs() -> [Program; 3] {
    capacity_programs(outer_trace!(SingleStatementL2For))
}

/// The C16 program and an entry point that also carries the other two tables.
fn single_entry([p, b, c]: [Program; 3]) -> (Program, String) {
    let mut entry = String::new();
    for (name, program) in [("CONSTANTS_64", b), ("CONSTANTS_128", c)] {
        data(
            &mut entry,
            name,
            &program
                .constants
                .into_iter()
                .flat_map(u64::to_be_bytes)
                .collect::<Vec<_>>(),
        );
    }
    entry.push_str(SINGLE_ENTRY);
    (p, entry)
}

fn single_air() -> String {
    let (p, entry) = single_entry(single_programs());
    p.emit_contract(
        "QuorumSingleL2AirEval",
        r#"import {QuorumFp4Field as F} from "../QuorumFp4Field.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";

"#,
        &entry,
    )
}
const SINGLE_ENTRY: &str = r#"    function evaluate(bytes calldata ood, uint256 m, uint256 z, uint256 gamma, uint256 beta,
        uint256 publicEval, uint256 alpha) external pure returns (bool) {
        if ((m != 4 && m != 16 && m != 32) || ood.length != 9824 || !Merkle.canonical(ood) || uint64(z) == 0 || !F.isCanonical(z)
            || !F.isCanonical(gamma) || !F.isCanonical(beta) || !F.isCanonical(publicEval)
            || !F.isCanonical(alpha)) return false;
        uint256[] memory r = new uint256[](WORDS);
        assembly ("memory-safe") { calldatacopy(add(r, 32), ood.offset, 9824) }
        r[307] = z;
        r[308] = gamma;
        r[309] = beta;
        r[310] = publicEval;
        A.poseidon(r, false);
        bytes memory literals = m == 4 ? CONSTANTS : m == 16 ? CONSTANTS_64 : CONSTANTS_128;
        return A.run(r, alpha, INPUTS, literals, OPS, OUTPUTS) == A.quotient(r, 259, z, 16384);
    }"#;

fn sources() -> Sources {
    // The Solidity streaming DEEP dot product uses these two runs.
    assert!(Outer::NEXT_COLS.iter().copied().eq((0..12).chain(71..85)));
    assert!(Inner::NEXT_COLS.iter().all(|&col| col < 259));
    assert_eq!((OOD, OUTER, wrap::Q), (307, 119, 85));
    assert_eq!((Inner::NEXT_COLS.len(), Outer::NEXT_COLS.len()), (40, 26));
    assert_eq!((wrap::CONTEXT_BYTES, wrap::HEADER_BYTES), (14296, 6136));
    let t = inner();
    let w = outer();
    let rec = Program::compile(&t, &t.residuals[..BASE]);
    let fold = Program::compile(&t, &t.residuals[BASE..]);
    let wrap = Program::compile(&w, &w.residuals);
    vec![
        ("QuorumSingleL2AirEval.sol", single_air()),
        ("QuorumFp4Precomputed.sol", precomputed()),
        ("QuorumCompact128V2Precomputed.sol", compact_v2()),
        ("QuorumFp4RecAirEval.sol", rec.emit("RecAirEval", REC_ENTRY)),
        ("QuorumFp4FoldEval.sol", fold.emit("FoldEval", FOLD_ENTRY)),
        (
            "QuorumFp4WrapAirEval.sol",
            wrap.emit("WrapAirEval", WRAP_ENTRY),
        ),
    ]
}

pub fn generate(dir: &Path, check: bool) -> io::Result<()> {
    let mut files = sources();
    if check {
        output(dir, &files, true)?;
    }
    runtime(&mut files, true)?;
    if !check {
        let quorum = quorum_dir()?;
        dependencies(&quorum, &quorum.join("target/solidity-deps"))?;
    }
    output(dir, &files, check)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_v2_production_keys() {
        use crate::wire::compact128_v2 as wire;
        let label = b"glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320";
        assert_eq!(pq_hash::keccak256(label), wire::PROGRAM_ID);
        let source = compact_v2();
        assert_eq!(
            source,
            include_str!("../../../contracts/src/generated/QuorumCompact128V2Precomputed.sol")
        );
        for vector in [
            include_str!("../../../vectors/quorum/fp4-compact128-v2-c64-synthetic.txt"),
            include_str!("../../../vectors/quorum/fp4-compact128-v2-c128-synthetic.txt"),
        ] {
            let prefix = vector
                .lines()
                .find_map(|s| s.strip_prefix("production_prefix "))
                .unwrap();
            assert!(source.contains(prefix));
        }
        let params = wrap::compact_v2_key().params;
        assert_eq!(
            (
                params.blowup,
                params.queries,
                params.grinding,
                params.final_len
            ),
            (2048, 19, 28, 129)
        );
        assert_eq!(wire::HEADER_BYTES, 8144);
        assert!(params.dedup_queries);
        assert_eq!(root(1 << 26).pow(1 << 23), root(8));
        assert_eq!(root(8).pow(2), root(4));
        assert_eq!(root(4).as_u64(), 1 << 48);
        assert_eq!(root(4).inv().unwrap(), -root(4));
    }

    // The EVM test feeds the same rows to the actual per-lane round implementation.
    #[test]
    fn compact_v2_fold_vectors() {
        use pq_hash::keccak256;
        use stark_core::Fft;
        let random =
            |seed: u32| Fp4::from_be_bytes_checked(keccak256(&seed.to_be_bytes())).unwrap();
        let mut digest = [0u8; 32];
        for k in [8, 4] {
            let fft = Fft::new(k, true);
            for case in 0..k + 6 {
                let mut row = (0..k)
                    .map(|i| match case {
                        0 => Fp4::ZERO,
                        1 => Fp4([-Fp::ONE; 4]),
                        n if n < k + 2 => {
                            if i == n - 2 {
                                Fp4::ONE
                            } else {
                                Fp4::ZERO
                            }
                        }
                        _ => random((case * 8 + i) as u32),
                    })
                    .collect::<Vec<_>>();
                fft.apply(&mut row);
                let beta = random(case as u32);
                for lane in 0..k {
                    let x = Fp::from(7u32) * root(k).pow(lane as u64);
                    let ratio = beta.mul_base(x.inv().unwrap() * root(k).pow(lane as u64));
                    let value = row.iter().rev().fold(Fp4::ZERO, |y, &a| y * ratio + a);
                    let next = x.pow(k as u64);
                    let mut record = digest.to_vec();
                    record.extend(value.to_be_bytes());
                    record.extend(next.to_be_bytes());
                    record.extend(next.inv().unwrap().to_be_bytes());
                    digest = keccak256(&record);
                }
            }
        }
        let harness = include_str!("../../../contracts/test/QuorumCompact128V2Verifier.t.sol");
        assert!(harness.contains(&format!("digest == 0x{}", hex(&digest))));
    }

    fn sample(i: usize) -> Fp4 {
        Fp4(core::array::from_fn(|j| Fp::from((1 + 4 * i + j) as u32)))
    }

    // Decode the exact instruction words consumed by QuorumFp4Air.run.
    fn execute(p: Program, inputs: &[Fp4]) -> Vec<Fp4> {
        let mut r = inputs.to_vec();
        if p.inputs > INPUTS {
            r.extend(taps(inputs, p.inputs == INPUTS + 130));
        }
        assert_eq!(r.len(), p.inputs);
        r.extend(
            p.constants
                .into_iter()
                .map(|x| Fp4::from_base(Fp::from_canonical_checked(x).unwrap())),
        );
        for op in p.ops {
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
        p.outputs.into_iter().map(|i| r[i as usize]).collect()
    }
    fn check<const M: usize>(t: &Trace) {
        let mut inputs: [Fp4; INPUTS] = core::array::from_fn(sample);
        inputs[OOD + 4] = Fp4::from_base(Fp::from(M as u32));
        inputs[OOD + 5] = Fp4::from_base(root(M * L1B_PERIOD).inv().unwrap());
        let mut expected = Vec::new();
        QuorumL1bAir::<M>::new().unwrap().eval_constraints(
            Frame {
                x: inputs[OOD],
                current: &inputs[..259],
                next: &inputs[267..OOD],
                public: &[],
                challenges: [inputs[OOD + 1], inputs[OOD + 2]],
                public_eval: inputs[OOD + 3],
            },
            |v| expected.push(v),
        );
        for range in [0..BASE, BASE..expected.len()] {
            let p = Program::compile(t, &t.residuals[range.clone()]);
            assert_eq!(execute(p, &inputs), expected[range]);
        }
    }

    #[test]
    fn single_statement_degree_and_evaluator() {
        let [a, b, c] = single_programs();
        check_outer(|| SingleStatementL2For::<4>::new([0; 32]).unwrap(), a);
        check_outer(|| SingleStatementL2For::<16>::new([0; 32]).unwrap(), b);
        check_outer(|| SingleStatementL2For::<32>::new([0; 32]).unwrap(), c);
    }
    pub(super) fn check_outer<A: Air<Fp4>>(new: impl Fn() -> A, program: Program) {
        let air = new();
        let trace = trace_air(new(), BTreeMap::new());
        // Count every main, fixed, auxiliary and shifted tap as degree one.
        // The evaluation point contributes one, challenges and public data zero.
        let mut degree = vec![0usize; INPUTS];
        degree[..=OOD].fill(1);
        for node in &trace.nodes {
            degree.push(match *node {
                Expr::Literal(_) => 0,
                Expr::Binary(Op::Mul, Reg(a), Reg(b)) => degree[a] + degree[b],
                Expr::Binary(_, Reg(a), Reg(b)) => degree[a].max(degree[b]),
            });
        }
        let max = trace.residuals.iter().map(|r| degree[r.0]).max().unwrap();
        assert_eq!((trace.residuals.len(), max), (253, 8));
        let inputs: [Fp4; INPUTS] = core::array::from_fn(sample);
        let mut expected = Vec::new();
        air.eval_constraints(
            Frame {
                x: inputs[OOD],
                current: &inputs[..259],
                next: &inputs[267..OOD],
                public: &[],
                challenges: [inputs[OOD + 1], inputs[OOD + 2]],
                public_eval: inputs[OOD + 3],
            },
            |v| expected.push(v),
        );
        assert_eq!(execute(program, &inputs), expected);
    }

    #[test]
    fn quartic_programs_match_native_residuals() {
        let t = inner();
        check::<4>(&t);
        check::<16>(&t);
        check::<32>(&t);
        let t = outer();
        let inputs: [Fp4; INPUTS] = core::array::from_fn(sample);
        let mut expected = Vec::new();
        Outer::eval_bound(
            &Frame {
                x: inputs[0],
                current: &inputs[..85],
                next: &inputs[93..OUTER],
                public: &[],
                challenges: [inputs[0]; 2],
                public_eval: inputs[0],
            },
            inputs[OUTER],
            inputs[OUTER + 1..OUTER + 1 + wrap::Q].try_into().unwrap(),
            |v| expected.push(v),
        );
        assert_eq!(
            execute(Program::compile(&t, &t.residuals), &inputs),
            expected
        );
    }
    #[test]
    fn quartic_sources_are_reproducible() {
        let files = sources();
        assert_eq!(files, sources());
        output(
            &quorum_dir().unwrap().join("contracts/src/generated"),
            &files,
            true,
        )
        .unwrap();
    }
}
