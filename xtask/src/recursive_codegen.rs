use super::{HEAD, hex};
use air::Field;
use pq_field::{Fp, Fp3};
use recursion::{RecAir, RecSlhAggAir};
use stark_core::{Air, Frame, root};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fmt::Write,
    fs,
    ops::{Add, Mul, Sub},
};
use wrap::{NEXT, WIDTH, WrapAir, l1_key, schedule::*};
const TEMP: usize = 608;
const LIT: usize = 320;
#[derive(Default)]
struct Trace {
    code: Vec<u8>,
    literals: Vec<u64>,
    ops: BTreeMap<u32, Reg>,
    lifts: Vec<u64>,
    dynamic: Vec<[u64; 3]>,
    rec: bool,
}
thread_local! {static TRACE:RefCell<Trace>=RefCell::default();}
#[derive(Clone, Copy)]
struct Reg(usize);
impl Reg {
    fn binary(self, rhs: Self, op: u32) -> Self {
        TRACE.with_borrow_mut(|t| {
            let a = self.0;
            let b = rhs.0;
            assert!(a < 32768 && b < 32768);
            let word = op << 30 | (a as u32) << 15 | b as u32;
            let r = Reg(TEMP + t.ops.len());
            *t.ops.entry(word).or_insert_with(|| {
                t.code.extend(word.to_be_bytes());
                r
            })
        })
    }
    fn emit(self) {
        TRACE.with_borrow_mut(|t| t.code.extend((0xc0000000 | self.0 as u32).to_be_bytes()));
    }
}
impl Add for Reg {
    type Output = Self;
    fn add(self, b: Self) -> Self {
        self.binary(b, 0)
    }
}
impl Sub for Reg {
    type Output = Self;
    fn sub(self, b: Self) -> Self {
        self.binary(b, 1)
    }
}
impl Mul for Reg {
    type Output = Self;
    fn mul(self, b: Self) -> Self {
        self.binary(b, 2)
    }
}
impl Default for Reg {
    fn default() -> Self {
        Self::lift(Fp::ZERO)
    }
}
impl Field for Reg {
    fn lift(x: Fp) -> Self {
        TRACE.with_borrow_mut(|t| {
            let v = x.as_u64();
            let i = t.lifts.len();
            t.lifts.push(v);
            if t.rec
                && let Some(&[a, b, c]) = t.dynamic.get(i)
                && (a != b || a != c)
            {
                assert_eq!(a, v);
                if [a, b, c] == [4, 16, 32] {
                    return Reg(280);
                }
                assert_eq!(
                    [a, b, c],
                    [4, 16, 32].map(|m| root(m * 8192).inv().unwrap().as_u64())
                );
                return Reg(281);
            }
            let id = t.literals.iter().position(|&x| x == v).unwrap_or_else(|| {
                t.literals.push(v);
                t.literals.len() - 1
            });
            assert!(LIT + id < TEMP);
            Reg(LIT + id)
        })
    }
}
fn regs<const N: usize>(i: usize) -> [Reg; N] {
    core::array::from_fn(|j| Reg(i + j))
}
fn rec<const M: usize, A: Air>(air: &A, dynamic: Vec<[u64; 3]>) -> Trace {
    assert_eq!(A::PUBLIC_INPUTS_LEN, M * 48);
    assert_eq!(A::NEXT_COLS, RecAir::<M>::NEXT_COLS);
    assert_eq!(stark_core::ood_len::<A>(), 276);
    TRACE.set(Trace {
        rec: true,
        dynamic,
        ..Trace::default()
    });
    air.eval_constraints(
        Frame {
            x: Reg(276),
            current: &regs::<239>(0),
            next: &regs::<30>(246),
            public: &[],
            public_eval: Reg(279),
            challenges: regs(277),
        },
        Reg::emit,
    );
    TRACE.take()
}
fn data(out: &mut String, name: &str, v: &[u8]) {
    writeln!(out, "    bytes internal constant {name} =").unwrap();
    for line in v.chunks(48) {
        writeln!(out, "        hex\"{}\"", hex(line)).unwrap();
    }
    out.pop();
    out.push_str(";\n");
}
fn constants<const M: usize, A: Air, B: Air>(
    out: &mut String,
    prefix: &str,
    key: recursion::L1Key,
    expected: [u8; 48],
) {
    assert_eq!(key.n, M * recursion::PERIOD);
    data(
        out,
        &format!("{prefix}L1_PREFIX_{M}"),
        &key.prefix::<A>().unwrap().state(),
    );
    data(
        out,
        &format!("{prefix}KEY_{M}"),
        key.root.unwrap().map(Fp::to_be_bytes).as_flattened(),
    );
    let state = wrap::l2_key().prefix::<B>().unwrap().state();
    assert_eq!(state, expected);
    if M == 4 {
        data(out, &format!("{prefix}L2_PREFIX"), &state);
    }
}

fn v2_constants<const M: usize>(out: &mut String) {
    constants::<M, RecAir<M>, WrapAir<M>>(
        out,
        "",
        l1_key::<M>().unwrap(),
        wrap::l2_key().prefix::<WrapAir<4>>().unwrap().state(),
    );
    use stark_core::security::{ChallengeField::Cubic, SoundnessReport};
    use stark_core::sig::{SIG_PARAMS, SigAir};
    fn budget<A: Air>(params: stark_core::Params, n: usize) -> SoundnessReport {
        SoundnessReport::calculate(
            params,
            n,
            A::MAX_DEGREE,
            Cubic,
            A::NUM_CONSTRAINTS.max(stark_core::ood_len::<A>()),
            A::NUM_CONSTRAINTS,
        )
    }
    let low = budget::<SigAir<4>>(SIG_PARAMS, 4 * air::SLOT);
    let mid = budget::<RecAir<M>>(recursion::L1_PARAMS, M * recursion::PERIOD);
    let high = budget::<WrapAir<M>>(wrap::L2_PARAMS, wrap::ROWS);
    let union = SoundnessReport::union_bound(M, &low, &mid, &high);
    assert_eq!(union, recursion::union_bits::<M>());
    assert!(union >= 101.0);
    println!(
        "N={} Johnson bits L0={:.6} L1={:.6} L2={:.6} union={union:.6}",
        4 * M,
        low.proven_johnson_bits,
        mid.proven_johnson_bits,
        high.proven_johnson_bits
    );
    let t = Table::new::<M>(&[Fp::ZERO; wrap::CONTEXT], &L1Derived::default()).unwrap();
    println!("M={M} slots={} total={}", t.slots, 28 * t.slots);
}
// Canonicalize commutative operations, remove neutral elements and lower
// the four multiplications of an S-box to one seventh-power instruction.
// A backwards liveness pass keeps intermediate squares used elsewhere.
fn compact(t: &Trace) -> Vec<u32> {
    let mut registers: Vec<u32> = (0..TEMP as u32).collect();
    let mut ops = Vec::new();
    let mut ids = BTreeMap::new();
    let mut outputs = Vec::new();
    let zero = LIT as u32 + t.literals.iter().position(|&x| x == 0).unwrap() as u32;
    let one = t
        .literals
        .iter()
        .position(|&x| x == 1)
        .map(|i| (LIT + i) as u32)
        .unwrap();
    let mut powers: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    for &bytes in t.code.as_chunks::<4>().0 {
        let word = u32::from_be_bytes(bytes);
        let mut op = word >> 30;
        let mut a = registers[((word >> 15) & 32767) as usize];
        let mut b = registers[(word & 32767) as usize];
        if op == 3 {
            outputs.push(b);
            continue;
        }
        if op != 1 && a > b {
            core::mem::swap(&mut a, &mut b);
        }
        let mut power = None;
        let dest = match op {
            0 if a == zero => b,
            0 | 1 if b == zero => a,
            1 if a == b => zero,
            2 if a == zero || b == zero => zero,
            2 if a == one => b,
            2 if b == one => a,
            _ => {
                if op == 2 {
                    let (x, m) = powers.get(&a).copied().unwrap_or((a, 1));
                    let (y, n) = powers.get(&b).copied().unwrap_or((b, 1));
                    if x == y && m + n <= 7 {
                        if m + n == 7 {
                            op = 4;
                            a = x;
                            b = x;
                        } else {
                            power = Some((x, m + n));
                        }
                    }
                }
                *ids.entry((op, a, b)).or_insert_with(|| {
                    let id = (TEMP + ops.len()) as u32;
                    if let Some(v) = power {
                        powers.insert(id, v);
                    }
                    ops.push((op, a, b));
                    id
                })
            }
        };
        registers.push(dest);
    }
    let mut live = vec![false; TEMP + ops.len()];
    for &i in &outputs {
        live[i as usize] = true;
    }
    for (i, &(_, a, b)) in ops.iter().enumerate().rev() {
        if live[TEMP + i] {
            live[a as usize] = true;
            live[b as usize] = true;
        }
    }
    let mut packed = Vec::new();
    for (i, (op, a, b)) in ops.into_iter().enumerate() {
        if live[TEMP + i] {
            registers[TEMP + i] = (TEMP + packed.len()) as u32;
            packed.push(op << 28 | registers[a as usize] << 14 | registers[b as usize]);
        }
    }
    packed.extend(outputs.into_iter().map(|i| 3 << 28 | registers[i as usize]));
    packed
}
// Intermediate lanes have 85 bits. Track an exclusive upper bound in
// multiples of P, and reduce a sum when a lane could carry. A difference
// borrows a power-of-two multiple of P at least as large as the RHS bound.
// Multiplication resets the bound and its largest sum fits in 173 bits.
fn pack(code: &[u32]) -> Vec<u8> {
    let mut bounds = vec![1u32; TEMP];
    let mut out = Vec::new();
    let mut outputs = Vec::new();
    for &word in code {
        let a = (word >> 14) & 16383;
        let b = word & 16383;
        assert!(a < 8192 && b < 8192);
        let x = bounds[a as usize];
        let y = bounds[b as usize];
        let (op, bound) = match word >> 28 {
            0 if x + y <= 1 << 21 => (0, x + y),
            0 => (2, 1),
            1 if x + y.next_power_of_two() <= 1 << 21 => {
                (4 + y.next_power_of_two().ilog2(), x + y.next_power_of_two())
            }
            1 => (3, 1),
            2 => (1, 1),
            4 => (25, 1),
            _ => {
                assert!(y < 1 << 21);
                outputs.push(b as u16);
                continue;
            }
        };
        bounds.push(bound);
        out.extend((op << 26 | a << 13 | b).to_be_bytes());
    }
    // Horner evaluation consumes the last residual first.
    out.extend(outputs.into_iter().rev().flat_map(u16::to_be_bytes));
    out
}
const SHIFT: usize = WIDTH + 7;
const PHASE: usize = SHIFT + NEXT.len();
const QUERY: usize = PHASE + 4;
const SPARSE: usize = QUERY + Q;
const CONSTANTS: usize = SPARSE + S;
fn rec_circuit(a: &impl Air, b: &impl Air, c: &impl Air) -> Trace {
    let lifts = [
        rec::<4, _>(a, vec![]),
        rec::<16, _>(b, vec![]),
        rec::<32, _>(c, vec![]),
    ]
    .map(|t| t.lifts);
    let [x, y, z] = lifts;
    assert_eq!(x.len(), y.len());
    assert_eq!(x.len(), z.len());
    rec::<4, _>(a, (0..x.len()).map(|i| [x[i], y[i], z[i]]).collect())
}
fn circuits() -> (Trace, Trace) {
    let rec = rec_circuit(
        &RecAir::<4>::new().unwrap(),
        &RecAir::<16>::new().unwrap(),
        &RecAir::<32>::new().unwrap(),
    );
    evaluate(
        &Frame {
            x: Reg(0),
            current: &regs::<WIDTH>(0),
            next: &regs::<{ NEXT.len() }>(SHIFT),
            public: &[],
            public_eval: Reg(0),
            challenges: regs(0),
        },
        regs(PHASE),
        &regs::<Q>(QUERY),
        &regs::<S>(SPARSE),
        &regs::<K>(CONSTANTS),
        Reg::emit,
    );
    (rec, TRACE.take())
}
// The first residuals are precisely the Poseidon taps. Compile the rest
// from the same Field trace after pruning the now-dead permutation graph.
fn schedule(t: &Trace, skip: usize) -> Vec<u32> {
    let mut trace = Trace {
        literals: t.literals.clone(),
        ..Trace::default()
    };
    let mut count = 0;
    for &bytes in t.code.as_chunks::<4>().0 {
        if bytes[0] >> 6 == 3 {
            count += 1;
            if count <= skip {
                continue;
            }
        }
        trace.code.extend(bytes);
    }
    compact(&trace)
}

fn native(out: &mut String, name: &str, size_name: &str, rounds: &str, t: &Trace, n: usize) {
    use pq_hash::poseidon2_w12::DIAG;
    let skip = if t.rec { 118 } else { 36 };
    let code = schedule(t, skip);
    let len = code.len() - (n - skip);
    let packed = pack(&code);
    let (ops, outputs) = packed.split_at(4 * len);
    let size = TEMP + len;
    let words = if t.rec { size } else { 544 };
    writeln!(
        out,
        "    uint256 internal constant {size_name}_SIZE = {words};"
    )
    .unwrap();
    writeln!(out,"    function eval{name}(uint256[] memory registers, uint256 alpha) internal pure returns(uint256 sum) {{
        bytes memory rounds = {rounds};
        assembly (\"memory-safe\") {{").unwrap();
    out.push_str(include_str!("cubic.yul"));
    let total = (0..12)
        .map(|i| format!("mload(add(p,{}))", 32 * i))
        .reduce(|a, b| format!("add({a},{b})"))
        .unwrap();
    let mut diag = String::new();
    for (i, d) in DIAG.iter().enumerate() {
        let j = 32 * i;
        let mut v = format!("mload(add(p,{j}))");
        if i == 7 || i == 8 {
            v = format!("reduce({v})");
        }
        // The S-box tap is canonical. Reduce the two other negative inputs before subtraction.
        let term = match *d {
            1 => v,
            2 => format!("shl(1,{v})"),
            3 => format!("add({v},shl(1,{v}))"),
            4 => format!("shl(2,{v})"),
            d if d == pq_field::P - 2 => format!("sub(shr(3,BIAS_32P),shl(1,{v}))"),
            d if d == pq_field::P - 3 => format!("sub(shr(3,BIAS_32P),add({v},shl(1,{v})))"),
            d if d == pq_field::P - 4 => format!("sub(shr(3,BIAS_32P),shl(2,{v}))"),
            _ => format!("scale({v},{d})"),
        };
        writeln!(
            diag,
            "                    mstore(add(p,{j}),add(total,{term}))"
        )
        .unwrap();
    }
    out.push_str(
        &include_str!("poseidon.yul")
            .replace("@SUM@", &total)
            .replace("@DIAG@", &diag),
    );
    if t.rec {
        out.push_str("            function save(d,v,unused) { mstore(d,v) }\n");
    } else {
        out.push_str(
            "            function save(d,v,gate) { mstore(d,add(mload(d),times(gate,v))) }\n",
        );
    }
    writeln!(
        out,
        "            // The caller allocates the register file first. Check the
            // allocation before using constant offsets in the schedule.
            if iszero(eq(registers,128)) {{ revert(0,0) }}
            let base := 160
            alpha := expand(alpha)
            {{
                let p := add(base,10240)
                let dst := add(p,384)
                let rc := add(rounds,32)
                mcopy(p,base,384)
                mix(p)"
    )
    .unwrap();
    // Slots 320..332 hold the state and 332..450 the residuals.
    if t.rec {
        out.push_str(
            "                for {let j := 0} lt(j,1536) {j := add(j,384)} {
                    full(p,rc)
                    capture(p,add(add(base,384),j),add(dst,j),0)
                    rc := add(rc,96)
                }
                partial(p,rc,add(base,1920),add(dst,1536),22,0)
                rc := add(rc,176)
                for {let j := 0} lt(j,1536) {j := add(j,384)} {
                    full(p,rc)
                    capture(p,add(add(base,2624),j),add(add(dst,2240),j),0)
                    rc := add(rc,96)
                }
",
        );
    } else {
        let next = 32 * (WIDTH + 7);
        let phase = next + 32 * NEXT.len();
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
    }
    out.push_str("            }\n");
    if t.rec {
        out.push_str("            let pad := wide(P,P,P)\n");
        let mut uses = vec![0; size];
        for &w in ops.as_chunks::<4>().0 {
            let word = u32::from_be_bytes(w) as usize;
            uses[(word >> 13) & 8191] += 1;
            uses[word & 8191] += 1;
        }
        for &w in outputs.as_chunks::<2>().0 {
            uses[u16::from_be_bytes(w) as usize] += 1;
        }
        let mut expr: Vec<_> = (0..size)
            .map(|i| format!("mload({})", 160 + 32 * i))
            .collect();
        for (i, x) in t.literals.iter().enumerate() {
            expr[LIT + i] = format!("shl(170,{x})");
        }
        let mut depth = vec![0; size];
        for (i, &w) in ops.as_chunks::<4>().0.iter().enumerate() {
            let word = u32::from_be_bytes(w) as usize;
            let (a, b) = ((word >> 13) & 8191, word & 8191);
            let (x, y) = (&expr[a], &expr[b]);
            let e = match word >> 26 {
                0 => format!("add({x},{y})"),
                1 if (LIT..TEMP).contains(&a) => format!("scale({y},{})", t.literals[a - LIT]),
                1 if (LIT..TEMP).contains(&b) => format!("scale({x},{})", t.literals[b - LIT]),
                1 if a == b => format!("square({x})"),
                1 => format!("times({x},{y})"),
                op @ 4..=24 => format!("sub(add({x},shl({},pad)),{y})", op - 4),
                op => panic!("unsupported schedule op {op}"),
            };
            let d = TEMP + i;
            let cost = 1 + depth[a] + depth[b];
            if uses[d] == 1 && cost <= 3 {
                expr[d] = e;
                depth[d] = cost;
            } else {
                writeln!(out, "            mstore({},{e})", 160 + 32 * d).unwrap();
            }
        }
        for (i, &w) in outputs.as_chunks::<2>().0.iter().rev().enumerate() {
            writeln!(
                out,
                "            mstore({},{})",
                10784 + 32 * (skip + i),
                expr[u16::from_be_bytes(w) as usize]
            )
            .unwrap();
        }
    } else {
        // The small native loops mirror schedule::evaluate. Pin their column
        // offsets and residual span here, alongside the register allocator.
        assert_eq!(
            (WIDTH, SHIFT, PHASE, QUERY, SPARSE, CONSTANTS, K, n),
            (69, 76, 120, 124, 203, 209, 27, 114)
        );
        out.push_str(include_str!("wrap.yul"));
    }
    writeln!(out, "            {{ let ptr := {}", 10784 + 32 * n).unwrap();
    out.push_str(include_str!("residuals.yul"));
    out.push_str("            }\n        }\n    }\n");
    println!("{name} native schedule ops={len}, residuals={n}");
}

// Generate the three fixed-size dot products from the same memory layout.
// A single accumulator contains at most 32 products of two field words.
fn dot_kernels() -> String {
    const BASE: usize = 160;
    const WEIGHTS: usize = BASE + 3 * 64 * 32;
    assert_eq!((WIDTH, SHIFT, WEIGHTS + 3 * SHIFT * 32), (69, 76, 13600));
    let dot = |cols: &[usize], public: bool| {
        let mut code = String::new();
        let load = if public { "mload" } else { "calldataload" };
        for &i in cols {
            writeln!(
                code,
                "                {{ let k:=shr(192,{load}(add(src,{})))",
                8 * i
            )
            .unwrap();
            for (j, name) in ["a", "b", "c"].iter().enumerate() {
                let ptr = if public {
                    BASE + 32 * (3 * i + j)
                } else {
                    WEIGHTS + 32 * (SHIFT * j + i)
                };
                writeln!(
                    code,
                    "                  {name}:=add({name},mul(k,mload({ptr})))"
                )
                .unwrap();
            }
            code.push_str("                }\n");
        }
        code
    };
    let mut runs = String::new();
    let remaining: Vec<_> = (0..WIDTH).filter(|i| !NEXT.contains(i)).collect();
    for (j, cols) in [&NEXT[..12], &NEXT[12..29], &NEXT[29..], &remaining]
        .iter()
        .enumerate()
    {
        runs.push_str("            {\n                let a:=0 let b:=0 let c:=0\n");
        runs.push_str(&dot(cols, false));
        runs.push_str(
            "                let v:=or(shl(128,mod(a,P)),or(shl(64,mod(b,P)),mod(c,P)))\n",
        );
        if j == 0 {
            runs.push_str("                cur:=v\n                nxt:=times(v,mload(t))\n");
        } else {
            runs.push_str("                cur:=plus(cur,v)\n");
            if j < 3 {
                writeln!(
                    runs,
                    "                nxt:=plus(nxt,times(v,mload(add(t,{}))))",
                    32 * j
                )
                .unwrap();
            }
        }
        runs.push_str("            }\n");
    }
    let mut horner = String::new();
    for (j, name) in ["a", "b", "c"].iter().enumerate() {
        let addr = |i: usize| BASE + 32 * (64 * j + i);
        writeln!(horner, "            let {name}:=mload({})", addr(63)).unwrap();
        for i in (0..63).step_by(3).rev() {
            writeln!(horner,"            {name}:=mod(add(mload({}),mul(x,add(mload({}),mul(x,add(mload({}),mul(x,{name})))))),P)",addr(i),addr(i+1),addr(i+2)).unwrap();
        }
    }
    include_str!("dots.yul")
        .replace("@RUNS@", runs.trim_end())
        .replace(
            "@PUBLIC@",
            dot(&(0..32).collect::<Vec<_>>(), true).trim_end(),
        )
        .replace("@HORNER@", horner.trim_end())
}

fn field_constants(out: &mut String) {
    out.push_str(
        "    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant BIAS_32P = 0x7fffffff80000000800003fffffffc0000000400001fffffffe000000020;
    uint256 private constant WIDE = 0x1fffffffffffffffffffff;
",
    );
}

fn residual_example(out: &mut String, name: &str, residuals: &[Fp3]) {
    let alpha = Fp3([17u32, 19, 23].map(Fp::from));
    let oracle = residuals
        .iter()
        .rev()
        .fold(Fp3::ZERO, |s, &v| s * alpha + v);
    writeln!(
        out,
        "    uint192 internal constant {name}_EXAMPLE = 0x{};",
        hex(&oracle.to_be_192())
    )
    .unwrap();
}

pub fn generate() {
    let (rec, wrap) = circuits();
    let mut out =
        format!("{HEAD}library P2SpxRecursivePrecomputed {{\n    // forgefmt: disable-start\n");
    v2_constants::<4>(&mut out);
    v2_constants::<16>(&mut out);
    v2_constants::<32>(&mut out);
    assert!(NEXT.iter().copied().eq((0..12).chain(36..53).chain(54..69)));
    data(
        &mut out,
        "REC_NEXT",
        &RecAir::<4>::NEXT_COLS
            .iter()
            .map(|&i| i as u8)
            .collect::<Vec<_>>(),
    );
    use pq_hash::poseidon2_w12::{EXTERNAL_FINAL, EXTERNAL_INITIAL, INTERNAL};
    let rc: Vec<_> = EXTERNAL_INITIAL
        .into_iter()
        .flatten()
        .chain(INTERNAL)
        .chain(EXTERNAL_FINAL.into_iter().flatten())
        .flat_map(u64::to_be_bytes)
        .collect();
    data(&mut out, "ROUNDS", &rc);
    field_constants(&mut out);
    for (name, t, n) in [("REC", rec, 247), ("WRAP", wrap, RESIDUALS)] {
        assert_eq!(t.code.len() / 4 - t.ops.len(), n);
        native(&mut out, name, name, "ROUNDS", &t, n);
        // Cross-language fixtures also exercise residuals that vanish on valid rows.
        let (_, residuals) = if t.rec {
            rec_example::<32>(&RecAir::<32>::new().unwrap())
        } else {
            wrap_example()
        };
        residual_example(&mut out, name, &residuals);
    }
    out.push_str(&dot_kernels());
    // Kernel oracles use the same inverse FFT and coefficient order as FRI.
    let values = inputs();
    let ratio = values[64];
    let mut group = values[..8].to_vec();
    stark_core::Fft::new(8, true).apply(&mut group);
    let eval = |v: &[Fp3], x: Fp3| v.iter().rev().fold(Fp3::ZERO, |a, &c| a * x + c);
    let words: Vec<_> = (0..1536u32).map(|i| -Fp::from(i + 1).pow(31)).collect();
    let public = RecAir::<32>::new()
        .unwrap()
        .public_eval(&words, [Fp3::ZERO, ratio]);
    for (name, v) in [
        ("RATIO", ratio),
        ("FOLD", eval(&group, ratio)),
        ("HORNER", eval(&values[..64], Fp3::from_base(-Fp::ONE))),
        ("PUBLIC_RLC", public),
    ] {
        writeln!(
            out,
            "    uint192 internal constant {name}_EXAMPLE = 0x{};",
            hex(&v.to_be_192())
        )
        .unwrap();
    }
    out.push_str("    // forgefmt: disable-end\n}\n");
    output(
        "contracts/src/generated/P2SpxRecursivePrecomputed.sol",
        &out,
    );
}

fn slh_constants<const M: usize>(out: &mut String) {
    constants::<M, RecSlhAggAir<M>, wrap::WrapSlhAir<M>>(
        out,
        "SLH_",
        wrap::slh_l1b_key::<M>().unwrap(),
        wrap::SLH_L2_PREFIX,
    );
    let union = recursion::slh_union_bits::<M>();
    assert!(union >= 101.0);
    println!("N={} SLH union bits={union:.6}", 4 * M);
}

fn slh_circuit() -> Trace {
    rec_circuit(
        &RecSlhAggAir::<4>::new().unwrap(),
        &RecSlhAggAir::<16>::new().unwrap(),
        &RecSlhAggAir::<32>::new().unwrap(),
    )
}

pub fn generate_slh() {
    let mut out = format!(
        "{HEAD}import {{P2SpxRecursivePrecomputed as Shared}} from \"./P2SpxRecursivePrecomputed.sol\";\n\nlibrary SlhRecursivePrecomputed {{\n    // forgefmt: disable-start\n"
    );
    slh_constants::<4>(&mut out);
    slh_constants::<16>(&mut out);
    slh_constants::<32>(&mut out);
    field_constants(&mut out);
    let t = slh_circuit();
    let n = RecSlhAggAir::<4>::NUM_CONSTRAINTS;
    assert_eq!(t.code.len() / 4 - t.ops.len(), n);
    native(&mut out, "SlhRec", "SLH_REC", "Shared.ROUNDS", &t, n);
    let (_, residuals) = rec_example::<32>(&RecSlhAggAir::<32>::new().unwrap());
    residual_example(&mut out, "SLH_REC", &residuals);
    out.push_str("    // forgefmt: disable-end\n}\n");
    output("contracts/src/generated/SlhRecursivePrecomputed.sol", &out);
}

fn output(path: &str, out: &str) {
    match std::env::args().nth(2).as_deref() {
        Some("--check") => assert_eq!(out, fs::read_to_string(path).unwrap(), "stale {path}"),
        None => fs::write(path, out).unwrap(),
        _ => panic!("expected [--check]"),
    }
}

fn deployed(contract: &str, osaka: bool) -> Vec<u8> {
    let mut forge = std::process::Command::new("forge");
    forge
        .current_dir("contracts")
        .args(["inspect", "--offline", contract, "deployedBytecode"]);
    if osaka {
        forge.env("FOUNDRY_CONFIG", "foundry.osaka.toml").args([
            "--out",
            "out-osaka",
            "--cache-path",
            "cache/osaka",
        ]);
    } else {
        forge.env("FOUNDRY_CONFIG", "foundry.toml");
    }
    let result = forge.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let text = std::str::from_utf8(&result.stdout)
        .unwrap()
        .trim()
        .strip_prefix("0x")
        .unwrap();
    assert!(text.len().is_multiple_of(2) && (48..=49152).contains(&text.len()));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn pin(out: &mut String, name: &str, contract: &str, both: bool) {
    let bytes = deployed(contract, false);
    if both {
        assert_eq!(
            bytes,
            deployed(contract, true),
            "{contract} differs between Prague and Osaka"
        );
    }
    writeln!(
        out,
        "    bytes32 internal constant {name} = 0x{};",
        hex(&pq_hash::keccak256(&bytes))
    )
    .unwrap();
    println!("{contract} bytes={}", bytes.len());
}
const END: &str = "    // forgefmt: disable-end\n}\n";

/// Pin both callees without embedding their runtimes in verifier initcode.
pub fn runtime() {
    let mut out = format!("{HEAD}library RecursiveRuntime {{\n    // forgefmt: disable-start\n");
    pin(&mut out, "WRAP_HASH", "WrapBindingAndAir", false);
    pin(&mut out, "REC_HASH", "RecAirEval", false);
    out.push_str(END);
    output("contracts/src/generated/RecursiveRuntime.sol", &out);
}

pub fn slh_runtime() {
    let path = "contracts/src/generated/SlhRecursiveRuntime.sol";
    let mut out = format!("{HEAD}library SlhRecursiveRuntime {{\n    // forgefmt: disable-start\n");
    pin(&mut out, "SLH_WRAP_HASH", "SlhWrapBindingAndAir", true);
    pin(&mut out, "SLH_REC_HASH", "SlhRecAirEval", true);
    // Recompile the verifier against the new evaluator pins before hashing it.
    // Only the aggregator references the verifier pin.
    if std::env::args().nth(2).is_none() {
        fs::write(
            path,
            format!("{out}    bytes32 internal constant SLH_VERIFIER_HASH = 0;\n{END}"),
        )
        .unwrap();
    }
    pin(
        &mut out,
        "SLH_VERIFIER_HASH",
        "SlhRecursiveBatchVerifier",
        true,
    );
    out.push_str(END);
    output(path, &out);
}

fn inputs() -> Vec<Fp3> {
    (0..TEMP)
        .map(|i| {
            Fp3(core::array::from_fn(|j| {
                let x = Fp::from((3 * i + j + 1) as u32);
                -x.pow(31)
            }))
        })
        .collect()
}
fn rec_example<const M: usize>(air: &impl Air) -> (Vec<Fp3>, Vec<Fp3>) {
    let mut r = inputs();
    r[280] = Fp3::from_base(Fp::from(M as u32));
    r[281] = Fp3::from_base(root(M * 8192).inv().unwrap());
    let mut expected = Vec::new();
    air.eval_constraints(
        Frame {
            x: r[276],
            current: &r[..239],
            next: &r[246..276],
            public: &[],
            public_eval: r[279],
            challenges: [r[277], r[278]],
        },
        |v| expected.push(v),
    );
    (r, expected)
}
fn wrap_example() -> (Vec<Fp3>, Vec<Fp3>) {
    let r = inputs();
    let mut expected = Vec::new();
    evaluate(
        &Frame {
            x: r[0],
            current: &r[..WIDTH],
            next: &r[SHIFT..PHASE],
            public: &[],
            public_eval: Fp3::ZERO,
            challenges: [Fp3::ZERO; 2],
        },
        r[PHASE..QUERY].try_into().unwrap(),
        &r[QUERY..SPARSE],
        &r[SPARSE..CONSTANTS],
        &r[CONSTANTS..CONSTANTS + K],
        |v| expected.push(v),
    );
    (r, expected)
}
#[cfg(test)]
mod tests {
    use super::*;
    // Interpret the arithmetic graph before native lowering and compare all
    // residuals, including constraints that vanish on every valid proof.
    fn run(t: &Trace, mut r: Vec<Fp3>, n: usize) -> Vec<Fp3> {
        for (i, &word) in t.literals.iter().enumerate() {
            r[LIT + i] = Fp3::from_base(Fp::from_canonical_checked(word).unwrap());
        }
        let data = pack(&compact(t));
        let (ops, outputs) = data.split_at(data.len() - 2 * n);
        for &word in ops.as_chunks::<4>().0 {
            let ins = u32::from_be_bytes(word) as usize;
            let x = r[(ins >> 13) & 8191];
            let y = r[ins & 8191];
            let v = match ins >> 26 {
                0 | 2 => x + y,
                1 => x * y,
                3..=24 => x - y,
                25 => x.pow(7),
                _ => panic!(),
            };
            r.push(v);
        }
        outputs
            .as_chunks::<2>()
            .0
            .iter()
            .rev()
            .map(|&word| r[u16::from_be_bytes(word) as usize])
            .collect()
    }
    fn check<const M: usize>(t: &Trace) {
        let (r, expected) = rec_example::<M>(&RecAir::<M>::new().unwrap());
        assert_eq!(run(t, r, 247), expected);
    }
    #[test]
    fn slh_compiled_residuals() {
        fn check<const M: usize>(t: &Trace) {
            let (r, expected) = rec_example::<M>(&RecSlhAggAir::<M>::new().unwrap());
            assert_eq!(run(t, r, expected.len()), expected);
        }
        let t = slh_circuit();
        check::<4>(&t);
        check::<16>(&t);
        check::<32>(&t);
    }
    #[test]
    fn every_compiled_residual() {
        let (rec, wrap) = circuits();
        check::<4>(&rec);
        check::<16>(&rec);
        check::<32>(&rec);
        let (r, expected) = wrap_example();
        assert_eq!(run(&wrap, r, RESIDUALS), expected);
    }
}
