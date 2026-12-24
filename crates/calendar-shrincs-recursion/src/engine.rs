//! One fixed program per child AIR. D is the committed fixed-row width.
use super::*;

pub trait Spec: Sync {
    type Child: Air;
    const DOMAIN: &'static [u8];
    const PERIOD: usize;
    const PARAMS: Params;
    const ROWS: usize;
    const CHILD_PERIOD: usize;
    const SINGLE_L2: bool = false;
    const AUX_START: usize =
        MAIN_WIDTH + FIXED_WIDTH + 2 * (Self::PERIOD > 8192) as usize + Self::SINGLE_L2 as usize;
    const BITS: usize = (Self::ROWS * Self::PARAMS.blowup).ilog2() as usize;
    fn layout() -> Result<Vec<(usize, usize)>> {
        openings::<Self::Child>(Self::ROWS, Self::CHILD_PERIOD, Self::PARAMS)
    }
}
pub struct VerifyL0;
impl Spec for VerifyL0 {
    type Child = RecursiveLeaf;
    const DOMAIN: &'static [u8] = b"glaux.quorum.calendar-shrincs.l1a.v1";
    const PERIOD: usize = L1A_PERIOD;
    const PARAMS: Params = RECURSIVE_L0_PARAMS;
    const ROWS: usize = recursive::ROWS;
    const CHILD_PERIOD: usize = Self::ROWS;
}
pub struct VerifyL1a;
impl Spec for VerifyL1a {
    type Child = L1a;
    const DOMAIN: &'static [u8] = b"glaux.quorum.calendar-shrincs.l1b.v1";
    const PERIOD: usize = L1B_PERIOD;
    const PARAMS: Params = L1A_PARAMS;
    const ROWS: usize = L1A_ROWS;
    const CHILD_PERIOD: usize = L1A_PERIOD;
}
pub struct VerifyL1b;
impl Spec for VerifyL1b {
    type Child = L1b;
    const DOMAIN: &'static [u8] = PROGRAM;
    const PERIOD: usize = 8192;
    const PARAMS: Params = L1B_PARAMS;
    const ROWS: usize = L1b::ROWS;
    const CHILD_PERIOD: usize = L1B_PERIOD;
    const SINGLE_L2: bool = true;
}

pub type L1a = Engine<4, 57, VerifyL0>;
pub type L1b = Engine<4, 55, VerifyL1a>;
pub type Outer = Engine<1, 56, VerifyL1b>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    pub lane_rows: [usize; 2],
    pub schedule_rows: usize,
    pub rows_per_query: usize,
    pub period: usize,
    pub rows: usize,
    pub query_bits: usize,
    pub openings: Vec<(usize, usize)>,
}

pub struct Engine<const M: usize, const D: usize, S: Spec> {
    marker: core::marker::PhantomData<S>,
    pub(crate) vk: Digest,
    pub(crate) root: Digest,
    budget: Budget,
    pub(crate) hash: Option<Word>,
    pub(crate) steps: Vec<Step>,
    pub(crate) program: Program,
    pub(crate) fixed: Vec<[Fp; D]>,
}
impl<const M: usize, const D: usize, S: Spec> Engine<M, D, S> {
    pub const PERIOD: usize = S::PERIOD;
    pub const ROWS: usize = M * S::PERIOD;

    pub fn fixed_rows(&self) -> &[[Fp; D]] {
        &self.fixed
    }

    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    pub(crate) fn compile(child: &S::Child, key: Key<Poseidon2W12>) -> Result<Self> {
        if key.n != S::ROWS || key.period != S::CHILD_PERIOD || key.params != S::PARAMS {
            return Err(Error::Parameters);
        }
        let root = key.root.ok_or(Error::Parameters)?;
        let vk = key.prefix::<S::Child>()?.state();
        let (steps, program, budget) = Self::plan(child)?;
        let mut counts = vec![0u64; 4 * S::PERIOD + 1];
        for lane in &program.lanes {
            for op in lane {
                counts[op.a] += 1;
                counts[op.b] += 1;
            }
        }
        for step in &steps {
            for id in step.links {
                counts[id] += 1;
            }
        }
        let mut fixed = vec![[Fp::ZERO; D]; S::PERIOD];
        for (r, step) in steps.iter().enumerate() {
            let p = &mut fixed[r];
            let flags = &mut p[CONTROL..OPCODE];
            for (i, v) in flags[..FLAGS].iter_mut().enumerate() {
                *v = fp(step.has(i) as u64);
            }
            flags[WEIGHT] = step.weight;
            flags[OFFSET] = step.offset;
            p[CONSTANT] = step.constant;
            p[RANGE] = fp(r as u64);
            if S::SINGLE_L2 {
                p[D - 1] = fp(step.has(PAD1) as u64);
            }
            if S::PERIOD > 8192 {
                p[D - 1] = fp(step.has(PAD4) as u64);
                p[RANGE13] = fp((r & 8191) as u64);
            }
            for j in 0..2 {
                let inst = program.lanes[j].get(r).copied().unwrap_or_default();
                for bit in 0..fp3_alu::BITS {
                    p[OPCODE + j * fp3_alu::BITS + bit] = fp((inst.op as u64 >> bit) & 1);
                }
                let readers = counts[2 * r + 1 + j];
                if inst.op == fp3_alu::Op::Equal {
                    assert_eq!(readers, 0, "equality checks have no result wire");
                }
                p[RESULT_COUNT + j] = fp(readers);
                let link = step.links[j];
                let addr = port(S::PERIOD, r, j);
                p[LINK_ADDR + j] = fp(if link == 0 {
                    addr
                } else {
                    assert_eq!(counts[addr], 0);
                    link
                } as u64);
                p[LINK_COUNT + j] = if link == 0 {
                    fp(counts[addr])
                } else {
                    -Fp::ONE
                };
                p[LITERAL + j] = inst.k;
                p[OPERAND + 2 * j] = fp(inst.a as u64);
                p[OPERAND + 2 * j + 1] = fp(inst.b as u64);
            }
        }
        Ok(Self {
            marker: core::marker::PhantomData,
            root,
            vk,
            budget,
            hash: None,
            steps,
            program,
            fixed,
        })
    }

    pub fn geometry(child: &S::Child) -> Result<Budget> {
        Self::plan(child).map(|(_, _, budget)| budget)
    }
    fn plan(child: &S::Child) -> Result<(Vec<Step>, Program, Budget)> {
        let fan_in = if S::SINGLE_L2 { 1 } else { 4 };
        if MAIN_WIDTH + D != S::AUX_START || M != fan_in {
            return Err(Error::Parameters);
        }
        let openings = S::layout()?;
        let (steps, input, active) = schedule::<S>(&openings)?;
        let program = Program::compile::<S>(&input, child)?;
        let budget = Budget {
            lane_rows: program.lanes.each_ref().map(Vec::len),
            schedule_rows: active,
            rows_per_query: openings.iter().map(|(len, d)| len / 6 + 1 + d).sum(),
            period: S::PERIOD,
            rows: Self::ROWS,
            query_bits: S::BITS,
            openings,
        };
        Ok((steps, program, budget))
    }
    /// Evaluate with explicit child key operands for Solidity generation.
    pub fn evaluate<F: Field>(
        root: &[F; 6],
        vk: &[F; 6],
        f: Frame<'_, F>,
        mut emit: impl FnMut(F),
    ) {
        let c = f.current;
        let fixed = &c[MAIN_WIDTH..(MAIN_WIDTH + D)];
        let ops = fp3_alu::decode(fixed);
        p2w12_chip::run(c[..12].try_into().unwrap(), |i, v| {
            emit(c[i] - v);
            c[i]
        });
        schedule::eval::<M, S, _>(root, vk, &f, &fixed[CONTROL..OPCODE], &mut emit);
        for (j, flags) in ops.iter().enumerate() {
            let b = 145 + j * 12;
            fp3_alu::eval(
                &c[b..b + 12],
                &f.next[20 + 3 * j..23 + 3 * j],
                flags,
                fixed[LITERAL + j],
                &mut emit,
            );
        }
        logup::eval::<S, _>(&f, &ops, &mut emit);
    }
    pub(crate) fn commit<H: pq_hash::StarkHasher>(
        &self,
        p: Params,
    ) -> Result<PreprocessedCommit<H>> {
        let cols = (0..Self::PREP_COLS)
            .map(|i| self.fixed.iter().map(|r| r[i]).collect())
            .collect();
        PreprocessedCommit::new::<Self>(M * S::PERIOD, p, cols)
    }
}
impl<const M: usize, const D: usize, S: Spec> Air for Engine<M, D, S> {
    const DOMAIN: &'static [u8] = S::DOMAIN;
    const MAIN_COLS: usize = MAIN_WIDTH;
    const PREP_COLS: usize = D;
    const AUX_COLS: usize = 7;
    #[rustfmt::skip]
    const NEXT_COLS: &'static [usize] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        137, 138, 139, 140, 141, 142, 143, 144,
        154, 155, 156, 166, 167, 168, 174, S::AUX_START, S::AUX_START + 5, S::AUX_START + 6,
    ];
    const MAX_DEGREE: usize = 8;
    const NUM_CONSTRAINTS: usize = 247;
    const PUBLIC_INPUTS_LEN: usize = S::Child::PUBLIC_INPUTS_LEN * M;
    fn public_inputs_hash(&self) -> Option<Word> {
        self.hash
    }
    fn public_eval(&self, public: &[Fp], challenges: [Fp3; 2]) -> Fp3 {
        public
            .iter()
            .fold(Fp3::ZERO, |a, &x| a * challenges[1] + Fp3::from_base(x))
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        Self::evaluate(&self.root.map(F::lift), &self.vk.map(F::lift), f, emit)
    }
    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        _: &[Fp],
        challenges: [Fp3; 2],
    ) -> Result<Columns<Fp3>> {
        logup::auxiliary(self, main, challenges)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_leaf_geometry() {
        let plan = L1a::geometry(&RecursiveLeaf).unwrap();
        assert_eq!(
            plan.openings,
            [
                (2590, 18),
                (164, 18),
                (18, 18),
                (24, 15),
                (24, 12),
                (24, 9),
                (12, 7),
            ]
        );
        assert_eq!(plan.query_bits, 18);
        assert!(plan.lane_rows.into_iter().all(|n| n < L1A_PERIOD));
        assert_eq!(L1a::PUBLIC_INPUTS_LEN, 80);
        assert_eq!(L1b::PUBLIC_INPUTS_LEN, 320);
        assert_eq!(Outer::PUBLIC_INPUTS_LEN, 320);
        assert_eq!(stark_core::ood_len::<Outer>(), 277);
        assert_eq!(Outer::DOMAIN, PROGRAM);
    }

    #[test]
    fn all_child_schedules_fit_and_pad_their_last_leaf_blocks() {
        fn check<S: Spec>(flag: usize) {
            let (steps, inputs, used) = schedule::<S>(&S::layout().unwrap()).unwrap();
            assert!(used <= S::PERIOD);
            assert_eq!(inputs.queries.len(), S::PARAMS.queries);
            assert_eq!(
                steps
                    .iter()
                    .filter(|s| s.has(flag) && matches!(s.data, Some(Block::Leaf(..))))
                    .count(),
                S::PARAMS.queries
            );
        }
        check::<VerifyL0>(PAD4);
        check::<VerifyL1b>(PAD1);
        let layout = VerifyL1a::layout().unwrap();
        assert_eq!(layout[1], (57, 23));
        schedule::<VerifyL1a>(&layout).unwrap();
    }
}
