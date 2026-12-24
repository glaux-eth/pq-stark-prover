//! One fixed program per child AIR. D is the committed fixed-row width.
use super::*;

pub trait Spec: Sync {
    type Child: Air;
    type Hasher: pq_hash::StarkHasher;
    const DOMAIN: &'static [u8];
    const PERIOD: usize;
    const PARAMS: Params;
    const ROWS: usize;
    const CHILD_PERIOD: usize;
    const SINGLE_L2: bool = false;
    const AUX_START: usize =
        MAIN_WIDTH + FIXED_WIDTH + (Self::PERIOD > 8192) as usize + Self::SINGLE_L2 as usize;
    const BITS: usize = (Self::ROWS * Self::PARAMS.blowup).ilog2() as usize;
    fn layout() -> Result<Vec<(usize, usize)>> {
        openings::<Self::Child>(Self::ROWS, Self::CHILD_PERIOD, Self::PARAMS)
    }
}
pub struct VerifyL0<const INITIAL: bool>;
impl<const INITIAL: bool> Spec for VerifyL0<INITIAL> {
    type Child = LeanSphincsAir;
    type Hasher = Poseidon2W12;
    const DOMAIN: &'static [u8] = if INITIAL {
        b"glaux.lean_sphincs.scheme2.initial_l1a.v1"
    } else {
        b"glaux.lean_sphincs.scheme2.l1a.v1"
    };
    const PERIOD: usize = L1A_PERIOD;
    const PARAMS: Params = if INITIAL {
        lean_sphincs_air::PARAMS
    } else {
        RECURSIVE_L0_PARAMS
    };
    const ROWS: usize = lean_sphincs_air::ROWS;
    const CHILD_PERIOD: usize = lean_sphincs_air::PERIOD;
}

pub struct VerifyL1a;
impl Spec for VerifyL1a {
    type Child = L1a;
    type Hasher = Poseidon2K384;
    const DOMAIN: &'static [u8] = b"glaux.lean_sphincs.scheme2.l1b.v1";
    const PERIOD: usize = L1B_PERIOD;
    const PARAMS: Params = L1A_PARAMS;
    const ROWS: usize = L1A_ROWS;
    const CHILD_PERIOD: usize = L1A_PERIOD;
}

pub type L1a = Engine<4, 56, VerifyL0<false>>;
pub type InitialL1a = Engine<4, 56, VerifyL0<true>>;
pub type L1b<const M: usize> = Engine<M, 55, VerifyL1a>;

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

impl<const INITIAL: bool> Engine<4, 56, VerifyL0<INITIAL>> {
    pub fn new(pad: DomainPad) -> Result<Self> {
        let profile = if INITIAL {
            Profile::Initial
        } else {
            Profile::Recursive
        };
        let key = profile.key(pad);
        Self::compile(
            pad,
            key.root.ok_or(Error::Parameters)?,
            profile.prefix(pad)?.state(),
        )
    }

    pub fn preprocess(&self) -> Result<PreprocessedCommit<Poseidon2W12>> {
        self.commit(L1A_PARAMS)
    }
}

impl<const M: usize> L1b<M> {
    /// Check the child commitment against the recursive key for this pad.
    pub fn new(pad: DomainPad, key: &Key<Poseidon2W12>) -> Result<Self> {
        check_key(key, L1a::key(pad))?;
        Self::compile(
            pad,
            key.root.ok_or(Error::Parameters)?,
            key.prefix::<L1a>()?.state(),
        )
    }

    pub fn preprocess(&self) -> Result<PreprocessedCommit<Poseidon2K384>> {
        self.commit(L1B_PARAMS)
    }
}
pub struct Engine<const M: usize, const D: usize, S: Spec> {
    marker: core::marker::PhantomData<S>,
    pub(crate) vk: Digest,
    pub(crate) root: Digest,
    budget: Budget,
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

    pub(crate) fn compile(pad: DomainPad, root: Digest, vk: Digest) -> Result<Self> {
        let (steps, program, budget) = Self::plan(pad)?;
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
            steps,
            program,
            fixed,
        })
    }

    /// Planning needs the L0 key for symbolic evaluation, but no L1 commitment.
    pub fn geometry(pad: DomainPad) -> Result<Budget> {
        Self::plan(pad).map(|(_, _, budget)| budget)
    }
    fn plan(pad: DomainPad) -> Result<(Vec<Step>, Program, Budget)> {
        let valid_fan_in = if S::SINGLE_L2 {
            M == 1
        } else {
            matches!(M, 4 | 16 | 32)
        };
        if MAIN_WIDTH + D != S::AUX_START || !valid_fan_in {
            return Err(Error::Parameters);
        }
        let openings = S::layout()?;
        let (mut steps, input, active) = schedule::<S>(&openings)?;
        // START uses neither a sponge tag nor a path multiplier. Commit the
        // pad here even when the child program is identical for both pads.
        steps[0].constant = Fp::from(pad as u32);
        let program = Program::compile::<S>(&input, pad)?;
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
    pub(crate) fn evaluate<F: Field>(
        root: &Digest,
        vk: &Digest,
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
    fn public_eval(&self, public: &[Fp], challenges: [Fp3; 2]) -> Fp3 {
        public
            .iter()
            .fold(Fp3::ZERO, |a, &x| a * challenges[1] + Fp3::from_base(x))
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        Self::evaluate(&self.root, &self.vk, f, emit)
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
