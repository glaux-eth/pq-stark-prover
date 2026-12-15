//! One fixed program per child AIR. D is the committed fixed-row width.
use super::*;

pub trait Spec: Sync {
    type Child: Air;
    type Hasher: pq_hash::StarkHasher;
    const DOMAIN: &'static [u8];
    const PERIOD: usize;
    const PARAMS: Params;
    const ROOT: [u64; 6];
    const OPENINGS: &'static [(usize, usize)];
    const AUX: bool = Self::Child::AUX_COLS != 0;
    /// Rows of a single child proof, before low-degree extension.
    const ROWS: usize;
    const AUX_START: usize = MAIN_WIDTH + FIXED_WIDTH + (Self::PERIOD > 8192) as usize;
    fn vk() -> Digest;
}
pub struct Sig4;
impl Spec for Sig4 {
    type Child = SigAir<4>;
    type Hasher = Poseidon2K384;
    const DOMAIN: &'static [u8] = b"glaux.rec.sig4.v2";
    const PERIOD: usize = crate::PERIOD;
    const ROWS: usize = 4 * air::SLOT;
    const PARAMS: Params = SIG_PARAMS;
    const ROOT: [u64; 6] = SIG_ROOTS[2];
    const OPENINGS: &'static [(usize, usize)] = &crate::schedule::OPENINGS;
    fn vk() -> Digest {
        vk_digest_l0()
    }
}

pub struct Engine<const M: usize, const D: usize, S: Spec> {
    marker: core::marker::PhantomData<S>,
    pub(crate) vk: Digest,
    pub(crate) steps: Vec<Step>,
    pub(crate) program: Program,
    pub(crate) fixed: Vec<[Fp; D]>,
}
impl<const M: usize, const D: usize, S: Spec> Engine<M, D, S> {
    pub fn new() -> Result<Self> {
        assert_eq!(MAIN_WIDTH + D, S::AUX_START);
        assert_eq!(S::ROWS * S::PARAMS.blowup, 1 << 22);
        if !matches!(M, 1 | 2 | 4 | 16 | 32) {
            return Err(Error::Parameters);
        }
        let (steps, input) = schedule::<S>();
        let program = Program::compile::<S>(&input);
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
            if D > RANGE13 {
                p[RANGE13] = fp((r & 8191) as u64);
            }
            for j in 0..2 {
                let inst = program.lanes[j].get(r).copied().unwrap_or_default();
                for bit in 0..fp3_alu::BITS {
                    p[OPCODE + j * fp3_alu::BITS + bit] = fp((inst.op as u64 >> bit) & 1);
                }
                p[RESULT_COUNT + j] = fp(counts[2 * r + 1 + j]);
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
            vk: S::vk(),
            steps,
            program,
            fixed,
        })
    }
    pub(crate) fn evaluate<F: Field>(vk: &Digest, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        let c = f.current;
        let fixed = &c[MAIN_WIDTH..(MAIN_WIDTH + D)];
        let ops = fp3_alu::decode(fixed);
        p2w12_chip::run(c[..12].try_into().unwrap(), |i, v| {
            emit(c[i] - v);
            c[i]
        });
        schedule::eval::<M, S, _>(vk, &f, &fixed[CONTROL..OPCODE], &mut emit);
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
    pub(crate) fn preprocess(&self, p: Params) -> Result<PreprocessedCommit<S::Hasher>> {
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
        Self::evaluate(&self.vk, f, emit)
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
