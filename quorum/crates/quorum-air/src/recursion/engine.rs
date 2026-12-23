use super::*;
use crate::{fold::Port, l1a::ScheduleGeometry};
use core::marker::PhantomData;

pub(crate) struct Engine<
    S: ChildSpec<E>,
    const M: usize = 4,
    const D: usize = FIXED_WIDTH,
    E: ExtField = Fp3,
> {
    marker: PhantomData<(S, E)>,
    pub vk: Digest,
    child_root: Digest,
    pub steps: Vec<Step>,
    pub program: Program,
    pub fixed: Vec<[Fp; D]>,
    pub geometry: ScheduleGeometry,
}

impl<S: ChildSpec<E>, const M: usize, const D: usize, E: ExtField> Engine<S, M, D, E> {
    pub fn new() -> Result<Self> {
        let (mut steps, mut inputs, verifier_end) = schedule::<S, E>()?;
        let mut program = Program::compile::<S, E>(&mut inputs);
        let quorum_end = if S::SINGLE {
            verifier_end
        } else if !S::HORNER_PUBLIC {
            program::compile_quorum(&mut program, &mut steps, &inputs, S::QUORUM_START)?
        } else {
            super::parent::compile::<M>(&mut program, &mut steps, &inputs, S::QUORUM_START)?
        };
        let alu_lanes = program.lanes.each_ref().map(Vec::len);
        if alu_lanes.iter().any(|&len| len >= S::PERIOD) {
            return Err(Error::Parameters);
        }

        // Every nonzero address is local to one slot and has one producer.
        // Linked ports are consumers, so their own address cannot be read.
        let mut owned = vec![false; 4 * S::PERIOD + 1];
        for &id in &program.order {
            if core::mem::replace(&mut owned[id], true) {
                return Err(Error::Parameters);
            }
        }
        for (r, step) in steps.iter().enumerate() {
            for j in 0..2 {
                owned[port(S::PERIOD, r, j)] = step.links[j] == 0;
            }
        }
        let mut counts = vec![0u64; owned.len()];
        for address in program
            .lanes
            .iter()
            .flatten()
            .flat_map(|op| [op.a, op.b])
            .chain(steps.iter().flat_map(|step| step.links))
        {
            if address != 0 && !owned.get(address).copied().unwrap_or(false) {
                return Err(Error::Parameters);
            }
            counts[address] += 1;
        }

        let mut fixed = vec![[Fp::ZERO; D]; S::PERIOD];
        for (r, step) in steps.iter().enumerate() {
            let p = &mut fixed[r];
            let flags = &mut p[CONTROL..OPCODE];
            for (i, v) in flags[..FLAGS].iter_mut().enumerate() {
                *v = fp(u64::from(step.has(i)));
            }
            flags[WEIGHT] = step.weight;
            flags[OFFSET] = step.offset;
            p[CONSTANT] = step.constant;
            p[RANGE] = fp(r as u64);
            if S::PERIOD > 8192 {
                p[if S::HORNER_PUBLIC {
                    CONTROL + PAD5
                } else {
                    RANGE13
                }] = fp((r & 8191) as u64);
            }
            if S::SINGLE {
                // Register the original public blocks, before their linked
                // transcript copies. PAD5 shares its old column with RANGE13.
                p[outer(true)] = fp(u64::from(
                    (2..2 + S::Child::PUBLIC_INPUTS_LEN / 6).contains(&r),
                ));
                p[outer(true) + 1] = fp(u64::from(step.has(PAD5)));
            }
            if let Some(port) = step.quorum {
                use super::parent::ParentPort;
                if matches!(
                    port,
                    Port::Carry(true)
                        | Port::End(true)
                        | Port::Parent(ParentPort::Carry(true) | ParentPort::End(true))
                ) {
                    p[CONSTANT] = Fp::ONE;
                }
                let flag = match port {
                    Port::Outer(_) => Some(OUTER),
                    Port::Carry(_) => Some(FOLD_IN),
                    Port::Index | Port::End(true) => Some(IDX),
                    Port::Byte(..) => Some(RANGE8),
                    Port::HashIn(..) => Some(HASH_INIT),
                    Port::HashOut(_) => Some(HASH_OUT),
                    Port::Parent(port) => port
                        .selector()
                        .map(|offset| outer(S::HORNER_PUBLIC) + offset),
                    _ => None,
                };
                if let Some(flag) = flag {
                    p[flag] = Fp::ONE;
                }
            }
            for j in 0..2 {
                let inst = program.lanes[j].get(r).copied().unwrap_or_default();
                for bit in 0..fp3_alu::BITS {
                    p[OPCODE + j * fp3_alu::BITS + bit] = fp((inst.op as u64 >> bit) & 1);
                }
                p[RESULT_COUNT + j] = fp(counts[2 * r + 1 + j]);
                let link = step.links[j];
                let addr = port(S::PERIOD, r, j);
                p[LINK_ADDR + j] = fp(if link == 0 { addr } else { link } as u64);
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
            marker: PhantomData,
            vk: S::vk(),
            child_root: S::fixed_root(),
            steps,
            program,
            fixed,
            geometry: ScheduleGeometry {
                verifier_end,
                quorum_end,
                alu_lanes,
            },
        })
    }

    pub fn evaluate<F: Field>(
        vk: &Digest,
        child_root: &Digest,
        f: &Frame<'_, F>,
        mut emit: impl FnMut(F),
    ) {
        let c = f.current;
        let fixed = &c[S::WIDTH..S::WIDTH + D];
        let ops = fp3_alu::decode(fixed);
        p2w12_chip::run(c[..12].try_into().unwrap(), |i, v| {
            emit(c[i] - v);
            c[i]
        });
        schedule::eval::<M, D, S, _, E>(vk, child_root, f, &fixed[CONTROL..OPCODE], &mut emit);
        for (j, flags) in ops.iter().enumerate() {
            fp3_alu::eval::<F, E>(c, f.next, j, flags, fixed[LITERAL + j], &mut emit);
        }
        logup::eval::<S, E, _, D>(f, &ops, &mut emit);
    }

    pub fn fixed_columns(&self) -> Columns<Fp> {
        (0..D)
            .map(|i| self.fixed.iter().map(|r| r[i]).collect())
            .collect()
    }
}

impl<S: ChildSpec> Air for Engine<S> {
    const DOMAIN: &'static [u8] = b"glaux.quorum.fold.l1a.v2";
    const MAIN_COLS: usize = MAIN_WIDTH;
    const PREP_COLS: usize = FIXED_WIDTH;
    const AUX_COLS: usize = 7;
    #[rustfmt::skip]
    const NEXT_COLS: &'static [usize] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        137, 138, 139, 140, 141, 142, 143, 144,
        154, 155, 156, 166, 167, 168, 174,
        177, 178, 179, 180, 181, 182, 183, 184,
        AUX_START, AUX_START + 5, AUX_START + 6,
    ];
    const MAX_DEGREE: usize = 8;
    const NUM_CONSTRAINTS: usize = 310;
    const PUBLIC_INPUTS_LEN: usize = 36;

    fn public_eval(&self, public: &[Fp], challenges: [Fp3; 2]) -> Fp3 {
        public
            .iter()
            .fold(Fp3::ZERO, |a, &x| a * challenges[1] + Fp3::from_base(x))
    }

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        Self::evaluate_l1a(&self.vk, &self.child_root, f, emit);
    }

    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        public: &[Fp],
        challenges: [Fp3; 2],
    ) -> Result<Columns<Fp3>> {
        if public.len() != Self::PUBLIC_INPUTS_LEN {
            return Err(Error::Shape);
        }
        logup::auxiliary(self, main, self.public_eval(public, challenges), challenges)
    }
}

impl<S: ChildSpec<E>, E: ExtField> Engine<S, 4, FIXED_WIDTH, E> {
    pub(crate) fn evaluate_l1a<F: Field>(
        vk: &Digest,
        child_root: &Digest,
        f: Frame<'_, F>,
        mut emit: impl FnMut(F),
    ) {
        Self::evaluate(vk, child_root, &f, &mut emit);
        let c = f.current;
        let fixed = &c[S::WIDTH..S::WIDTH + FIXED_WIDTH];
        let one = F::lift(Fp::ONE);
        evaluate_carry::<4, S, _, E>(&f, fixed, &mut emit);
        let v = &c[130..136];
        let mut byte = F::default();
        for (i, &bit) in c[..8].iter().enumerate() {
            emit(fixed[RANGE8] * bit * (bit - one));
            byte = byte + F::lift(fp(1 << i)) * bit;
        }
        emit(fixed[RANGE8] * (v[0] - byte));
        for &word in &v[1..] {
            emit(fixed[RANGE8] * word);
        }
        for (i, &input) in f.next[..12].iter().enumerate() {
            let expected = match i {
                0..6 => v[i],
                6 => fixed[CONSTANT],
                _ => F::default(),
            };
            emit(fixed[HASH_INIT] * (input - expected));
        }
        for (i, &word) in v.iter().enumerate() {
            let expected = c[118 + i];
            emit(fixed[HASH_OUT] * (word - expected));
        }
    }
}

// ABS rows expose six words at a time. CONSTANT selects the second carry
// read and repurposes the index port for the high-word write before END.
pub(super) fn evaluate_carry<const M: usize, S: ChildSpec<E>, F: Field, E: ExtField>(
    f: &Frame<'_, F>,
    fixed: &[F],
    mut emit: impl FnMut(F),
) {
    let c = f.current;
    let v = &c[130..136];
    let [first, last] = boundaries::<M, S, _, E>(f);
    let end = fixed[CONTROL + END];
    let high = fixed[CONSTANT];
    let read = fixed[outer(S::HORNER_PUBLIC) + 1];
    let idx = fixed[outer(S::HORNER_PUBLIC) + 2];
    let pre_end = idx * high;
    emit(end * (c[S::WIDTH + fixed.len() + 6] - f.public_eval));
    for (i, &word) in v.iter().enumerate() {
        let carry = c[BASE_MAIN + i];
        emit(first * carry);
        emit(f.next[27 + i] - carry - end * (word - carry) + last * word);
    }
    for i in 0..2 {
        let carry = c[183 + i];
        emit(first * carry);
        emit(f.next[33 + i] - carry - pre_end * (v[i] - carry) + last * carry);
    }
    for (i, &word) in v.iter().enumerate() {
        let low = c[BASE_MAIN + i];
        let upper = if i < 2 { c[183 + i] } else { F::default() };
        emit(read * (word - low - high * (upper - low)));
    }
    for (i, &word) in v.iter().enumerate() {
        let index = if i == 0 { c[174] } else { F::default() };
        let gate = if i < 2 { idx - pre_end } else { idx };
        emit(gate * (word - index));
    }
}
