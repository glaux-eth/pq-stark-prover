//! Quartic `Engine<M, D, S>` instantiations for `LeanXmssL1Air` (`M = 16`, `Poseidon2W12`)
//! and `LeanXmssL2Air` (`M = 1`, `K320`, binding `statement_hash` via `public_inputs_hash`).

use crate::{
    CAPACITY, fp, fp4_alu,
    l0::{L0_PARAMS, L0Program, L0Proof, LeanXmssL0Air},
    logup, p2w12_chip,
    program::Program,
    schedule::{CONTROLS, FLAGS, OFFSET, Step, WEIGHT, port, schedule},
};
use air::Field;
use lean_xmss_air::{Instance, ROWS as L0_ROWS};
use pq_field::{Fp, Fp4};
use pq_hash::{K320, Poseidon2W12, StarkHasher, poseidon2_w12::Digest};
use stark_core::{
    Air, Columns, Error, Frame, Key, Params, PreprocessedCommit, Proof, Result, prove_ext,
    verify_ext,
};

pub const MAIN_WIDTH: usize = 185;
pub const RESULT_COUNT: usize = 0;
pub const LINK_ADDR: usize = 2;
pub const LINK_COUNT: usize = 4;
pub const LITERAL: usize = 6;
pub const CONSTANT: usize = 8;
pub const OPERAND: usize = 9;
pub const RANGE: usize = 13;
pub const CONTROL: usize = 14;
pub const OPCODE: usize = CONTROL + CONTROLS;
pub const FIXED_WIDTH: usize = OPCODE + 2 * fp4_alu::BITS;
pub const RANGE13: usize = FIXED_WIDTH;

pub const L1_FIXED_WIDTH: usize = FIXED_WIDTH;
pub const L2_FIXED_WIDTH: usize = FIXED_WIDTH + 1;

pub const L1_PERIOD: usize = 8_192;
pub const L2_PERIOD: usize = 16_384;

pub const L1_PARAMS: Params = Params {
    blowup: 64,
    queries: 48,
    dedup_queries: false,
    grinding: 0,
    arity: 8,
    final_len: 64,
};

pub const L2_PARAMS: Params = Params {
    blowup: 512,
    queries: 25,
    dedup_queries: true,
    grinding: 22,
    arity: 8,
    final_len: 32,
};

/// L0 opening widths and Merkle depths:
/// `main (244, 14)`, `fixed (10, 14)`, `quotient (6*4=24, 14)`, `fri0 (4*4=16, 12)`, `fri1 (4*4=16, 10)`.
pub const L0_OPENINGS: &[(usize, usize)] = &[(244, 14), (10, 14), (24, 14), (16, 12), (16, 10)];

/// L1 opening widths and Merkle depths:
/// `main (185, 23)`, `fixed (57, 19)`, `aux (7*4=28, 23)`, `quotient (7*4=28, 23)`,
/// `fri0 (8*4=32, 20)`, `fri1 (32, 17)`, `fri2 (32, 14)`, `fri3 (4*4=16, 12)`.
pub const L1_OPENINGS: &[(usize, usize)] = &[
    (185, 23),
    (L1_FIXED_WIDTH, 19),
    (28, 23),
    (28, 23),
    (32, 20),
    (32, 17),
    (32, 14),
    (16, 12),
];

pub type L1Proof = Proof<Poseidon2W12, Fp4>;
pub type L2Proof = Proof<K320, Fp4>;

pub trait Spec: Sync {
    type Child: Air<Fp4>;
    type Hasher: StarkHasher;
    const DOMAIN: &'static [u8];
    const PERIOD: usize;
    const ROWS: usize;
    const BITS: usize;
    const FRI_ROUNDS: usize;
    const PARAMS: Params;
    const OPENINGS: &'static [(usize, usize)];
    const AUX: bool = Self::Child::AUX_COLS != 0;
    const AUX_START: usize = MAIN_WIDTH + FIXED_WIDTH + if Self::PERIOD > 8_192 { 1 } else { 0 };
}

pub struct L1Spec;

impl Spec for L1Spec {
    type Child = LeanXmssL0Air;
    type Hasher = Poseidon2W12;
    const DOMAIN: &'static [u8] = b"glaux.lean_xmss.p2w12.l1.v1.fp4";
    const PERIOD: usize = L1_PERIOD;
    const ROWS: usize = L0_ROWS;
    const BITS: usize = 14;
    const FRI_ROUNDS: usize = 2;
    const PARAMS: Params = L0_PARAMS;
    const OPENINGS: &'static [(usize, usize)] = L0_OPENINGS;
}

pub struct L2Spec;

impl Spec for L2Spec {
    type Child = LeanXmssL1Air;
    type Hasher = K320;
    const DOMAIN: &'static [u8] = b"glaux.lean_xmss.k320.l2.v1.fp4";
    const PERIOD: usize = L2_PERIOD;
    const ROWS: usize = CAPACITY * L1_PERIOD;
    const BITS: usize = 23;
    const FRI_ROUNDS: usize = 4;
    const PARAMS: Params = L1_PARAMS;
    const OPENINGS: &'static [(usize, usize)] = L1_OPENINGS;
}

pub struct Engine<const M: usize, const D: usize, S: Spec> {
    marker: core::marker::PhantomData<S>,
    pub(crate) vk: Digest,
    pub(crate) child_root: Digest,
    pub(crate) steps: Vec<Step>,
    pub(crate) program: Program,
    pub(crate) fixed: Vec<[Fp; D]>,
}

impl<const M: usize, const D: usize, S: Spec> Engine<M, D, S> {
    pub fn new(
        vk: Digest,
        child_root: Digest,
        grandchild: Option<(Digest, Digest)>,
    ) -> Result<Self> {
        assert_eq!(MAIN_WIDTH + D, S::AUX_START);
        assert_eq!(S::ROWS * S::PARAMS.blowup, 1 << S::BITS);
        if !matches!(M, 1 | 2 | 4 | 16 | 32) {
            return Err(Error::Parameters);
        }
        let (steps, mut input) = schedule::<S>();
        let program = Program::compile::<S>(&mut input, grandchild);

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
            .chain(steps.iter().flat_map(|s| s.links))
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
            if D > RANGE13 {
                p[RANGE13] = fp((r & 8191) as u64);
            }
            for j in 0..2 {
                let inst = program.lanes[j].get(r).copied().unwrap_or_default();
                for bit in 0..fp4_alu::BITS {
                    p[OPCODE + j * fp4_alu::BITS + bit] = fp((inst.op as u64 >> bit) & 1);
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
            vk,
            child_root,
            steps,
            program,
            fixed,
        })
    }

    pub fn fixed_columns(&self) -> Columns<Fp> {
        (0..D)
            .map(|i| self.fixed.iter().map(|r| r[i]).collect())
            .collect()
    }

    pub fn alu_lane_lengths(&self) -> [usize; 2] {
        self.program.lanes.each_ref().map(Vec::len)
    }

    pub fn evaluate<F: Field>(
        vk: &Digest,
        child_root: &Digest,
        f: Frame<'_, F>,
        mut emit: impl FnMut(F),
    ) {
        let c = f.current;
        let fixed = &c[MAIN_WIDTH..MAIN_WIDTH + D];
        let ops = fp4_alu::decode(fixed);
        p2w12_chip::run(c[..12].try_into().unwrap(), |i, v| {
            emit(c[i] - v);
            c[i]
        });
        crate::schedule::eval::<M, S, _>(vk, child_root, &f, &fixed[CONTROL..OPCODE], &mut emit);
        for (j, flags) in ops.iter().enumerate() {
            fp4_alu::eval(c, f.next, j, flags, fixed[LITERAL + j], &mut emit);
        }
        logup::eval::<S, _>(&f, &ops, &mut emit);
    }
}

impl<const M: usize, const D: usize, S: Spec> Air<Fp4> for Engine<M, D, S> {
    const DOMAIN: &'static [u8] = S::DOMAIN;
    const MAIN_COLS: usize = MAIN_WIDTH;
    const PREP_COLS: usize = D;
    const AUX_COLS: usize = 7;
    #[rustfmt::skip]
    const NEXT_COLS: &'static [usize] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        137, 138, 139, 140, 141, 142, 143, 144,
        154, 155, 156, 166, 167, 168, 174, 180, 184,
        S::AUX_START, S::AUX_START + 5, S::AUX_START + 6,
    ];
    const MAX_DEGREE: usize = 8;
    const NUM_CONSTRAINTS: usize = 242;
    const PUBLIC_INPUTS_LEN: usize = S::Child::PUBLIC_INPUTS_LEN * M;

    fn public_eval(&self, public: &[Fp], challenges: [Fp4; 2]) -> Fp4 {
        public
            .iter()
            .fold(Fp4::ZERO, |a, &x| a * challenges[1] + Fp4::from_base(x))
    }

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        Self::evaluate(&self.vk, &self.child_root, f, emit);
    }

    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        _: &[Fp],
        challenges: [Fp4; 2],
    ) -> Result<Columns<Fp4>> {
        logup::auxiliary(self, main, challenges)
    }
}

/// 16-slot L1 `Poseidon2W12` + `Fp4` aggregator (`131,072` rows).
pub type LeanXmssL1Air = Engine<CAPACITY, L1_FIXED_WIDTH, L1Spec>;

/// Single-slot L2 `K320` + `Fp4` outer wrapper (`16,384` rows) binding `statement_hash`.
pub struct LeanXmssL2Air {
    inner: Engine<1, L2_FIXED_WIDTH, L2Spec>,
    statement_hash: [u8; 32],
}

impl LeanXmssL2Air {
    pub fn new(
        l1_vk: Digest,
        l1_root: Digest,
        l0_vk: Digest,
        l0_root: Digest,
        statement_hash: [u8; 32],
    ) -> Result<Self> {
        let inner = Engine::new(l1_vk, l1_root, Some((l0_vk, l0_root)))?;
        Ok(Self {
            inner,
            statement_hash,
        })
    }

    pub fn with_statement_hash(mut self, statement_hash: [u8; 32]) -> Self {
        self.statement_hash = statement_hash;
        self
    }

    pub fn engine(&self) -> &Engine<1, L2_FIXED_WIDTH, L2Spec> {
        &self.inner
    }
}

impl Air<Fp4> for LeanXmssL2Air {
    const DOMAIN: &'static [u8] = L2Spec::DOMAIN;
    const MAIN_COLS: usize = MAIN_WIDTH;
    const PREP_COLS: usize = L2_FIXED_WIDTH;
    const AUX_COLS: usize = 7;
    const NEXT_COLS: &'static [usize] = <Engine<1, L2_FIXED_WIDTH, L2Spec> as Air<Fp4>>::NEXT_COLS;
    const MAX_DEGREE: usize = 8;
    const NUM_CONSTRAINTS: usize = 242;
    const PUBLIC_INPUTS_LEN: usize = LeanXmssL1Air::PUBLIC_INPUTS_LEN;

    fn public_inputs_hash(&self) -> Option<[u8; 32]> {
        Some(self.statement_hash)
    }

    fn public_eval(&self, public: &[Fp], challenges: [Fp4; 2]) -> Fp4 {
        self.inner.public_eval(public, challenges)
    }

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        self.inner.eval_constraints(f, emit);
    }

    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        public: &[Fp],
        challenges: [Fp4; 2],
    ) -> Result<Columns<Fp4>> {
        self.inner.auxiliary(main, public, challenges)
    }
}

/// Cached L0, L1, and L2 preprocessed commitments and verifier keys.
pub struct ProverContext {
    pub l0: L0Program,
    pub l1_air: LeanXmssL1Air,
    pub l1_cache: PreprocessedCommit<Poseidon2W12>,
    pub l2_template: Engine<1, L2_FIXED_WIDTH, L2Spec>,
    pub l2_cache: PreprocessedCommit<K320>,
}

impl ProverContext {
    pub fn new() -> Result<Self> {
        let l0 = L0Program::new()?;
        let l0_vk = l0.vk_digest();
        let l0_root = l0.fixed_root();

        let l1_air = LeanXmssL1Air::new(l0_vk, l0_root, None)?;
        let l1_cache: PreprocessedCommit<Poseidon2W12> =
            PreprocessedCommit::new_ext::<LeanXmssL1Air, Fp4>(
                CAPACITY * L1_PERIOD,
                L1_PARAMS,
                l1_air.fixed_columns(),
            )?;
        let l1_vk = l1_cache.key().prefix_ext::<LeanXmssL1Air, Fp4>()?.state();
        let l1_root = l1_cache.key().root.expect("L1 has fixed columns");

        let l2_template =
            Engine::<1, L2_FIXED_WIDTH, L2Spec>::new(l1_vk, l1_root, Some((l0_vk, l0_root)))?;
        let l2_cache: PreprocessedCommit<K320> = PreprocessedCommit::new_ext::<LeanXmssL2Air, Fp4>(
            L2_PERIOD,
            L2_PARAMS,
            l2_template.fixed_columns(),
        )?;
        Ok(Self {
            l0,
            l1_air,
            l1_cache,
            l2_template,
            l2_cache,
        })
    }

    pub fn l1_key(&self) -> Key<Poseidon2W12> {
        self.l1_cache.key()
    }

    pub fn l2_key(&self) -> Key<K320> {
        self.l2_cache.key()
    }

    pub fn l2_air(&self, statement_hash: [u8; 32]) -> LeanXmssL2Air {
        let l0_vk = self.l0.vk_digest();
        let l0_root = self.l0.fixed_root();
        let l1_vk = self.l2_template.vk;
        let l1_root = self.l2_template.child_root;
        LeanXmssL2Air::new(l1_vk, l1_root, l0_vk, l0_root, statement_hash).expect("valid L2 AIR")
    }

    pub fn prove_l0(
        &self,
        instance: &Instance,
        signature: &lean_xmss_air::Signature,
    ) -> Result<L0Proof> {
        self.l0.prove(instance, signature)
    }

    pub fn prove_l1(&self, children: &[L0Proof; CAPACITY], public: &[Fp]) -> Result<L1Proof> {
        let main = self.l1_air.witness_words(children, public)?;
        prove_ext(&self.l1_air, &self.l1_cache, public, main)
    }

    pub fn verify_l1(&self, public: &[Fp], proof: &L1Proof) -> Result<()> {
        verify_ext(&self.l1_air, &self.l1_cache.key(), public, proof)
    }

    pub fn prove_l2(
        &self,
        l1_proof: &L1Proof,
        public: &[Fp],
        statement_hash: [u8; 32],
    ) -> Result<L2Proof> {
        let air = self.l2_air(statement_hash);
        let main = air
            .engine()
            .witness_words(core::slice::from_ref(l1_proof).try_into().unwrap(), public)?;
        prove_ext(&air, &self.l2_cache, public, main)
    }

    pub fn verify_l2(
        &self,
        public: &[Fp],
        statement_hash: [u8; 32],
        proof: &L2Proof,
    ) -> Result<()> {
        let air = self.l2_air(statement_hash);
        verify_ext(&air, &self.l2_cache.key(), public, proof)
    }
}
