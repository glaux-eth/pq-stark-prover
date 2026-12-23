//! One verifier slot with the entire L1b proof as a private witness.
use super::*;

use pq_hash::K320;

pub const ROWS: usize = 16_384;
pub type ChildProof = Proof<Poseidon2W12, Fp4>;
pub fn child_key() -> Key<Poseidon2W12> {
    let k = l1b_key::<4>().unwrap();
    Key {
        n: k.n,
        period: k.period,
        params: k.params,
        root: k.root,
    }
}
pub fn verify_child(statement: &Statement, proof: &ChildProof) -> Result<()> {
    check_statement(statement)?;
    verify_blinded_ext(
        &QuorumL1bAir::<4>::new()?,
        &child_key(),
        &statement.checked_words()?,
        proof,
    )
}

fn check_statement(statement: &Statement) -> Result<()> {
    let policy = Policy::from_bytes(&statement.policy_word).map_err(|_| Error::Shape)?;
    if Capacity::from_policy(policy) != Capacity::C16 {
        return Err(Error::Parameters);
    }
    Ok(())
}

struct Child;
impl ChildSpec<Fp4> for Child {
    type Child = QuorumL1bAir<4>;
    const PARAMS: Params = L1bSchedule::FP4_V060.params;
    const ROWS: usize = 4 * L1B_PERIOD;
    const PERIOD: usize = ROWS;
    const QUORUM_START: usize = ROWS;
    const OPENINGS: &'static [(usize, usize)] = &[
        (193, 22),
        (59, 20),
        (28, 22),
        (36, 22),
        (32, 19),
        (32, 16),
        (32, 13),
    ];
    const HORNER_PUBLIC: bool = true;
    const SINGLE: bool = true;
    fn fixed_root() -> Digest {
        child_key().root.unwrap()
    }
    fn vk() -> Digest {
        child_key()
            .prefix_ext::<Self::Child, Fp4>()
            .unwrap()
            .state()
    }
    fn eval<F: Field>(frame: Frame<'_, F>, _: &[F], mut emit: impl FnMut(F)) {
        Parent::<4>::evaluate(&Group::vk(), &Group::fixed_root(), &frame, &mut emit);
        recursion::parent::evaluate_parent_ext::<4, Group, F, Fp4>(&frame, emit)
    }
}
type SlotVerifier = Engine<Child, 1, 59, Fp4>;
pub struct SingleStatementL2(SlotVerifier, Word);
impl Air<Fp4> for SingleStatementL2 {
    recursive_air!(b"glaux.quorum.single.l2.v1.fp4", 59, 253, 18);
    fn public_inputs_hash(&self) -> Option<Word> {
        Some(self.1)
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        SlotVerifier::evaluate(&self.0.vk, &Child::fixed_root(), &f, emit)
    }
}
impl SingleStatementL2 {
    pub fn new(hash: Word) -> Result<Self> {
        Ok(Self(SlotVerifier::new()?, hash))
    }
    pub fn geometry(&self) -> ScheduleGeometry {
        self.0.geometry
    }
    fn trace(&self, words: &[Fp; 18], proof: &ChildProof) -> Result<Columns<Fp>> {
        self.0
            .build_trace_words([proof], &[*words], &[[Fp::ZERO; 8]], |_, _| unreachable!())
            .map_err(replay_error)
    }
}
pub fn decode_child(bytes: &[u8]) -> Result<ChildProof> {
    crate::l0::decode_fixed::<QuorumL1bAir<4>, Fp4>(bytes, Child::PARAMS, Child::OPENINGS)
}
#[test]
fn single_geometry() {
    let a = SingleStatementL2::new([0; 32]).unwrap();
    let g = a.geometry();
    assert_eq!(g.verifier_end, 10982);
    assert_eq!(g.alu_lanes, [12863, 12990]);
    assert_eq!(Child::PARAMS, child_key().params);
    assert_eq!(Child::OPENINGS, L1bSchedule::FP4_V060.layout(Capacity::C16));
    let budget = crate::security::budget_single_l2();
    assert!(budget.meets_minimum());
    assert!((budget.union_bits - 129.19671293274226).abs() < 1e-10);
}

/// Trusted commitment to the compiled recursion schedule and ALU program.
pub fn key() -> Key<K320> {
    Key {
        n: ROWS,
        period: ROWS,
        params: Layer::SingleStatementL2.params_ext::<Fp4>(),
        root: Some([
            155, 21, 91, 217, 111, 43, 124, 239, 119, 11, 126, 74, 162, 216, 195, 187, 215, 7, 68,
            222, 93, 50, 170, 200, 99, 49, 13, 85, 180, 193, 171, 136, 222, 61, 52, 253, 227, 238,
            96, 61,
        ]),
    }
}
impl SingleStatementL2 {
    pub fn verify(&self, statement: &Statement, bytes: &[u8]) -> Result<()> {
        check_statement(statement)?;
        let words = statement.checked_words()?;
        let key = key();
        let proof = Proof::from_multiproof_bytes(self, &key, &words, bytes)?;
        verify_blinded_ext(self, &key, &words, &proof)
    }

    pub fn preprocess(&self) -> Result<PreprocessedCommit<K320>> {
        PreprocessedCommit::new_ext::<Self, Fp4>(
            ROWS,
            Layer::SingleStatementL2.params_ext::<Fp4>(),
            self.0.fixed_columns(),
        )
    }
    pub fn prove(
        &self,
        cache: &PreprocessedCommit<K320>,
        statement: &Statement,
        proof: &ChildProof,
    ) -> Result<Vec<u8>> {
        let words = statement.checked_words()?;
        check_cache(cache, key())?;
        verify_child(statement, proof)?;
        let main = self.trace(&words, proof)?;
        let outer = prove_blinded_ext(self, cache, &words, main)?;
        let key = cache.key();
        verify_blinded_ext(self, &key, &words, &outer)?;
        outer.to_multiproof_bytes(self, &key, &words)
    }
    /// Evaluate every residual, including the cyclic memory and public accumulators.
    /// This test path intentionally skips the native child verifier.
    #[cfg(feature = "fixtures")]
    pub fn check_witness(&self, statement: &Statement, proof: &ChildProof) -> Result<()> {
        let words = statement.checked_words()?;
        self.check_trace(&self.trace(&words, proof)?, &words)
    }
    #[cfg(feature = "fixtures")]
    fn check_trace(&self, main: &Columns<Fp>, words: &[Fp; 18]) -> Result<()> {
        let challenges = [
            Fp4([fp(11), fp(7), fp(3), fp(1)]),
            Fp4([fp(5), fp(13), fp(17), fp(2)]),
        ];
        let aux = self.auxiliary(main, words, challenges)?;
        let mut x = Fp::ONE;
        for i in 0..ROWS {
            let at = |j: usize, k: usize| match j {
                0..193 => Fp4::lift(main[j][k]),
                193..252 => Fp4::lift(self.0.fixed[k][j - 193]),
                _ => aux[j - 252][k],
            };
            let current: [Fp4; 259] = core::array::from_fn(|j| at(j, i));
            let next: [Fp4; 40] = core::array::from_fn(|j| at(Self::NEXT_COLS[j], (i + 1) % ROWS));
            let mut count = 0;
            let mut valid = true;
            self.eval_constraints(
                Frame {
                    x: Fp4::lift(x),
                    current: &current,
                    next: &next,
                    public: words,
                    public_eval: self.public_eval(words, challenges),
                    challenges,
                },
                |r| {
                    valid &= r == Fp4::ZERO;
                    count += 1;
                },
            );
            assert_eq!(count, Self::NUM_CONSTRAINTS);
            if !valid {
                return Err(Error::Constraint);
            }
            x *= stark_core::root(ROWS);
        }
        Ok(())
    }
}
