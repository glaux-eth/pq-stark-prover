//! One verifier slot with the entire L1b proof as a private witness.
use super::*;

use pq_hash::K320;

pub const ROWS: usize = 16_384;
pub type ChildProof = Proof<Poseidon2W12, Fp4>;
pub fn child_key() -> Key<Poseidon2W12> {
    child_key_for::<4>()
}
fn child_key_for<const M: usize>() -> Key<Poseidon2W12> {
    let k = l1b_key::<M>().unwrap();
    Key {
        n: k.n,
        period: k.period,
        params: k.params,
        root: k.root,
    }
}
pub fn verify_child(statement: &Statement, proof: &ChildProof) -> Result<()> {
    crate::by_capacity!(capacity(statement)?, verify_for(statement, proof))
}
fn verify_for<const M: usize>(statement: &Statement, proof: &ChildProof) -> Result<()> {
    verify_blinded_ext(
        &QuorumL1bAir::<M>::new()?,
        &child_key_for::<M>(),
        &statement.checked_words()?,
        proof,
    )
}

pub(super) fn capacity(statement: &Statement) -> Result<Capacity> {
    let policy = Policy::from_bytes(&statement.policy_word).map_err(|_| Error::Shape)?;
    Ok(Capacity::from_policy(policy))
}
fn statement_key<const M: usize>(statement: &Statement) -> Result<Key<K320>> {
    let cap = capacity(statement)?;
    if cap.m() != M {
        return Err(Error::Parameters);
    }
    Ok(key_for(cap))
}

pub(super) struct Child<const M: usize>;
impl<const M: usize> ChildSpec<Fp4> for Child<M> {
    type Child = QuorumL1bAir<M>;
    const PARAMS: Params = L1bSchedule::FP4_V060.params;
    const ROWS: usize = M * L1B_PERIOD;
    const PERIOD: usize = self::ROWS;
    const QUORUM_START: usize = self::ROWS;
    const OPENINGS: &'static [(usize, usize)] = match M {
        4 => &[
            (193, 22),
            (59, 20),
            (28, 22),
            (36, 22),
            (32, 19),
            (32, 16),
            (32, 13),
        ],
        16 => &[
            (193, 24),
            (59, 20),
            (28, 24),
            (36, 24),
            (32, 21),
            (32, 18),
            (32, 15),
            (16, 13),
        ],
        32 => &[
            (193, 25),
            (59, 20),
            (28, 25),
            (36, 25),
            (32, 22),
            (32, 19),
            (32, 16),
            (32, 13),
        ],
        _ => &[],
    };
    const HORNER_PUBLIC: bool = true;
    const SINGLE: bool = true;
    fn layer() -> Layer {
        Layer::L1b(Capacity::from_m(M).unwrap().zk_capacity())
    }
    fn fixed_root() -> Digest {
        child_key_for::<M>().root.unwrap()
    }
    fn vk() -> Digest {
        child_key_for::<M>()
            .prefix_ext::<Self::Child, Fp4>()
            .unwrap()
            .state()
    }
    fn eval<F: Field>(frame: Frame<'_, F>, _: &[F], mut emit: impl FnMut(F)) {
        Parent::<M>::evaluate(&Group::vk(), &Group::fixed_root(), &frame, &mut emit);
        recursion::parent::evaluate_parent_ext::<M, Group, F, Fp4>(&frame, emit)
    }
}
type SlotVerifier<const M: usize> = Engine<Child<M>, 1, 59, Fp4>;
pub type SingleStatementL2 = SingleStatementL2For<4>;
pub struct SingleStatementL2For<const M: usize>(SlotVerifier<M>, Word);
impl<const M: usize> Air<Fp4> for SingleStatementL2For<M> {
    recursive_air!(b"glaux.quorum.single.l2.v1.fp4", 59, 253, 18);
    fn public_inputs_hash(&self) -> Option<Word> {
        Some(self.1)
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        SlotVerifier::<M>::evaluate(&self.0.vk, &Child::<M>::fixed_root(), &f, emit)
    }
}
impl<const M: usize> SingleStatementL2For<M> {
    pub fn new(hash: Word) -> Result<Self> {
        Capacity::from_m(M)?;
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
    decode_child_for::<4>(bytes)
}
pub fn decode_child_for<const M: usize>(bytes: &[u8]) -> Result<ChildProof> {
    Capacity::from_m(M)?;
    crate::l0::decode_fixed::<QuorumL1bAir<M>, Fp4>(bytes, Child::<M>::PARAMS, Child::<M>::OPENINGS)
}
#[test]
fn single_geometry() {
    let a = SingleStatementL2::new([0; 32]).unwrap();
    let g = a.geometry();
    assert_eq!(g.verifier_end, 10982);
    assert_eq!(g.alu_lanes, [12863, 12990]);
    assert_eq!(Child::<4>::PARAMS, child_key().params);
    assert_eq!(
        Child::<4>::OPENINGS,
        L1bSchedule::FP4_V060.layout(Capacity::C16)
    );
    let budget = crate::security::budget_single_l2();
    assert!(budget.meets_minimum());
    assert!((budget.union_bits - 129.19671293274226).abs() < 1e-10);
}

/// Trusted commitment to the compiled recursion schedule and ALU program.
pub fn key() -> Key<K320> {
    key_for(Capacity::C16)
}
pub fn key_for(cap: Capacity) -> Key<K320> {
    Key {
        n: ROWS,
        period: ROWS,
        params: Layer::SingleStatementL2.params_ext::<Fp4>(),
        root: Some(match cap {
            Capacity::C64 => [
                137, 95, 242, 168, 10, 206, 206, 10, 154, 179, 248, 218, 196, 247, 227, 28, 178,
                58, 251, 127, 113, 132, 235, 62, 237, 223, 15, 217, 240, 65, 241, 191, 153, 3, 11,
                121, 120, 81, 14, 16,
            ],
            Capacity::C128 => [
                254, 67, 94, 17, 206, 143, 111, 236, 85, 48, 198, 13, 24, 77, 31, 88, 201, 71, 32,
                18, 12, 229, 95, 33, 49, 213, 96, 111, 81, 242, 130, 130, 184, 29, 0, 19, 33, 5,
                212, 122,
            ],
            Capacity::C16 => [
                155, 21, 91, 217, 111, 43, 124, 239, 119, 11, 126, 74, 162, 216, 195, 187, 215, 7,
                68, 222, 93, 50, 170, 200, 99, 49, 13, 85, 180, 193, 171, 136, 222, 61, 52, 253,
                227, 238, 96, 61,
            ],
        }),
    }
}
impl<const M: usize> SingleStatementL2For<M> {
    pub fn verify(&self, statement: &Statement, bytes: &[u8]) -> Result<()> {
        let key = statement_key::<M>(statement)?;
        let words = statement.checked_words()?;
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
        check_cache(cache, statement_key::<M>(statement)?)?;
        verify_for::<M>(statement, proof)?;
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

#[test]
fn larger_geometry() {
    fn check<const M: usize>(end: usize, lanes: [usize; 2], bits: f64) {
        let cap = Capacity::from_m(M).unwrap();
        let g = SingleStatementL2For::<M>::new([0; 32]).unwrap().geometry();
        assert_eq!(g.verifier_end, end);
        assert_eq!(g.alu_lanes, lanes);
        assert_eq!(Child::<M>::PARAMS, child_key_for::<M>().params);
        assert_eq!(Child::<M>::OPENINGS, L1bSchedule::FP4_V060.layout(cap));
        let b = crate::security::budget_single_l2_for::<M>();
        assert!(b.meets_minimum());
        assert!((b.union_bits - bits).abs() < 1e-11);
    }
    check::<16>(12408, [13354, 13481], 129.19671293267012);
    check::<32>(12849, [13874, 13746], 129.19671293257394);
}

#[test]
fn single_fixed_commitments() {
    fn check<const M: usize>() {
        let air = SingleStatementL2For::<M>::new([0; 32]).unwrap();
        let cache = air.preprocess().unwrap();
        for cap in Capacity::ALL {
            assert_eq!(check_cache(&cache, key_for(cap)).is_ok(), cap.m() == M);
        }
    }
    for cap in Capacity::ALL {
        crate::by_capacity!(cap, check());
    }
}
