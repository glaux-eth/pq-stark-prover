//! Quartic quorum profile. The fixed program and every transcript use
//! the same challenge field through all four proof layers.
use crate::{
    Word,
    encoding::Policy,
    fold::{GroupSummary, Port, Slot, Statement, summarize},
    l1a::ScheduleGeometry,
    l1b::{Capacity, summarize_parent},
    recursion::{
        self, ChildSpec, Engine, fp,
        parent::{Carry, ParentValues},
    },
    wrap::L1bSchedule,
};
pub mod wrap;
use air::Field;
use pq_field::{Fp, Fp4};
use pq_hash::{Poseidon2K384, Poseidon2W12, poseidon2_w12::Digest};
use quorum_zk::{
    Layer, prove_blinded_ext,
    stark::{Key, PreprocessedCommit, Proof, prove_slot_ext},
    verify_blinded_ext,
};
use stark_core::{Air, Columns, Error, Frame, Params, Result};

pub const L1A_PERIOD: usize = 32768;
pub const L1B_PERIOD: usize = L1bSchedule::FP4_V060.period;
pub type SlhProof = Proof<Poseidon2W12, Fp4>;
pub type L1aProof = Proof<Poseidon2W12, Fp4>;
pub type L1Proof = Proof<Poseidon2K384, Fp4>;
pub type Cache = PreprocessedCommit<Poseidon2W12>;

pub struct SlhAir;
impl Air<Fp4> for SlhAir {
    const DOMAIN: &'static [u8] = b"glaux.slh.sha2_128s.v1.fp4";
    const MAIN_COLS: usize = slh_air::SlhAir::MAIN_COLS;
    const PREP_COLS: usize = slh_air::SlhAir::PREP_COLS;
    const AUX_COLS: usize = slh_air::SlhAir::AUX_COLS;
    const NEXT_COLS: &'static [usize] = slh_air::SlhAir::NEXT_COLS;
    const NUM_CONSTRAINTS: usize = slh_air::SlhAir::NUM_CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = 12;
    const MAX_DEGREE: usize = 8;
    fn eval_constraints<F: Field>(&self, frame: Frame<'_, F>, emit: impl FnMut(F)) {
        slh_air::constraints::eval_constraints(frame, emit)
    }
    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        _: &[Fp],
        challenges: [Fp4; 2],
    ) -> Result<Columns<Fp4>> {
        slh_air::logup::auxiliary_ext(main, challenges)
    }
}
pub fn slh_l0_key() -> Key<Poseidon2W12> {
    Key {
        params: Layer::L0.params_ext::<Fp4>(),
        ..crate::l0::slh_l0_key()
    }
}
pub fn preprocess_slh_l0() -> Result<Cache> {
    Cache::new_ext::<SlhAir, Fp4>(
        slh_air::SLH_L0_ROWS,
        slh_l0_key().params,
        slh_air::schedule::fixed(),
    )
}
fn check_cache<H: quorum_zk::LeafHasher>(
    cache: &PreprocessedCommit<H>,
    expected: Key<H>,
) -> Result<()> {
    let key = cache.key();
    if key.n != expected.n
        || key.period != expected.period
        || key.params != expected.params
        || key.root != expected.root
    {
        return Err(Error::Parameters);
    }
    Ok(())
}
pub fn prove_l0_slot(
    cache: &Cache,
    pk: &Word,
    msg: &Word,
    sig: &slh_dsa::Signature,
    slot: u32,
) -> Result<SlhProof> {
    check_cache(cache, slh_l0_key())?;
    prove_slot_ext(
        &SlhAir,
        cache,
        &slh_air::slh_public_words(pk, msg),
        slh_air::build_slh_trace(pk, msg, sig)?,
        slot,
    )
}
pub fn verify_slh_l0(pk: &Word, msg: &Word, proof: &SlhProof) -> Result<()> {
    verify_blinded_ext(
        &SlhAir,
        &slh_l0_key(),
        &slh_air::slh_public_words(pk, msg),
        proof,
    )
}

struct Signature;
impl ChildSpec<Fp4> for Signature {
    type Child = SlhAir;
    const PARAMS: Params = Params {
        queries: 80,
        ..crate::l0::SLH_L0_PARAMS
    };
    const PERIOD: usize = L1A_PERIOD;
    const QUORUM_START: usize = 30_720;
    const OPENINGS: &'static [(usize, usize)] = &[
        (216, 22),
        (66, 22),
        (48, 22),
        (36, 22),
        (32, 19),
        (32, 16),
        (32, 13),
        (16, 11),
    ];
    fn fixed_root() -> Digest {
        slh_air::SLH_PREP_ROOT.map(fp)
    }
    fn vk() -> Digest {
        slh_l0_key().prefix_ext::<SlhAir, Fp4>().unwrap().state()
    }
    fn eval<F: Field>(frame: Frame<'_, F>, public: &[F], emit: impl FnMut(F)) {
        slh_air::constraints::eval_symbolic(
            frame.current,
            frame.next,
            public.try_into().unwrap(),
            frame.challenges,
            emit,
        )
    }
}

pub const L1A_ROOT: [u64; 6] = [
    9212549004090430569,
    8566505028476828746,
    5682637590176115664,
    5814975384279812714,
    17086817860505046999,
    11509984759513818816,
];
pub const L1B_ROOTS: [[u64; 6]; 3] = [
    [
        538556628453906374,
        7685000641182126487,
        7492248030772337947,
        5829210552874160923,
        4719268502032591751,
        4472520552786840613,
    ],
    [
        6156287911041805221,
        5817671987256660793,
        13092402076367260335,
        17680568572689445595,
        5884391367939781150,
        13552407249839888025,
    ],
    [
        13477563296893621253,
        1016257248262408362,
        15438570667263346011,
        14603442939746016391,
        2896421076566356868,
        9208339601811373929,
    ],
];
pub fn l1a_key() -> Key<Poseidon2W12> {
    Key {
        n: 4 * L1A_PERIOD,
        period: L1A_PERIOD,
        params: Layer::L1a.params_ext::<Fp4>(),
        root: Some(L1A_ROOT.map(fp)),
    }
}
pub fn l1b_key<const M: usize>() -> Result<Key<Poseidon2K384>> {
    let cap = Capacity::from_m(M)?;
    let index = Capacity::ALL
        .iter()
        .position(|&c| c == cap)
        .ok_or(Error::Parameters)?;
    Ok(Key {
        n: M * L1B_PERIOD,
        period: L1B_PERIOD,
        params: L1bSchedule::FP4_V060.params,
        root: Some(L1B_ROOTS[index].map(fp)),
    })
}

type Fold = Engine<Signature, 4, 62, Fp4>;
pub struct QuorumFoldAir(Fold);
struct Group;
impl ChildSpec<Fp4> for Group {
    type Child = QuorumFoldAir;
    const PARAMS: Params = Params {
        queries: 51,
        final_len: 129,
        ..crate::l1a::PARAMS
    };
    const PERIOD: usize = L1B_PERIOD;
    const ROWS: usize = 4 * L1A_PERIOD;
    const QUORUM_START: usize = 15_360;
    const OPENINGS: &'static [(usize, usize)] = &[
        (193, 23),
        (62, 21),
        (28, 23),
        (36, 23),
        (32, 20),
        (32, 17),
        (32, 14),
        (8, 13),
    ];
    const HORNER_PUBLIC: bool = true;
    fn fixed_root() -> Digest {
        L1A_ROOT.map(fp)
    }
    fn vk() -> Digest {
        l1a_key()
            .prefix_ext::<QuorumFoldAir, Fp4>()
            .unwrap()
            .state()
    }
    fn eval<F: Field>(frame: Frame<'_, F>, _: &[F], emit: impl FnMut(F)) {
        Fold::evaluate_l1a(&Signature::vk(), &Signature::fixed_root(), frame, emit)
    }
}
type Parent<const M: usize> = Engine<Group, M, 59, Fp4>;
pub struct QuorumL1bAir<const M: usize>(Parent<M>);
const fn shifted(aux: usize) -> [usize; 40] {
    [
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        10,
        11,
        137,
        138,
        139,
        140,
        141,
        142,
        143,
        144,
        154,
        155,
        156,
        166,
        167,
        168,
        174,
        177,
        178,
        179,
        180,
        181,
        182,
        183,
        184,
        188,
        192,
        aux,
        aux + 5,
        aux + 6,
    ]
}
macro_rules! recursive_air {
    ($domain:literal,$fixed:expr,$count:expr,$public:expr) => {
        const DOMAIN: &'static [u8] = $domain;
        const MAIN_COLS: usize = 193;
        const PREP_COLS: usize = $fixed;
        const AUX_COLS: usize = 7;
        const NEXT_COLS: &'static [usize] = &shifted(193 + $fixed);
        const NUM_CONSTRAINTS: usize = $count;
        const PUBLIC_INPUTS_LEN: usize = $public;
        const MAX_DEGREE: usize = 8;
        fn public_eval(&self, public: &[Fp], challenges: [Fp4; 2]) -> Fp4 {
            public
                .iter()
                .fold(Fp4::ZERO, |a, &x| a * challenges[1] + Fp4::from_base(x))
        }
        fn auxiliary(
            &self,
            main: &Columns<Fp>,
            public: &[Fp],
            challenges: [Fp4; 2],
        ) -> Result<Columns<Fp4>> {
            if public.len() != Self::PUBLIC_INPUTS_LEN {
                return Err(Error::Shape);
            }
            recursion::parent_auxiliary(
                &self.0,
                main,
                self.public_eval(public, challenges),
                challenges,
            )
        }
    };
}
impl Air<Fp4> for QuorumFoldAir {
    recursive_air!(b"glaux.quorum.fold.l1a.v2.fp4", 62, 314, 36);
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        Fold::evaluate_l1a(&self.0.vk, &Signature::fixed_root(), f, emit)
    }
}
impl<const M: usize> Air<Fp4> for QuorumL1bAir<M> {
    recursive_air!(b"glaux.quorum.fold.l1b.v2.fp4", 59, 296, 18);
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        Parent::<M>::evaluate(&self.0.vk, &Group::fixed_root(), &f, &mut emit);
        recursion::parent::evaluate_parent_ext::<M, Group, F, Fp4>(&f, emit)
    }
}
impl QuorumFoldAir {
    pub fn new() -> Result<Self> {
        Ok(Self(Fold::new()?))
    }
    pub fn geometry(&self) -> ScheduleGeometry {
        self.0.geometry
    }
    pub fn preprocess(&self) -> Result<Cache> {
        Cache::new_ext::<Self, Fp4>(4 * L1A_PERIOD, l1a_key().params, self.0.fixed_columns())
    }
    pub fn prove_group(
        &self,
        cache: &Cache,
        statement: &Statement,
        children: [&SlhProof; 4],
        pairs: &[(Word, Word); 4],
        slots: &[Slot; 4],
        group: u32,
    ) -> Result<(GroupSummary, L1aProof)> {
        check_cache(cache, l1a_key())?;
        let summary = summarize(statement, pairs, slots).map_err(|_| Error::Witness)?;
        for (proof, (pk, msg)) in children.into_iter().zip(pairs) {
            verify_slh_l0(pk, msg, proof)?
        }
        let public = summary.public_words(statement)?;
        let main = self
            .0
            .build_trace(children, pairs, slots, statement, &public)
            .map_err(replay_error)?;
        Ok((summary, prove_slot_ext(self, cache, &public, main, group)?))
    }
}
fn replay_error(e: recursion::ReplayError) -> Error {
    match e {
        recursion::ReplayError::Sampling => Error::Witness,
        recursion::ReplayError::Proof(e) => e,
    }
}
impl<const M: usize> QuorumL1bAir<M> {
    pub fn new() -> Result<Self> {
        Capacity::from_m(M)?;
        Ok(Self(Parent::new()?))
    }
    pub fn geometry(&self) -> ScheduleGeometry {
        self.0.geometry
    }
    pub fn preprocess(&self) -> Result<PreprocessedCommit<Poseidon2K384>> {
        PreprocessedCommit::new_ext::<Self, Fp4>(
            M * L1B_PERIOD,
            l1b_key::<M>()?.params,
            self.0.fixed_columns(),
        )
    }
    pub fn prove(
        &self,
        cache: &PreprocessedCommit<Poseidon2K384>,
        statement: &Statement,
        children: [&L1aProof; M],
        groups: &[GroupSummary; M],
    ) -> Result<L1Proof> {
        check_cache(cache, l1b_key::<M>()?)?;
        let main = self.parent_trace(statement, children, groups)?;
        prove_blinded_ext(self, cache, &statement.checked_words()?, main)
    }
    fn parent_trace(
        &self,
        statement: &Statement,
        children: [&L1aProof; M],
        groups: &[GroupSummary; M],
    ) -> Result<Columns<Fp>> {
        summarize_parent(statement, groups).map_err(|_| Error::Witness)?;
        let child = QuorumFoldAir::new()?;
        let mut words = [[Fp::ZERO; 36]; M];
        let mut carry = Carry::default();
        let mut values = Vec::with_capacity(M);
        for (i, &group) in groups.iter().enumerate() {
            words[i] = group.public_words(statement)?;
            verify_blinded_ext(&child, &l1a_key(), &words[i], children[i])?;
            let value = ParentValues::new::<M>(statement, i, group, carry)?;
            values.push((carry.words(), value));
            carry = values[i].1.end();
        }
        let carries = core::array::from_fn(|i| values[i].0);
        let main = self
            .0
            .build_trace_words(children, &words, &carries, |i, p| match p {
                Port::Parent(p) => values[i].1.port(p),
                _ => unreachable!(),
            })
            .map_err(replay_error)?;
        Ok(main)
    }
}

impl<const M: usize> QuorumL1bAir<M> {
    /// The single-statement profile reuses the L1b relation and fixed tree,
    /// with a field transcript for the private proof.
    pub fn prove_single_child(
        &self,
        statement: &Statement,
        children: [&L1aProof; M],
        groups: &[GroupSummary; M],
    ) -> Result<Proof<Poseidon2W12, Fp4>> {
        let main = self.parent_trace(statement, children, groups)?;
        let key = l1b_key::<M>()?;
        let cache = Cache::new_ext::<Self, Fp4>(key.n, key.params, self.0.fixed_columns())?;
        if cache.key().root != key.root {
            return Err(Error::Parameters);
        }
        prove_blinded_ext(self, &cache, &statement.checked_words()?, main)
    }
}
pub fn verify_l1b<const M: usize>(statement: &Statement, proof: &L1Proof) -> Result<()> {
    let policy = Policy::from_bytes(&statement.policy_word).map_err(|_| Error::Shape)?;
    if Capacity::from_policy(policy).m() != M {
        return Err(Error::Parameters);
    }
    verify_blinded_ext(
        &QuorumL1bAir::<M>::new()?,
        &l1b_key::<M>()?,
        &statement.checked_words()?,
        proof,
    )
}

pub mod falcon;
pub mod single;

/// Fixed child codecs. Authenticate the decoded proof against its public inputs before use.
pub fn decode_l0(bytes: &[u8]) -> Result<SlhProof> {
    crate::l0::decode_fixed::<SlhAir, Fp4>(bytes, Signature::PARAMS, Signature::OPENINGS)
}
pub fn decode_l1a(bytes: &[u8]) -> Result<L1aProof> {
    crate::l0::decode_fixed::<QuorumFoldAir, Fp4>(bytes, Group::PARAMS, Group::OPENINGS)
}

#[test]
fn geometry() {
    assert_eq!(Signature::PARAMS, Layer::L0.params_ext::<Fp4>());
    assert_eq!(Group::PARAMS, Layer::L1a.params_ext::<Fp4>());
    let g = QuorumFoldAir::new().unwrap().geometry();
    assert_eq!(g.verifier_end, 19935);
    assert!(g.verifier_end < Signature::QUORUM_START && g.quorum_end < L1A_PERIOD);
    assert!(g.alu_lanes.into_iter().all(|n| n < L1A_PERIOD));
    for (cap, bits) in Capacity::ALL
        .into_iter()
        .zip([162.122066, 161.628604, 161.157386])
    {
        fn check<const M: usize>(bits: f64) {
            let cap = Capacity::from_m(M).unwrap();
            let key = l1b_key::<M>().unwrap();
            assert_eq!(
                key.params,
                Layer::L1b(cap.zk_capacity()).params_ext::<Fp4>()
            );
            let g = QuorumL1bAir::<M>::new().unwrap().geometry();
            assert_eq!(g.verifier_end, 12653);
            assert!(g.verifier_end < Group::QUORUM_START && g.quorum_end < L1B_PERIOD);
            assert!(g.alu_lanes.into_iter().all(|n| n < L1B_PERIOD));
            let b = crate::security::budget_fp4::<M>();
            assert!(b.meets_minimum());
            assert!((b.union_bits - bits).abs() < 5e-7);
        }
        crate::by_capacity!(cap, check(bits));
    }
    let transparent = stark_core::security::v060_union_bits();
    println!("Transparent reference {transparent:.6}");
    assert!((transparent - 161.4752).abs() < 0.0001);
}
#[test]
fn fixed_commitment_pins() {
    let cache = QuorumFoldAir::new().unwrap().preprocess().unwrap();
    check_cache(&cache, l1a_key()).unwrap();
    for cap in Capacity::ALL {
        fn check<const M: usize>() {
            let cache = QuorumL1bAir::<M>::new().unwrap().preprocess().unwrap();
            check_cache(&cache, l1b_key::<M>().unwrap()).unwrap();
        }
        crate::by_capacity!(cap, check());
    }
}
