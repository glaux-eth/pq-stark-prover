//! Recursive verification and ordered folding of four-slot L1a groups.
use air::Field;
use pq_field::{Fp, Fp3};
use pq_hash::poseidon2_w12::Digest;
use quorum_zk::stark::{Key, PreprocessedCommit};
use stark_core::{Air, Columns, Error, Frame, Params, Result};

use crate::{
    QuorumFoldAir,
    encoding::{Mode, Policy, encode_hash},
    fold::{GroupSummary, Port, Statement},
    l1a::{self, L1aProof, ScheduleGeometry},
    recursion::{
        self, ChildSpec, Engine, L1aChild, ReplayError, fp,
        parent::{Carry, ParentValues},
    },
};
pub const L1_PARAMS: Params = Params {
    final_len: 65,
    ..::recursion::L1_PARAMS
};
pub type L1Cache = PreprocessedCommit<pq_hash::Poseidon2K384>;
pub type L1Key = Key<pq_hash::Poseidon2K384>;
pub type L1Proof<E = Fp3> = quorum_zk::BlindedProof<pq_hash::Poseidon2K384, E>;

pub const L1B_PERIOD: usize = 8_192;
pub const L1B_MAIN: usize = 185;
pub const L1B_FIXED: usize = 59;
pub const L1B_AUX: usize = 7;
pub const L1B_AUX_START: usize = L1B_MAIN + L1B_FIXED;
pub const L1B_SHIFTED: usize = 38;
pub const L1B_OOD: usize = 297;
pub const L1B_RESIDUALS: usize = 292;
pub const L1B_BASE_RESIDUALS: usize = 249;
pub const L1B_PUBLIC: usize = 18;
pub const L1A_PUBLIC: usize = QuorumFoldAir::PUBLIC_INPUTS_LEN;
pub const L1B_QUORUM_ROWS: core::ops::Range<usize> = 7_168..L1B_PERIOD;
#[rustfmt::skip]
pub const L1B_NEXT: [usize; L1B_SHIFTED] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
    137, 138, 139, 140, 141, 142, 143, 144,
    154, 155, 156, 166, 167, 168, 174,
    177, 178, 179, 180, 181, 182, 183, 184, 244, 249, 250,
];
pub const OPENINGS_QUORUM_L1A: [(usize, usize); 8] = [
    (185, 22),
    (62, 20),
    (21, 22),
    (27, 22),
    (24, 19),
    (24, 16),
    (24, 13),
    (6, 12),
];

pub const QUORUM_L1A_PREP_ROOT: [u64; 6] = [
    1998187034219828701,
    15313655629616508068,
    11300470349625723244,
    2189852143663942410,
    15595667689588420232,
    13506771764947796471,
];
pub const QUORUM_L1A_VK_DIGEST: [u64; 6] = [
    15501800691148755512,
    16820521023915571060,
    14910279029462464170,
    460684230863784996,
    16195842525253138002,
    12474937907889651772,
];
pub const QUORUM_L1B_PREP_ROOTS: [[u64; 6]; 3] = [
    [
        15081979895268354665,
        2553437606304410219,
        17233552635980285041,
        11402641041524645464,
        15640315622205271416,
        9116202366368591807,
    ],
    [
        5775856525137083584,
        16192778869908214546,
        3266044794682979251,
        8684616444662649949,
        7652515615777305947,
        15994180933365084717,
    ],
    [
        17226616273113114645,
        17912009866959058308,
        15668537883373117025,
        2155276352966909466,
        15639904830480406411,
        7795531538881785307,
    ],
];
pub const QUORUM_L1B_VK_DIGESTS: [[u8; 48]; 3] = [
    [
        156, 128, 227, 49, 136, 171, 106, 245, 162, 154, 74, 225, 49, 218, 92, 9, 63, 112, 57, 76,
        73, 147, 88, 135, 152, 79, 213, 59, 197, 45, 233, 119, 63, 125, 13, 28, 255, 25, 72, 24,
        167, 182, 79, 255, 19, 166, 211, 15,
    ],
    [
        230, 222, 77, 52, 159, 59, 148, 16, 140, 146, 39, 212, 43, 51, 77, 196, 204, 189, 153, 26,
        175, 20, 90, 176, 217, 25, 206, 230, 4, 136, 10, 144, 94, 222, 96, 9, 43, 151, 176, 16,
        160, 55, 23, 206, 187, 32, 67, 147,
    ],
    [
        190, 197, 101, 142, 110, 214, 31, 94, 55, 174, 153, 14, 65, 12, 21, 217, 83, 183, 237, 110,
        230, 100, 5, 234, 128, 34, 242, 148, 25, 79, 94, 10, 27, 86, 18, 36, 194, 253, 5, 63, 198,
        156, 79, 200, 118, 204, 32, 249,
    ],
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Capacity {
    C16 = 16,
    C64 = 64,
    C128 = 128,
}

impl Capacity {
    pub const ALL: [Self; 3] = [Self::C16, Self::C64, Self::C128];

    pub const fn m(self) -> usize {
        self as usize / l1a::SLOT_COUNT
    }

    pub(crate) fn zk_capacity(self) -> quorum_zk::Capacity {
        match self {
            Self::C16 => quorum_zk::Capacity::C16,
            Self::C64 => quorum_zk::Capacity::C64,
            Self::C128 => quorum_zk::Capacity::C128,
        }
    }

    pub const fn query_bits(self) -> u8 {
        match self {
            Self::C16 => 21,
            Self::C64 => 23,
            Self::C128 => 24,
        }
    }

    pub fn from_m(m: usize) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|c| c.m() == m)
            .ok_or(Error::Parameters)
    }

    pub fn from_policy(policy: Policy) -> Self {
        Self::ALL
            .into_iter()
            .find(|&c| c as u8 == policy.capacity())
            .unwrap()
    }
}

#[macro_export]
macro_rules! by_capacity {
    ($capacity:expr, $function:ident($($arg:expr),* $(,)?)) => {
        match $capacity {
            $crate::l1b::Capacity::C16 => $function::<4>($($arg),*),
            $crate::l1b::Capacity::C64 => $function::<16>($($arg),*),
            $crate::l1b::Capacity::C128 => $function::<32>($($arg),*),
        }
    };
}

pub struct L1bSpec;

impl ChildSpec for L1bSpec {
    type Child = QuorumFoldAir;
    const PARAMS: Params = l1a::PARAMS;
    const PERIOD: usize = L1B_PERIOD;
    const ROWS: usize = l1a::ROWS;
    const QUORUM_START: usize = L1B_QUORUM_ROWS.start;
    const OPENINGS: &'static [(usize, usize)] = &OPENINGS_QUORUM_L1A;
    const HORNER_PUBLIC: bool = true;

    fn fixed_root() -> Digest {
        QUORUM_L1A_PREP_ROOT.map(fp)
    }

    fn vk() -> Digest {
        QUORUM_L1A_VK_DIGEST.map(fp)
    }

    fn eval<F: Field>(frame: Frame<'_, F>, _: &[F], emit: impl FnMut(F)) {
        Engine::<L1aChild>::evaluate_l1a(&L1aChild::vk(), &L1aChild::fixed_root(), frame, emit);
    }
}

pub fn l1a_key() -> Key<pq_hash::Poseidon2W12> {
    Key {
        n: l1a::ROWS,
        period: l1a::PERIOD,
        params: l1a::PARAMS,
        root: Some(L1bSpec::fixed_root()),
    }
}

fn key_index<const M: usize>() -> Result<usize> {
    Capacity::ALL
        .iter()
        .position(|c| c.m() == M)
        .ok_or(Error::Parameters)
}

pub fn l1b_key<const M: usize>() -> Result<L1Key> {
    let index = key_index::<M>()?;
    Ok(Key {
        n: M * L1B_PERIOD,
        period: L1B_PERIOD,
        params: L1_PARAMS,
        root: Some(QUORUM_L1B_PREP_ROOTS[index].map(fp)),
    })
}

pub fn check_l1b_key<const M: usize>(key: &L1Key) -> Result<()> {
    let expected = l1b_key::<M>()?;
    if key.n != expected.n
        || key.period != expected.period
        || key.params != expected.params
        || key.root != expected.root
        || key.prefix::<QuorumL1bAir<M>>()?.state() != QUORUM_L1B_VK_DIGESTS[key_index::<M>()?]
    {
        return Err(Error::Parameters);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParentFoldError {
    Policy,
    Capacity,
    Group,
    Closed,
    Order,
    Empty,
    Threshold,
}

/// Fold summaries already authenticated by L1a.
pub fn summarize_parent<const M: usize>(
    statement: &Statement,
    groups: &[GroupSummary; M],
) -> core::result::Result<GroupSummary, ParentFoldError> {
    use ParentFoldError::{Closed, Empty, Group, Order, Threshold};
    let policy = Policy::from_bytes(&statement.policy_word).map_err(|_| ParentFoldError::Policy)?;
    if Capacity::from_policy(policy).m() != M {
        return Err(ParentFoldError::Capacity);
    }
    let mut total = GroupSummary::default();
    let mut closed = false;
    for group in groups {
        let count = u64::from(group.count);
        if count > 4
            || group.weight < count
            || group.weight > count * u64::from(u32::MAX)
            || (policy.mode() == Mode::Unweighted && group.weight != count)
        {
            return Err(Group);
        }
        if count != 0 {
            if closed {
                return Err(Closed);
            }
            if encode_hash(total.max) >= encode_hash(group.min)
                || encode_hash(group.min) > encode_hash(group.max)
            {
                return Err(Order);
            }
            if total.count == 0 {
                total.min = group.min;
            }
            total.count += group.count;
            total.weight += group.weight;
            total.max = group.max;
        } else if *group != GroupSummary::default() {
            return Err(Group);
        }
        closed |= count != 4;
    }
    if total.count == 0 {
        return Err(Empty);
    }
    let achieved = match policy.mode() {
        Mode::Unweighted => u64::from(total.count),
        Mode::Weighted => total.weight,
    };
    if achieved < u64::from(policy.threshold()) {
        return Err(Threshold);
    }
    Ok(total)
}

pub struct QuorumL1bAir<const M: usize>(Engine<L1bSpec, M, L1B_FIXED>);

impl<const M: usize> QuorumL1bAir<M> {
    pub fn new() -> Result<Self> {
        Capacity::from_m(M)?;
        if l1a_key().prefix::<QuorumFoldAir>()?.state() != L1bSpec::vk() {
            return Err(Error::Parameters);
        }
        Ok(Self(Engine::new()?))
    }

    pub fn geometry(&self) -> ScheduleGeometry {
        self.0.geometry
    }

    pub fn fixed_columns(&self) -> Columns<Fp> {
        self.0.fixed_columns()
    }

    pub fn preprocess(&self) -> Result<L1Cache> {
        PreprocessedCommit::new::<Self>(M * L1B_PERIOD, L1_PARAMS, self.fixed_columns())
    }

    /// Validate the native fold and every child before replaying its transcript.
    pub fn witness(
        &self,
        statement: &Statement,
        children: [&L1aProof; M],
        groups: &[GroupSummary; M],
    ) -> core::result::Result<Columns<Fp>, ProveL1bError> {
        summarize_parent(statement, groups).map_err(ProveL1bError::Fold)?;
        let child = QuorumFoldAir::new()?;
        let key = l1a_key();
        let mut words = [[Fp::ZERO; L1A_PUBLIC]; M];
        for (i, (&proof, group)) in children.iter().zip(groups).enumerate() {
            words[i] = group.public_words(statement)?;
            quorum_zk::verify_blinded(&child, &key, &words[i], proof)?;
        }
        self.build_trace(statement, children, groups, &words)
    }

    fn build_trace(
        &self,
        statement: &Statement,
        children: [&L1aProof; M],
        groups: &[GroupSummary; M],
        words: &[[Fp; L1A_PUBLIC]; M],
    ) -> core::result::Result<Columns<Fp>, ProveL1bError> {
        let mut carry = Carry::default();
        let mut values = Vec::with_capacity(M);
        for (i, &group) in groups.iter().enumerate() {
            let value = ParentValues::new::<M>(statement, i, group, carry)?;
            let incoming = carry.words();
            carry = value.end();
            values.push((incoming, value));
        }
        let carries = core::array::from_fn(|i| values[i].0);
        self.0
            .build_trace_words(children, words, &carries, |i, p| match p {
                Port::Parent(p) => values[i].1.port(p),
                _ => unreachable!(),
            })
            .map_err(ProveL1bError::from)
    }
}

impl<const M: usize> Air for QuorumL1bAir<M> {
    const DOMAIN: &'static [u8] = b"glaux.quorum.fold.l1b.v2";
    const MAIN_COLS: usize = L1B_MAIN;
    const PREP_COLS: usize = L1B_FIXED;
    const AUX_COLS: usize = L1B_AUX;
    const NEXT_COLS: &'static [usize] = &L1B_NEXT;
    const MAX_DEGREE: usize = 8;
    const NUM_CONSTRAINTS: usize = L1B_RESIDUALS;
    const PUBLIC_INPUTS_LEN: usize = L1B_PUBLIC;

    fn public_eval(&self, public: &[Fp], challenges: [Fp3; 2]) -> Fp3 {
        public
            .iter()
            .fold(Fp3::ZERO, |a, &x| a * challenges[1] + Fp3::from_base(x))
    }

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        Engine::<L1bSpec, M, L1B_FIXED>::evaluate(
            &L1bSpec::vk(),
            &L1bSpec::fixed_root(),
            &f,
            &mut emit,
        );
        recursion::evaluate_parent::<M, F>(&f, emit);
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
        recursion::parent_auxiliary(
            &self.0,
            main,
            self.public_eval(public, challenges),
            challenges,
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProveL1bError {
    Fold(ParentFoldError),
    Sampling,
    Proof(Error),
}

impl From<ReplayError> for ProveL1bError {
    fn from(error: ReplayError) -> Self {
        match error {
            ReplayError::Sampling => Self::Sampling,
            ReplayError::Proof(error) => Self::Proof(error),
        }
    }
}

impl From<Error> for ProveL1bError {
    fn from(error: Error) -> Self {
        Self::Proof(error)
    }
}

pub fn prove_l1b<const M: usize>(
    cache: &L1Cache,
    statement: &Statement,
    children: [&L1aProof; M],
    groups: &[GroupSummary; M],
) -> core::result::Result<L1Proof, ProveL1bError> {
    check_l1b_key::<M>(&cache.key())?;
    let air = QuorumL1bAir::<M>::new()?;
    let main = air.witness(statement, children, groups)?;
    Ok(quorum_zk::prove_blinded(
        &air,
        cache,
        &statement.checked_words()?,
        main,
    )?)
}

pub fn verify_l1b<const M: usize>(
    key: &L1Key,
    statement: &Statement,
    proof: &L1Proof,
) -> Result<()> {
    check_l1b_key::<M>(key)?;
    let policy = Policy::from_bytes(&statement.policy_word).map_err(|_| Error::Shape)?;
    if Capacity::from_policy(policy).m() != M {
        return Err(Error::Parameters);
    }
    quorum_zk::verify_blinded(
        &QuorumL1bAir::<M>::new()?,
        key,
        &statement.checked_words()?,
        proof,
    )
}
