//! Recursive verification and ordered folding of four-slot L1a groups.
use air::Field;
use pq_field::{Fp, Fp3};
use pq_hash::poseidon2_w12::Digest;
use stark_core::{Air, Columns, Error, Frame, Key, Params, PreprocessedCommit, Result};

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
pub use ::recursion::{L1_PARAMS, L1Cache, L1Key, L1Proof};

pub const L1B_PERIOD: usize = 8_192;
pub const L1B_MAIN: usize = 183;
pub const L1B_FIXED: usize = 59;
pub const L1B_AUX: usize = 7;
pub const L1B_AUX_START: usize = L1B_MAIN + L1B_FIXED;
pub const L1B_SHIFTED: usize = 36;
pub const L1B_OOD: usize = 292;
pub const L1B_RESIDUALS: usize = 286;
pub const L1B_BASE_RESIDUALS: usize = 247;
pub const L1B_PUBLIC: usize = 18;
pub const L1A_PUBLIC: usize = QuorumFoldAir::PUBLIC_INPUTS_LEN;
pub const L1B_QUORUM_ROWS: core::ops::Range<usize> = 7_168..L1B_PERIOD;
#[rustfmt::skip]
pub const L1B_NEXT: [usize; L1B_SHIFTED] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
    137, 138, 139, 140, 141, 142, 143, 144,
    154, 155, 156, 166, 167, 168, 174,
    177, 178, 179, 180, 181, 182, 242, 247, 248,
];
pub const OPENINGS_QUORUM_L1A: [(usize, usize); 8] = [
    (183, 22),
    (62, 20),
    (21, 22),
    (21, 22),
    (24, 19),
    (24, 16),
    (24, 13),
    (6, 12),
];

pub const QUORUM_L1A_PREP_ROOT: [u64; 6] = [
    14027634556227643626,
    6534741914159239472,
    5915042344366976765,
    2766308520159716314,
    15516694037793215752,
    5864816607251022574,
];
pub const QUORUM_L1A_VK_DIGEST: [u64; 6] = [
    7369947135957335153,
    7806262660502848956,
    3047580147509048084,
    2241835528197402258,
    15107261436619147361,
    8280717480752384412,
];
pub const QUORUM_L1B_PREP_ROOTS: [[u64; 6]; 3] = [
    [
        1280032879819155973,
        8207681732902592370,
        3394628825091408954,
        735775142485221129,
        228652112158865289,
        15675259347622262825,
    ],
    [
        10188998041399777312,
        15813022099308904014,
        18076353620109347736,
        10891793662442935096,
        4513007726316533459,
        9864785916447130889,
    ],
    [
        2095606481155231041,
        16421014361663724438,
        9350604162188597887,
        13457901709333279140,
        6819490966049776490,
        1092817765008502464,
    ],
];
pub const QUORUM_L1B_VK_DIGESTS: [[u8; 48]; 3] = [
    [
        51, 190, 47, 136, 133, 208, 173, 149, 176, 224, 185, 229, 235, 181, 242, 178, 244, 168,
        143, 231, 233, 12, 51, 126, 117, 154, 194, 160, 53, 27, 213, 222, 188, 78, 137, 59, 26,
        145, 54, 86, 184, 101, 31, 92, 235, 70, 119, 45,
    ],
    [
        35, 39, 137, 171, 38, 196, 56, 176, 93, 239, 189, 150, 175, 8, 215, 84, 138, 172, 175, 123,
        30, 227, 240, 154, 26, 21, 6, 47, 137, 90, 45, 217, 247, 138, 212, 183, 170, 175, 35, 10,
        34, 168, 74, 91, 199, 18, 85, 206,
    ],
    [
        45, 239, 49, 231, 110, 155, 248, 186, 241, 75, 181, 59, 29, 133, 108, 244, 149, 152, 128,
        175, 92, 36, 53, 86, 98, 124, 37, 69, 41, 55, 111, 173, 154, 98, 192, 154, 250, 98, 224,
        126, 204, 28, 157, 187, 170, 95, 51, 226,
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
            stark_core::verify(&child, &key, &words[i], proof)?;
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
    const DOMAIN: &'static [u8] = b"glaux.quorum.fold.l1b.v1";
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
    Ok(stark_core::prove(&air, cache, &statement.words(), main)?)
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
    stark_core::verify(&QuorumL1bAir::<M>::new()?, key, &statement.words(), proof)
}
