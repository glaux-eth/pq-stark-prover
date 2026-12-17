//! Native group semantics and the base-field values assigned to L1a ports.
use pq_field::Fp;

use crate::{
    encoding::{Hash, Policy, TREE_DEPTH, Word, decode_hash, encode_hash, w32},
    l1a::SLOT_COUNT,
    roster::{self, MembershipPath},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Statement {
    pub roster_root: Word,
    pub action_digest: Word,
    pub policy_word: Word,
}

impl Statement {
    pub fn words(&self) -> [Fp; 18] {
        [
            w32(&self.roster_root),
            w32(&self.action_digest),
            w32(&self.policy_word),
        ]
        .as_flattened()
        .try_into()
        .unwrap()
    }

    pub fn to_bytes(self) -> [u8; 96] {
        [self.roster_root, self.action_digest, self.policy_word]
            .as_flattened()
            .try_into()
            .unwrap()
    }

    pub fn from_bytes(bytes: [u8; 96]) -> Self {
        let [roster_root, action_digest, policy_word] = *bytes.as_chunks::<32>().0 else {
            unreachable!()
        };
        Self {
            roster_root,
            action_digest,
            policy_word,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Slot {
    pub active: bool,
    pub weight: u64,
    pub path: MembershipPath,
}

impl Slot {
    pub fn active(weight: u32, path: MembershipPath) -> Self {
        Self {
            active: true,
            weight: u64::from(weight),
            path,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupSummary {
    pub count: u8,
    pub weight: u64,
    pub min: Hash,
    pub max: Hash,
}

impl GroupSummary {
    pub fn public_words(self, statement: &Statement) -> stark_core::Result<[Fp; 30]> {
        let mut words = [Fp::ZERO; 30];
        words[..18].copy_from_slice(&statement.words());
        words[18] = Fp::from(u32::from(self.count));
        words[19] = Fp::from_canonical_checked(self.weight).ok_or(stark_core::Error::Shape)?;
        words[20..24].copy_from_slice(&self.min);
        words[24..28].copy_from_slice(&self.max);
        Ok(words)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldError {
    RootEncoding,
    Policy,
    InactiveGap,
    InactiveWeight,
    Weight,
    Digest,
    KeyOrder,
    Membership,
    DummyKeyEnrolled,
}

/// Summarize the logical approvals. Each pair supplies the public key and
/// message of a physical L0 proof, including the pairs for inactive slots.
pub fn summarize(
    statement: &Statement,
    pairs: &[([u8; 32], [u8; 32]); SLOT_COUNT],
    slots: &[Slot; SLOT_COUNT],
) -> Result<GroupSummary, FoldError> {
    let root = decode_hash(&statement.roster_root).map_err(|_| FoldError::RootEncoding)?;
    let policy = Policy::from_bytes(&statement.policy_word).map_err(|_| FoldError::Policy)?;
    let mut summary = GroupSummary::default();
    let mut closed = false;
    for ((pk, digest), slot) in pairs.iter().zip(slots) {
        if !slot.active {
            if slot.weight != 0 {
                return Err(FoldError::InactiveWeight);
            }
            closed = true;
            continue;
        }
        if closed {
            return Err(FoldError::InactiveGap);
        }
        let weight = u32::try_from(slot.weight).map_err(|_| FoldError::Weight)?;
        if !policy.accepts_weight(weight) {
            return Err(FoldError::Weight);
        }
        if *digest != statement.action_digest {
            return Err(FoldError::Digest);
        }
        let id = roster::key_id(pk);
        if id == roster::DUMMY_KEY_ID {
            return Err(FoldError::DummyKeyEnrolled);
        }
        if encode_hash(id) <= encode_hash(summary.max) {
            return Err(FoldError::KeyOrder);
        }
        if !slot.path.verify(root, id, weight) {
            return Err(FoldError::Membership);
        }
        if summary.count == 0 {
            summary.min = id;
        }
        summary.count += 1;
        summary.weight += slot.weight;
        summary.max = id;
    }
    Ok(summary)
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Carry {
    pub count: u8,
    pub closed: bool,
    pub weight: Fp,
    pub id: Hash,
}

impl Carry {
    pub fn words(self) -> [Fp; 6] {
        tuple(
            [
                Fp::from(u32::from(self.count) + 256 * u32::from(self.closed)),
                self.weight,
            ],
            self.id,
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Bytes {
    Root,
    Digest,
    Policy,
    Id,
    Previous,
    Weight,
    Difference,
    ThresholdSlack,
    Count,
}

#[derive(Clone, Copy)]
pub(crate) enum Port {
    Outer(usize),
    Carry,
    Index,
    Approval,
    Directions(bool),
    Sibling(usize),
    Byte(Bytes, usize),
    CanonicalInverses(Bytes),
    EpochInverses,
    Borrows(bool),
    HashIn(usize, u32),
    HashTail(usize),
    HashOut(usize),
    End,
    Parent(crate::recursion::parent::ParentPort),
}

#[derive(Clone, Copy, Default)]
struct HashJob {
    input: [Fp; 6],
    tail: [Fp; 6],
    output: Hash,
}

pub(crate) struct SlotValues<'a> {
    statement: &'a Statement,
    public: &'a [Fp; 30],
    index: usize,
    slot: Slot,
    carry: Carry,
    logical_id: Hash,
    jobs: [HashJob; 2 + TREE_DEPTH],
    directions: [Fp; TREE_DEPTH],
    differences: [u8; 32],
    borrows: [Fp; 8],
}

impl<'a> SlotValues<'a> {
    pub fn new(
        statement: &'a Statement,
        public: &'a [Fp; 30],
        index: usize,
        public_key: &Word,
        slot: Slot,
        carry: Carry,
    ) -> stark_core::Result<Self> {
        let mut jobs = [HashJob::default(); 2 + TREE_DEPTH];
        let id = roster::key_id(public_key);
        let logical_id = if slot.active { id } else { [Fp::ZERO; 4] };
        let weight = Fp::from_canonical_checked(slot.weight).ok_or(stark_core::Error::Shape)?;
        jobs[0] = HashJob {
            input: w32(public_key),
            tail: [Fp::ONE, Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ZERO],
            output: id,
        };
        let mut digest = roster::leaf(id, weight);
        jobs[1] = HashJob {
            input: [id[0], id[1], id[2], id[3], weight, Fp::ONE],
            output: digest,
            ..HashJob::default()
        };
        let mut directions = [Fp::ZERO; TREE_DEPTH];
        for (i, &sibling) in slot.path.siblings.iter().enumerate() {
            let bit = (slot.path.index >> i) & 1;
            directions[i] = Fp::from(u32::from(bit));
            let (left, right) = if bit == 0 {
                (digest, sibling)
            } else {
                (sibling, digest)
            };
            digest = roster::node(left, right);
            jobs[2 + i] = HashJob {
                input: [left[0], left[1], left[2], left[3], right[0], right[1]],
                tail: [right[2], right[3], Fp::ONE, Fp::ZERO, Fp::ZERO, Fp::ZERO],
                output: digest,
            };
        }
        let mut differences = [0; 32];
        let mut borrows = [Fp::ZERO; 8];
        let mut borrow = 1;
        let a = encode_hash(carry.id);
        let b = encode_hash(logical_id);
        for (i, (a, b)) in a
            .as_chunks::<4>()
            .0
            .iter()
            .zip(b.as_chunks::<4>().0)
            .rev()
            .enumerate()
        {
            let difference =
                i64::from(u32::from_be_bytes(*b)) - i64::from(u32::from_be_bytes(*a)) - borrow;
            borrow = i64::from(difference < 0);
            borrows[i] = Fp::from(borrow as u32);
            differences[4 * i..4 * i + 4].copy_from_slice(&(difference as u32).to_le_bytes());
        }
        Ok(Self {
            statement,
            public,
            index,
            slot,
            carry,
            logical_id,
            jobs,
            directions,
            differences,
            borrows,
        })
    }

    pub fn end(&self) -> Carry {
        Carry {
            count: self.carry.count + u8::from(self.slot.active),
            closed: self.carry.closed || !self.slot.active,
            weight: self.carry.weight + Fp::from_canonical_checked(self.slot.weight).unwrap(),
            id: if self.slot.active {
                self.logical_id
            } else {
                self.carry.id
            },
        }
    }

    fn byte(&self, source: Bytes, i: usize) -> u8 {
        match source {
            Bytes::Root => self.statement.roster_root[i],
            Bytes::Digest => self.statement.action_digest[i],
            Bytes::Policy => self.statement.policy_word[i],
            Bytes::Id => encode_hash(self.logical_id)[i],
            Bytes::Previous => encode_hash(self.carry.id)[i],
            Bytes::Weight => self.slot.weight.to_le_bytes()[i],
            Bytes::Difference => self.differences[i],
            Bytes::ThresholdSlack => {
                let p = self.statement.policy_word;
                let threshold = u32::from_be_bytes(p[8..12].try_into().unwrap());
                let slack = if p[1] == 0 {
                    u32::from(p[3]).wrapping_sub(threshold)
                } else {
                    0
                };
                slack.to_le_bytes()[i]
            }
            Bytes::Count => self.carry.count,
        }
    }

    pub fn port(&self, port: Port) -> [Fp; 6] {
        match port {
            Port::Outer(i) => self.public[i * 6..i * 6 + 6].try_into().unwrap(),
            Port::Carry => self.carry.words(),
            Port::Index => pad([Fp::from(self.index as u32)]),
            Port::Approval => pad([
                Fp::from(u32::from(self.slot.active)),
                Fp::from_canonical_checked(self.slot.weight).unwrap(),
                Fp::from(u32::from(self.slot.path.index)),
                Fp::from(u32::from(self.carry.closed)),
            ]),
            Port::Directions(false) => self.directions[..6].try_into().unwrap(),
            Port::Directions(true) => pad([self.directions[6]]),
            Port::Sibling(i) => pad(self.slot.path.siblings[i]),
            Port::Byte(source, i) => pad([Fp::from(u32::from(self.byte(source, i)))]),
            Port::CanonicalInverses(source) => {
                let inverses: [Fp; 4] = core::array::from_fn(|i| {
                    let hi =
                        u32::from_be_bytes(core::array::from_fn(|j| self.byte(source, 8 * i + j)));
                    Fp::from(u32::MAX - hi).inv().unwrap_or_default()
                });
                pad(inverses)
            }
            Port::EpochInverses => {
                let p = self.statement.policy_word;
                let hi = u32::from_be_bytes(p[12..16].try_into().unwrap());
                let lo = u32::from_be_bytes(p[16..20].try_into().unwrap());
                if lo != 0 {
                    pad([Fp::ZERO, Fp::from(lo).inv().unwrap()])
                } else {
                    pad([Fp::from(hi).inv().unwrap_or_default()])
                }
            }
            Port::Borrows(false) => self.borrows[..6].try_into().unwrap(),
            Port::Borrows(true) => pad([self.borrows[6], self.borrows[7]]),
            Port::HashIn(i, _) => self.jobs[i].input,
            Port::HashTail(i) => self.jobs[i].tail,
            Port::HashOut(i) => pad(self.jobs[i].output),
            Port::End => self.end().words(),
            Port::Parent(_) => unreachable!(),
        }
    }
}

fn tuple([a, b]: [Fp; 2], [c, d, e, f]: Hash) -> [Fp; 6] {
    [a, b, c, d, e, f]
}

fn pad<const N: usize>(words: [Fp; N]) -> [Fp; 6] {
    let mut padded = [Fp::ZERO; 6];
    padded[..N].copy_from_slice(&words);
    padded
}
