//! Fixed-depth roster over six-word Poseidon2-W12 digests.
use pq_field::Fp;
use pq_hash::poseidon2_w12::Poseidon2W12Sponge;

use crate::encoding::{DigestBytes, Hash, Mode, Policy, TREE_DEPTH, Word, encode_hash, w32};

pub const KEY_ID_TAG: u32 = 0x514b0201;
pub const OCCUPIED_LEAF_TAG: u32 = 0x514b0202;
pub const NODE_TAG: u32 = 0x514b0203;
pub const EMPTY_LEAF_TAG: u32 = 0x514b0204;
pub const ROSTER_SIZE: usize = 1 << TREE_DEPTH;
pub const DUMMY_PK: Word = [
    83, 83, 83, 83, 83, 83, 83, 83, 83, 83, 83, 83, 83, 83, 83, 83, 16, 8, 66, 174, 89, 196, 192,
    86, 82, 222, 148, 194, 129, 53, 205, 70,
];
pub const DUMMY_KEY_ID: Hash = [
    Fp::from_canonical_checked(15896533768007188390).unwrap(),
    Fp::from_canonical_checked(3705462179041893538).unwrap(),
    Fp::from_canonical_checked(16233828553448338538).unwrap(),
    Fp::from_canonical_checked(18196127316812445348).unwrap(),
    Fp::from_canonical_checked(4944417346576532438).unwrap(),
    Fp::from_canonical_checked(14093361568897830832).unwrap(),
];

fn hash(tag: u32, words: &[Fp]) -> Hash {
    let mut sponge = Poseidon2W12Sponge::new(tag);
    sponge.absorb(words);
    sponge.finish()
}

pub fn key_id(public_key: &Word) -> Hash {
    hash(KEY_ID_TAG, &w32(public_key))
}

pub fn occupied_leaf(id: Hash, weight: u32) -> Hash {
    leaf(id, Fp::from(weight))
}

pub(crate) fn leaf(id: Hash, weight: Fp) -> Hash {
    hash(
        OCCUPIED_LEAF_TAG,
        &[id[0], id[1], id[2], id[3], id[4], id[5], weight],
    )
}

pub fn node(left: Hash, right: Hash) -> Hash {
    hash(NODE_TAG, [left, right].as_flattened())
}

pub fn empty_leaf() -> Hash {
    hash(EMPTY_LEAF_TAG, &[])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    pub public_key: Word,
    pub weight: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MembershipPath {
    pub index: u8,
    pub siblings: [Hash; TREE_DEPTH],
}

impl MembershipPath {
    pub fn verify(&self, root: Hash, id: Hash, weight: u32) -> bool {
        if usize::from(self.index) >= ROSTER_SIZE || id == [Fp::ZERO; 6] || weight == 0 {
            return false;
        }
        let digest =
            self.siblings
                .iter()
                .enumerate()
                .fold(occupied_leaf(id, weight), |d, (i, &s)| {
                    if (self.index >> i) & 1 == 0 {
                        node(d, s)
                    } else {
                        node(s, d)
                    }
                });
        digest == root
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterError {
    TooManyMembers,
    ZeroWeight,
    ZeroId,
    DuplicateId,
    DummyKeyEnrolled,
}

pub struct Roster {
    members: Vec<(DigestBytes, Member)>,
    tree: [Hash; 2 * ROSTER_SIZE],
}

impl Roster {
    pub fn new(members: &[Member]) -> Result<Self, RosterError> {
        if members.len() > ROSTER_SIZE {
            return Err(RosterError::TooManyMembers);
        }
        Self::with_ids(
            members
                .iter()
                .copied()
                .map(|member| (encode_hash(key_id(&member.public_key)), member)),
        )
    }

    fn with_ids(ids: impl Iterator<Item = (DigestBytes, Member)>) -> Result<Self, RosterError> {
        let mut members: Vec<_> = ids.collect();
        members.sort_unstable_by_key(|&(id, _)| id);
        let mut tree = [[Fp::ZERO; 6]; 2 * ROSTER_SIZE];
        tree[ROSTER_SIZE..].fill(empty_leaf());
        for (index, &(id, member)) in members.iter().enumerate() {
            if id == encode_hash(DUMMY_KEY_ID) {
                return Err(RosterError::DummyKeyEnrolled);
            }
            if id == [0; 48] {
                return Err(RosterError::ZeroId);
            }
            if index != 0 && id == members[index - 1].0 {
                return Err(RosterError::DuplicateId);
            }
            if member.weight == 0 {
                return Err(RosterError::ZeroWeight);
            }
            let id = crate::encoding::decode_hash(&id).expect("a computed key ID is canonical");
            tree[ROSTER_SIZE + index] = occupied_leaf(id, member.weight);
        }
        for i in (1..ROSTER_SIZE).rev() {
            tree[i] = node(tree[2 * i], tree[2 * i + 1]);
        }
        Ok(Self { members, tree })
    }

    pub fn root(&self) -> Hash {
        self.tree[1]
    }

    pub fn members(&self) -> &[(DigestBytes, Member)] {
        &self.members
    }

    /// Can an approval set within the proof capacity reach this threshold?
    /// The coordinator must separately confirm key availability.
    pub fn meets_policy(&self, policy: Policy) -> bool {
        if self.members.is_empty() {
            return false;
        }
        if policy.mode() == Mode::Unweighted {
            return self.members.len() >= policy.threshold() as usize
                && self.members.iter().all(|(_, member)| member.weight == 1);
        }
        let mut weights: Vec<_> = self.members.iter().map(|(_, m)| m.weight).collect();
        weights.sort_unstable_by(|a, b| b.cmp(a));
        weights
            .into_iter()
            .take(usize::from(policy.capacity()))
            .map(u64::from)
            .sum::<u64>()
            >= u64::from(policy.threshold())
    }

    pub fn path(&self, id: &DigestBytes) -> Option<MembershipPath> {
        let index = self.members.binary_search_by_key(id, |&(id, _)| id).ok()?;
        let leaf = ROSTER_SIZE + index;
        Some(MembershipPath {
            index: index as u8,
            siblings: core::array::from_fn(|i| self.tree[(leaf >> i) ^ 1]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_reachability_respects_mode_and_capacity() {
        let roster = |weights: &[u32]| {
            let members: Vec<_> = weights
                .iter()
                .enumerate()
                .map(|(i, &weight)| Member {
                    public_key: [i as u8; 32],
                    weight,
                })
                .collect();
            Roster::new(&members).unwrap()
        };
        let count = |n| Policy::new(Mode::Unweighted, 16, n, 2).unwrap();
        let weight = |n| Policy::new(Mode::Weighted, 16, n, 2).unwrap();
        assert!(!roster(&[]).meets_policy(count(1)));
        assert!(roster(&[1, 1]).meets_policy(count(2)));
        assert!(!roster(&[1, 1]).meets_policy(count(3)));
        assert!(!roster(&[1, 2]).meets_policy(count(1)));
        assert!(roster(&[u32::MAX, 1]).meets_policy(weight(u32::MAX)));
        let mut weights = [1; 17];
        weights[16] = 4;
        let weighted = roster(&weights);
        assert!(weighted.meets_policy(weight(19)));
        assert!(!weighted.meets_policy(weight(20)));
    }

    #[test]
    fn rejects_zero_id() {
        let member = Member {
            public_key: [1; 32],
            weight: 1,
        };
        assert!(matches!(
            Roster::with_ids(core::iter::once(([0; 48], member))),
            Err(RosterError::ZeroId)
        ));
    }
}
