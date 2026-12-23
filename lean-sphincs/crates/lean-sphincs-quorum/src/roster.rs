//! Deterministic Poseidon2-W12 sorted roster tree for 40-byte `leanSPHINCS-160`
//! public keys (`SCHEME_ID = 0x02`).
//!
//! Every sponge invocation places a dedicated `0x514c020*` domain tag in the
//! capacity, separating it from the `SLH-DSA-SHA2-128s` (`SCHEME_ID = 0x01`,
//! `0x514b020*`) 32-byte roster tree in `quorum-air`. Key IDs and leaves also
//! absorb `SCHEME_ID_LEAN_SPHINCS` (`0x02`). Internal nodes rely on the tag.

use alloc::vec::Vec;
use pq_field::Fp;
use pq_hash::{keccak256, poseidon2_w12::Poseidon2W12Sponge};

use crate::encoding::{
    DigestBytes, Hash, KeyEncodingError, LEAN_PK_LEN, Mode, Policy, PublicKey40, ROSTER_SIZE,
    SCHEME_ID_LEAN_SPHINCS, SLH_PK_LEN, TREE_DEPTH, Word32, decode_hash, encode_hash, w32, w40,
};

/// Poseidon2-W12 domain tag for `SCHEME_ID = 0x02` 40-byte key IDs (`"QL" || 0x02 || 0x01`).
pub const LEAN_KEY_ID_TAG: u32 = 0x514c_0201;
/// Poseidon2-W12 domain tag for `SCHEME_ID = 0x02` occupied roster leaves.
pub const LEAN_OCCUPIED_LEAF_TAG: u32 = 0x514c_0202;
/// Poseidon2-W12 domain tag for `SCHEME_ID = 0x02` internal roster nodes.
pub const LEAN_NODE_TAG: u32 = 0x514c_0203;
/// Poseidon2-W12 domain tag for `SCHEME_ID = 0x02` empty roster leaves.
pub const LEAN_EMPTY_LEAF_TAG: u32 = 0x514c_0204;

/// `SLH-DSA` (`SCHEME_ID = 0x01`) domain tags from `quorum/PROFILE.md`, exposed
/// strictly as reference constants to verify cross-scheme non-collision.
pub const SLH_KEY_ID_TAG: u32 = 0x514b_0201;
pub const SLH_OCCUPIED_LEAF_TAG: u32 = 0x514b_0202;
pub const SLH_NODE_TAG: u32 = 0x514b_0203;
pub const SLH_EMPTY_LEAF_TAG: u32 = 0x514b_0204;

/// Reserved public dummy 40-byte key excluded from every valid roster so
/// inactive padding slots can never be counted as enrolled signers.
pub const DUMMY_PK_40: [u8; LEAN_PK_LEN] = *b"GLAUX_QUORUM_LEANSPHINCS_DUMMY_PK_V1_000";

fn hash(tag: u32, words: &[Fp]) -> Hash {
    let mut sponge = Poseidon2W12Sponge::new(tag);
    sponge.absorb(words);
    sponge.finish()
}

/// Compute the canonical `SCHEME_ID = 0x02` six-limb Poseidon2-W12 key ID for a
/// 40-byte `leanSPHINCS-160` public key.
///
/// Absorbs `[Fp::from(0x02), w40(pk)[0..7]]` (8 limbs) under `LEAN_KEY_ID_TAG`.
pub fn key_id(public_key: &[u8; LEAN_PK_LEN]) -> Hash {
    let pk_words = w40(public_key);
    let mut input = [Fp::ZERO; 8];
    input[0] = Fp::from(u32::from(SCHEME_ID_LEAN_SPHINCS));
    input[1..].copy_from_slice(&pk_words);
    hash(LEAN_KEY_ID_TAG, &input)
}

/// Checked entry point rejecting any scheme other than `0x02` and any key
/// length other than 40 bytes (including 32-byte SLH-DSA keys).
pub fn key_id_checked(scheme_id: u8, public_key: &[u8]) -> Result<Hash, KeyEncodingError> {
    let pk = PublicKey40::from_scheme_and_slice(scheme_id, public_key)?;
    Ok(key_id(pk.as_bytes()))
}

/// Key ID of the reserved public dummy padding key.
pub fn dummy_key_id() -> Hash {
    key_id(&DUMMY_PK_40)
}

/// Occupied leaf digest for a `SCHEME_ID = 0x02` member `(key_id, weight)`.
///
/// Absorbs `[Fp::from(0x02), id[0..6], Fp::from(weight)]` under
/// `LEAN_OCCUPIED_LEAF_TAG`.
pub fn occupied_leaf(id: Hash, weight: u32) -> Hash {
    hash(
        LEAN_OCCUPIED_LEAF_TAG,
        &[
            Fp::from(u32::from(SCHEME_ID_LEAN_SPHINCS)),
            id[0],
            id[1],
            id[2],
            id[3],
            id[4],
            id[5],
            Fp::from(weight),
        ],
    )
}

/// Internal Merkle node for the `SCHEME_ID = 0x02` roster tree.
pub fn node(left: Hash, right: Hash) -> Hash {
    hash(LEAN_NODE_TAG, [left, right].as_flattened())
}

/// Empty leaf digest for unused slots in the `SCHEME_ID = 0x02` roster tree.
pub fn empty_leaf() -> Hash {
    hash(
        LEAN_EMPTY_LEAF_TAG,
        &[Fp::from(u32::from(SCHEME_ID_LEAN_SPHINCS))],
    )
}

/// Reference `SCHEME_ID = 0x01` (`SLH-DSA`) key ID computation from `quorum-air`
/// for explicit cross-scheme domain-separation verification.
pub fn slh_dsa_key_id_v1(public_key_32b: &[u8; SLH_PK_LEN]) -> Hash {
    hash(SLH_KEY_ID_TAG, &w32(public_key_32b))
}

/// Reference `SCHEME_ID = 0x01` (`SLH-DSA`) occupied leaf computation.
pub fn slh_dsa_occupied_leaf_v1(id: Hash, weight: u32) -> Hash {
    hash(
        SLH_OCCUPIED_LEAF_TAG,
        &[id[0], id[1], id[2], id[3], id[4], id[5], Fp::from(weight)],
    )
}

/// Reference `SCHEME_ID = 0x01` (`SLH-DSA`) internal node computation.
pub fn slh_dsa_node_v1(left: Hash, right: Hash) -> Hash {
    hash(SLH_NODE_TAG, [left, right].as_flattened())
}

/// Reference `SCHEME_ID = 0x01` (`SLH-DSA`) empty leaf computation.
pub fn slh_dsa_empty_leaf_v1() -> Hash {
    hash(SLH_EMPTY_LEAF_TAG, &[])
}

/// An enrolled `leanSPHINCS-160` quorum member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeanMember {
    pub public_key: [u8; LEAN_PK_LEN],
    pub weight: u32,
}

/// Depth-7 leaf-to-root Poseidon2-W12 membership proof inside a `LeanRoster`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MembershipPath {
    pub index: u8,
    pub siblings: [Hash; TREE_DEPTH],
}

impl MembershipPath {
    /// Authenticate `(id, weight)` at `self.index` against `root`.
    /// Rejects out-of-range indices (`>= 128`), zero IDs, and zero weights.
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

/// Fixed-depth 128-leaf sorted Poseidon2-W12 roster for `SCHEME_ID = 0x02`.
#[derive(Clone, Debug)]
pub struct LeanRoster {
    members: Vec<(DigestBytes, LeanMember)>,
    tree: [Hash; 2 * ROSTER_SIZE],
}

impl LeanRoster {
    /// Build a canonical sorted roster from `leanSPHINCS-160` 40-byte keys.
    ///
    /// Occupied leaves are sorted by unsigned big-endian `key_id`, validated
    /// for uniqueness, nonzero weight, nonzero ID, and non-dummy key, then
    /// right-padded with `empty_leaf()`.
    pub fn new(members: &[LeanMember]) -> Result<Self, RosterError> {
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

    fn with_ids(ids: impl Iterator<Item = (DigestBytes, LeanMember)>) -> Result<Self, RosterError> {
        let mut members: Vec<_> = ids.collect();
        members.sort_unstable_by_key(|&(id, _)| id);
        let dummy_id = encode_hash(dummy_key_id());
        let mut tree = [[Fp::ZERO; 6]; 2 * ROSTER_SIZE];
        tree[ROSTER_SIZE..].fill(empty_leaf());
        for (index, &(id, member)) in members.iter().enumerate() {
            if id == dummy_id {
                return Err(RosterError::DummyKeyEnrolled);
            }
            if id == [0u8; 48] {
                return Err(RosterError::ZeroId);
            }
            if index != 0 && id == members[index - 1].0 {
                return Err(RosterError::DuplicateId);
            }
            if member.weight == 0 {
                return Err(RosterError::ZeroWeight);
            }
            let decoded = decode_hash(&id).expect("computed key ID is canonical");
            tree[ROSTER_SIZE + index] = occupied_leaf(decoded, member.weight);
        }
        for i in (1..ROSTER_SIZE).rev() {
            tree[i] = node(tree[2 * i], tree[2 * i + 1]);
        }
        Ok(Self { members, tree })
    }

    pub fn root(&self) -> Hash {
        self.tree[1]
    }

    pub fn root_bytes(&self) -> DigestBytes {
        encode_hash(self.root())
    }

    /// 32-byte ERC-8569 commitment (`keccak256(root_bytes)`) compatible with
    /// `ZeroDkgQuorumVerifierAdapter`.
    pub fn erc8569_root_commitment(&self) -> Word32 {
        keccak256(&self.root_bytes())
    }

    pub fn members(&self) -> &[(DigestBytes, LeanMember)] {
        &self.members
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    pub fn member_at(&self, index: u8) -> Option<(DigestBytes, LeanMember)> {
        self.members.get(usize::from(index)).copied()
    }

    /// Check whether an approval set within `policy.capacity()` can reach the
    /// policy threshold.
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

    pub fn path_for_pk(&self, public_key: &[u8; LEAN_PK_LEN]) -> Option<MembershipPath> {
        let id = encode_hash(key_id(public_key));
        self.path(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_id_in_internal_builder() {
        let member = LeanMember {
            public_key: [1u8; LEAN_PK_LEN],
            weight: 1,
        };
        assert_eq!(
            LeanRoster::with_ids(core::iter::once(([0u8; 48], member))).unwrap_err(),
            RosterError::ZeroId
        );
    }
}
