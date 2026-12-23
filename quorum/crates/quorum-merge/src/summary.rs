use super::*;
use pq_hash::poseidon2_w12::Poseidon2W12Sponge;
use quorum_air::{
    DigestBytes, Word,
    encoding::{encode_hash, w32},
    roster,
};

pub(crate) const TAG: u32 = 0x514d_0401;
pub(crate) const BLOCKS: usize = 17;
pub(crate) const WORDS: usize = 6 * BLOCKS;
pub(crate) type Public = [Fp; WORDS];

/// IDs retain all 384 bits. A roster position is never used as a key ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeSummary {
    pub scheme_id: u32,
    pub roster_root: Digest,
    pub action_digest: Word,
    pub policy_word: Word,
    pub min_key_id: DigestBytes,
    pub max_key_id: DigestBytes,
    pub signer_count: u32,
    pub total_weight: u64,
    pub depth: u8,
}

impl MergeSummary {
    fn valid_range(self) -> bool {
        let n = u64::from(self.signer_count);
        self.scheme_id != 0
            && n > 0
            && self.min_key_id > [0; 48]
            && self.min_key_id <= self.max_key_id
            && (n == 1) == (self.min_key_id == self.max_key_id)
            && (n..=n * u64::from(u32::MAX)).contains(&self.total_weight)
    }

    /// Associative on nonempty ordered ranges at one level. Increment height
    /// only once, when sealing the four-way node.
    pub fn append(self, rhs: Self) -> Result<Self> {
        if self.valid_range()
            && rhs.valid_range()
            && self.max_key_id < rhs.min_key_id
            && self.scheme_id == rhs.scheme_id
            && self.depth == rhs.depth
            && self.roster_root == rhs.roster_root
            && self.action_digest == rhs.action_digest
            && self.policy_word == rhs.policy_word
        {
            let count = self
                .signer_count
                .checked_add(rhs.signer_count)
                .ok_or(Error::Witness)?;
            let weight = self
                .total_weight
                .checked_add(rhs.total_weight)
                .ok_or(Error::Witness)?;
            if weight <= u64::from(count) * u64::from(u32::MAX) {
                return Ok(Self {
                    max_key_id: rhs.max_key_id,
                    signer_count: count,
                    total_weight: weight,
                    ..self
                });
            }
        }
        Err(Error::Witness)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeNode {
    pub summary: MergeSummary,
    pub chain: Digest,
}
impl MergeNode {
    /// The caller authenticates the signature, key and weight before this boundary.
    pub fn signer(
        scheme_id: u32,
        roster_root: Digest,
        action_digest: Word,
        policy_word: Word,
        id: Digest,
        weight: u32,
    ) -> Result<Self> {
        if weight == 0 || id == [Fp::ZERO; 6] || scheme_id == 0 {
            return Err(Error::Witness);
        }
        let id = encode_hash(id);
        Ok(Self {
            summary: MergeSummary {
                scheme_id,
                roster_root,
                action_digest,
                policy_word,
                min_key_id: id,
                max_key_id: id,
                signer_count: 1,
                total_weight: weight.into(),
                depth: 0,
            },
            chain: [Fp::ZERO; 6],
        })
    }
    /// Fill two trailing slots with canonical padding for odd roster depths.
    pub fn pair([a, b]: [Self; 2]) -> [Self; 4] {
        let mut pad = a;
        pad.summary.min_key_id = [0; 48];
        pad.summary.max_key_id = [0; 48];
        pad.summary.signer_count = 0;
        pad.summary.total_weight = 0;
        pad.chain = [Fp::ZERO; 6];
        [a, b, pad, pad]
    }
    pub fn merge(children: [Self; 4]) -> Result<Self> {
        let mut summary = children[0].summary;
        let used = if summary.depth == 0 && children == Self::pair([children[0], children[1]]) {
            2
        } else {
            4
        };
        for child in &children[1..used] {
            summary = summary.append(child.summary)?;
        }
        summary.depth = summary.depth.checked_add(1).ok_or(Error::Witness)?;
        let mut chain = [Fp::ZERO; 6];
        for child in children {
            let mut s = Poseidon2W12Sponge::new(TAG);
            s.absorb(&chain);
            s.absorb(&child.public()?);
            chain = s.finish();
        }
        Ok(Self { summary, chain })
    }
    /// Six-word blocks in sponge order. Little-endian limb order allows
    /// a single borrow bit to flow from one comparison row to the next.
    pub fn public(&self) -> Result<Public> {
        let s = &self.summary;
        let mut p = [Fp::ZERO; WORDS];
        p[..6].copy_from_slice(&s.roster_root);
        p[6..12].copy_from_slice(&w32(&s.action_digest));
        p[12..18].copy_from_slice(&w32(&s.policy_word));
        p[18] = Fp::from(s.scheme_id);
        p[19] = Fp::from(s.signer_count);
        p[20] = Fp::from_canonical_checked(s.total_weight).ok_or(Error::Witness)?;
        p[21] = Fp::from(u32::from(s.depth));
        for (i, key) in [s.min_key_id, s.max_key_id].into_iter().enumerate() {
            for (j, chunk) in key.as_chunks::<4>().0.iter().rev().enumerate() {
                p[24 + j * 6 + i] = Fp::from(u32::from_be_bytes(*chunk));
            }
        }
        p[96..].copy_from_slice(&self.chain);
        Ok(p)
    }
}

/// Native extension of the existing binary roster path with the same hash tags.
pub struct MembershipPath<const TREE_DEPTH: usize> {
    pub index: u32,
    pub siblings: [Digest; TREE_DEPTH],
}
impl<const TREE_DEPTH: usize> MembershipPath<TREE_DEPTH> {
    pub fn verify(&self, root: Digest, id: Digest, weight: u32) -> bool {
        if !(7..=32).contains(&TREE_DEPTH)
            || u64::from(self.index) >= 1u64 << TREE_DEPTH
            || id == [Fp::ZERO; 6]
            || weight == 0
        {
            return false;
        }
        self.siblings
            .iter()
            .enumerate()
            .fold(roster::occupied_leaf(id, weight), |h, (i, &s)| {
                if (self.index >> i) & 1 == 0 {
                    roster::node(h, s)
                } else {
                    roster::node(s, h)
                }
            })
            == root
    }
}
