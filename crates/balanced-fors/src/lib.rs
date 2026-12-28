//! Stateful leanSPHINCS-160 signing with disjoint, single-writer replicas.
//!
//! Create one [ReplicaSet] per fresh seed. Losing a bitmap or reconstructing
//! the set from the same seed loses the occupancy guarantee.
#![forbid(unsafe_code)]

mod signing;

use std::{collections::VecDeque, ops::Range, sync::Arc};

use lean_sphincs_core::{MSG_LEN, N, PK_LEN, SEED_LEN, SIG_LEN, verify};
use signing::{Key, MAX_HEDGE_LEN, Selection};

pub type Message = [u8; MSG_LEN];
pub type Signature = [u8; SIG_LEN];

const CACHE_SIZE: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Standard,
    Automated,
}

impl Profile {
    fn top_height(self) -> usize {
        match self {
            Self::Standard => 10,
            Self::Automated => 20,
        }
    }

    pub fn slots(self) -> usize {
        1 << (self.top_height() + 10)
    }
}

/// Each active hypertree index selects a FORS key. Store one or two bits per key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cap {
    One = 1,
    Two = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidReplicaCount,
    InvalidReplicaId,
    ReplicaTaken,
    RotationRequired,
    RandomizerExhausted,
    WotsExhausted,
    VerificationFailed,
    InvalidHedgeLength,
}

/// Fixed partition and one-epoch rotation policy for a key.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    profile: Profile,
    cap: Cap,
    replicas: usize,
}

impl Layout {
    pub fn new(profile: Profile, cap: Cap, replicas: usize) -> Result<Self, Error> {
        if !replicas.is_power_of_two() || replicas > 1 << (profile.top_height() - 4) {
            return Err(Error::InvalidReplicaCount);
        }
        Ok(Self {
            profile,
            cap,
            replicas,
        })
    }

    pub fn slots_per_replica(self) -> usize {
        self.profile.slots() / self.replicas
    }

    pub fn range(self, id: usize) -> Result<Range<usize>, Error> {
        if id >= self.replicas {
            return Err(Error::InvalidReplicaId);
        }
        let size = self.slots_per_replica();
        Ok(id * size..(id + 1) * size)
    }

    /// Stop on the first use of the L-th distinct slot.
    pub fn rotation_limit(self) -> usize {
        (9 * self.slots_per_replica() as u64 / 10) as usize
    }

    /// Allocation ceiling across all replicas. Only L - 1 slots per replica
    /// can reach the cap, giving 2L - 1 for cap two.
    pub fn allocation_bound(self) -> usize {
        self.replicas * ((self.rotation_limit() - 1) * self.cap as usize + 1)
    }
}

struct Bitmap {
    data: Vec<u8>,
    cap: Cap,
    used: usize,
}

impl Bitmap {
    fn new(slots: usize, cap: Cap) -> Self {
        Self {
            data: vec![0; (slots * cap as usize).div_ceil(8)],
            cap,
            used: 0,
        }
    }

    fn count(&self, local: usize) -> u8 {
        let bit = local * self.cap as usize;
        (self.data[bit / 8] >> (bit % 8)) & ((1 << self.cap as usize) - 1)
    }

    fn increment(&mut self, local: usize) {
        let old = self.count(local);
        assert!(old < self.cap as u8);
        let bit = local * self.cap as usize;
        self.data[bit / 8] += 1 << (bit % 8);
        self.used += usize::from(old == 0);
    }
}

/// Issues each replica once. Only immutable signing material is shared.
pub struct ReplicaSet {
    layout: Layout,
    key: Arc<Key>,
    taken: Vec<bool>,
}

impl ReplicaSet {
    /// Generate a key from a fresh seed. Automated builds a 2^20-leaf top tree.
    pub fn new(seed: [u8; SEED_LEN], layout: Layout) -> Self {
        Self {
            layout,
            key: Arc::new(Key::generate(seed, layout.profile)),
            taken: vec![false; layout.replicas],
        }
    }

    pub fn public_key(&self) -> [u8; PK_LEN] {
        self.key.public_key()
    }

    /// Dropping a signer does not make its range available again.
    pub fn take(&mut self, id: usize) -> Result<BalancedForsSigner, Error> {
        let range = self.layout.range(id)?;
        if self.taken[id] {
            return Err(Error::ReplicaTaken);
        }
        self.taken[id] = true;
        Ok(BalancedForsSigner {
            key: Arc::clone(&self.key),
            bitmap: Bitmap::new(range.len(), self.layout.cap),
            range,
            limit: self.layout.rotation_limit(),
            cache: VecDeque::new(),
        })
    }
}

/// Signer metadata. Only the randomizer is part of the wire signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Allocation {
    pub randomizer: [u8; N],
    pub index: usize,
    /// One-based search length, or zero on an exact-message cache hit.
    pub attempts: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signed {
    pub signature: Signature,
    pub allocation: Allocation,
}

/// One writer per shard. Move different signers to separate worker threads.
pub struct BalancedForsSigner {
    key: Arc<Key>,
    bitmap: Bitmap,
    range: Range<usize>,
    limit: usize,
    cache: VecDeque<(Message, Box<Signed>)>,
}

impl BalancedForsSigner {
    pub fn occupied_slots(&self) -> usize {
        self.bitmap.used
    }

    /// Packed local counters, least significant bits first.
    pub fn bitmap(&self) -> &[u8] {
        &self.bitmap.data
    }

    fn select(&self, message: &Message, hedge: &[u8]) -> Result<Selection, Error> {
        if self.bitmap.used >= self.limit {
            return Err(Error::RotationRequired);
        }
        self.key.select(message, hedge, |index| {
            self.range.contains(&index)
                && self.bitmap.count(index - self.range.start) < self.bitmap.cap as u8
        })
    }

    /// Consume one allocation without building a signature or touching the LRU.
    /// Calling this repeatedly spends capacity even for identical messages.
    pub fn allocate_slot_only(&mut self, message: &Message) -> Result<Allocation, Error> {
        let allocation = self.select(message, &[])?.allocation;
        self.bitmap.increment(allocation.index - self.range.start);
        Ok(allocation)
    }

    /// Return a cached signature or verify a fresh one before recording its use.
    pub fn sign(&mut self, message: &Message) -> Result<Signed, Error> {
        self.sign_with_hedge(message, &[])
    }

    /// Supply fresh entropy of a fixed length between 1 and 19 bytes, excluding 4.
    /// Exact-message retries return the cached signature after validating the length.
    pub fn sign_hedged(&mut self, message: &Message, hedge: &[u8]) -> Result<Signed, Error> {
        // Four extra bytes would give the PRF the same input length as the digest.
        if !(1..=MAX_HEDGE_LEN).contains(&hedge.len()) || hedge.len() == 4 {
            return Err(Error::InvalidHedgeLength);
        }
        self.sign_with_hedge(message, hedge)
    }

    fn sign_with_hedge(&mut self, message: &Message, hedge: &[u8]) -> Result<Signed, Error> {
        if let Some(i) = self.cache.iter().position(|(m, _)| m == message) {
            let entry = self.cache.remove(i).unwrap();
            let mut hit = (*entry.1).clone();
            hit.allocation.attempts = 0;
            self.cache.push_front(entry);
            return Ok(hit);
        }

        let selection = self.select(message, hedge)?;
        let signature = self.key.build(&selection)?;
        if !verify(&self.key.public_key(), message, &signature) {
            return Err(Error::VerificationFailed);
        }
        let allocation = selection.allocation;
        self.bitmap.increment(allocation.index - self.range.start);
        let signed = Signed {
            signature,
            allocation,
        };
        if self.cache.len() == CACHE_SIZE {
            self.cache.pop_back();
        }
        self.cache.push_front((*message, Box::new(signed.clone())));
        Ok(signed)
    }
}

#[cfg(test)]
mod tests;
