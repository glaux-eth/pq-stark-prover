//! Canonical wire encodings for the quorum statement and policy.
use pq_field::Fp;

pub type Word = [u8; 32];
pub type DigestBytes = [u8; 48];
pub type Hash = [Fp; 6];

/// The same five big-endian 48-bit limbs and one 16-bit limb used by L0.
pub fn w32(bytes: &Word) -> [Fp; 6] {
    slh_air::slh_public_words(bytes, &[0; 32])[..6]
        .try_into()
        .unwrap()
}

pub fn encode_hash(hash: Hash) -> DigestBytes {
    core::array::from_fn(|i| hash[i / 8].to_be_bytes()[i % 8])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoncanonicalHash;

pub fn decode_hash(bytes: &DigestBytes) -> Result<Hash, NoncanonicalHash> {
    let mut hash = [Fp::ZERO; 6];
    for (word, limb) in hash.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = Fp::from_be_bytes_checked(*limb).ok_or(NoncanonicalHash)?;
    }
    Ok(hash)
}

pub const VERSION: u8 = 1;
pub const TREE_DEPTH: usize = 7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Mode {
    Unweighted = 0,
    Weighted = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    Version,
    Mode,
    Depth,
    Capacity,
    Threshold,
    Epoch,
    Reserved,
}

/// The version-one policy occupies 32 bytes. Only the threshold is a uint32.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    mode: Mode,
    capacity: u8,
    threshold: u32,
    epoch: u64,
}

impl Policy {
    pub fn new(mode: Mode, capacity: u8, threshold: u32, epoch: u64) -> Result<Self, PolicyError> {
        if !matches!(capacity, 16 | 64 | 128) {
            return Err(PolicyError::Capacity);
        }
        if threshold == 0 || (mode == Mode::Unweighted && threshold > u32::from(capacity)) {
            return Err(PolicyError::Threshold);
        }
        if epoch == 0 {
            return Err(PolicyError::Epoch);
        }
        Ok(Self {
            mode,
            capacity,
            threshold,
            epoch,
        })
    }

    pub fn from_bytes(bytes: &Word) -> Result<Self, PolicyError> {
        if bytes[0] != VERSION {
            return Err(PolicyError::Version);
        }
        let mode = match bytes[1] {
            0 => Mode::Unweighted,
            1 => Mode::Weighted,
            _ => return Err(PolicyError::Mode),
        };
        if bytes[2] != TREE_DEPTH as u8 {
            return Err(PolicyError::Depth);
        }
        if bytes[4..8] != [0; 4] {
            return Err(PolicyError::Threshold);
        }
        if bytes[20..] != [0; 12] {
            return Err(PolicyError::Reserved);
        }
        Self::new(
            mode,
            bytes[3],
            u32::from_be_bytes(bytes[8..12].try_into().unwrap()),
            u64::from_be_bytes(bytes[12..20].try_into().unwrap()),
        )
    }

    pub fn to_bytes(self) -> Word {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&[VERSION, self.mode as u8, TREE_DEPTH as u8, self.capacity]);
        bytes[8..12].copy_from_slice(&self.threshold.to_be_bytes());
        bytes[12..20].copy_from_slice(&self.epoch.to_be_bytes());
        bytes
    }

    pub const fn mode(self) -> Mode {
        self.mode
    }
    pub const fn capacity(self) -> u8 {
        self.capacity
    }
    pub const fn threshold(self) -> u32 {
        self.threshold
    }
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    pub fn accepts_weight(self, weight: u32) -> bool {
        weight != 0 && (self.mode == Mode::Weighted || weight == 1)
    }
}
