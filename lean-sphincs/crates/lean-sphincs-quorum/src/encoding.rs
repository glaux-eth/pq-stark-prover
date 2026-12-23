//! Canonical wire encodings, scheme identifiers, and ERC-8569 policy words for
//! `leanSPHINCS-160` (`SCHEME_ID = 0x02`).

use lean_sphincs_core::{MSG_LEN, N, PK_LEN, SIG_LEN};
use pq_field::Fp;
use pq_hash::keccak256;

/// `SLH-DSA-SHA2-128s` scheme identifier (32-byte public keys).
pub const SCHEME_ID_SLH_DSA: u8 = 0x01;
/// `leanSPHINCS-160` scheme identifier (40-byte public keys).
pub const SCHEME_ID_LEAN_SPHINCS: u8 = lean_sphincs_core::SCHEME_ID_LEAN_SPHINCS;

/// 40-byte `leanSPHINCS-160` public key (`20 B pk.seed || 20 B pk.root`).
pub const LEAN_PK_LEN: usize = PK_LEN;
/// 40-byte `leanSPHINCS-160` message.
pub const LEAN_MSG_LEN: usize = MSG_LEN;
/// 6,772-byte `leanSPHINCS-160` signature.
pub const LEAN_SIG_LEN: usize = SIG_LEN;
/// 32-byte `SLH-DSA-SHA2-128s` public key length (rejected by `SCHEME_ID = 0x02`).
pub const SLH_PK_LEN: usize = 32;

/// Fixed 128-leaf roster Merkle depth.
pub const TREE_DEPTH: usize = 7;
/// Maximum enrolled roster size (`2^TREE_DEPTH`).
pub const ROSTER_SIZE: usize = 1 << TREE_DEPTH;
/// Version byte for canonical 32-byte quorum policies.
pub const POLICY_VERSION: u8 = 1;

/// Canonical 8-byte signing prefix shared with `DirectLeanSphincsQuorumErc8569Verifier`.
pub const SIGNING_PREFIX: [u8; 8] = *b"CALSHR01";

/// Domain string for the `leanSPHINCS-160` Zero-DKG STARK quorum program ID.
pub const PROGRAM_ID_DOMAIN: &[u8] = b"glaux.quorum.stark.leansphincs.v1";

pub type Word32 = [u8; 32];
pub type DigestBytes = [u8; 48];
pub type Hash = [Fp; 6];

/// Program identifier (`keccak256(PROGRAM_ID_DOMAIN)`).
pub fn program_id() -> Word32 {
    keccak256(PROGRAM_ID_DOMAIN)
}

/// Errors returned when validating raw public key bytes or scheme identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyEncodingError {
    /// Expected `SCHEME_ID_LEAN_SPHINCS` (`0x02`), received another scheme.
    UnsupportedScheme(u8),
    /// Public key byte length did not equal 40 bytes.
    InvalidLength { expected: usize, actual: usize },
}

/// Validated 40-byte `leanSPHINCS-160` public key (`pk.seed || pk.root`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey40(pub [u8; LEAN_PK_LEN]);

impl PublicKey40 {
    /// Parse a 40-byte public key slice, rejecting 32-byte SLH-DSA keys and
    /// any other non-40-byte input.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeyEncodingError> {
        let actual = bytes.len();
        let arr: [u8; LEAN_PK_LEN] =
            bytes
                .try_into()
                .map_err(|_| KeyEncodingError::InvalidLength {
                    expected: LEAN_PK_LEN,
                    actual,
                })?;
        Ok(Self(arr))
    }

    /// Parse a public key slice while explicitly verifying `scheme_id == 0x02`.
    pub fn from_scheme_and_slice(scheme_id: u8, bytes: &[u8]) -> Result<Self, KeyEncodingError> {
        if scheme_id != SCHEME_ID_LEAN_SPHINCS {
            return Err(KeyEncodingError::UnsupportedScheme(scheme_id));
        }
        Self::from_slice(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; LEAN_PK_LEN] {
        &self.0
    }

    /// First 20 bytes: `pk.seed`.
    pub fn seed(&self) -> &[u8; N] {
        self.0[..N].try_into().unwrap()
    }

    /// Last 20 bytes: `pk.root`.
    pub fn root(&self) -> &[u8; N] {
        self.0[N..].try_into().unwrap()
    }
}

/// Pack a 40-byte array into seven canonical Goldilocks limbs (six big-endian
/// 48-bit limbs and one big-endian 32-bit limb), matching
/// `lean_sphincs_air::public_words`.
pub fn w40(bytes: &[u8; LEAN_PK_LEN]) -> [Fp; 7] {
    let mut out = [Fp::ZERO; 7];
    for (word, part) in out.iter_mut().zip(bytes.chunks(6)) {
        let limb = part.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        *word = Fp::from_canonical_checked(limb).unwrap();
    }
    out
}

/// Pack a 32-byte array into six canonical Goldilocks limbs (five big-endian
/// 48-bit limbs and one big-endian 16-bit limb), matching `quorum-air`.
pub fn w32(bytes: &Word32) -> [Fp; 6] {
    let mut out = [Fp::ZERO; 6];
    for (word, part) in out.iter_mut().zip(bytes.chunks(6)) {
        let limb = part.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        *word = Fp::from_canonical_checked(limb).unwrap();
    }
    out
}

/// Serialize a six-limb Poseidon2-W12 digest as 48 canonical big-endian bytes.
pub fn encode_hash(hash: Hash) -> DigestBytes {
    core::array::from_fn(|i| hash[i / 8].to_be_bytes()[i % 8])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoncanonicalHash;

/// Deserialize 48 big-endian bytes into six canonical Goldilocks limbs,
/// rejecting any limb `>= P`.
pub fn decode_hash(bytes: &DigestBytes) -> Result<Hash, NoncanonicalHash> {
    let mut hash = [Fp::ZERO; 6];
    for (word, limb) in hash.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = Fp::from_be_bytes_checked(*limb).ok_or(NoncanonicalHash)?;
    }
    Ok(hash)
}

/// Construct a 40-byte `leanSPHINCS-160` message from an 8-byte prefix and
/// 32-byte action digest.
pub fn signing_message(prefix: &[u8; 8], action_digest: &Word32) -> [u8; LEAN_MSG_LEN] {
    let mut msg = [0u8; LEAN_MSG_LEN];
    msg[..8].copy_from_slice(prefix);
    msg[8..].copy_from_slice(action_digest);
    msg
}

/// Construct the canonical ERC-8569 `leanSPHINCS-160` message
/// `"CALSHR01" || action_digest`.
pub fn calshr01_message(action_digest: &Word32) -> [u8; LEAN_MSG_LEN] {
    signing_message(&SIGNING_PREFIX, action_digest)
}

/// Quorum threshold accounting mode in a version-1 policy word.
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

/// Canonical 32-byte version-1 quorum policy matching `quorum/PROFILE.md`.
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

    pub fn from_bytes(bytes: &Word32) -> Result<Self, PolicyError> {
        if bytes[0] != POLICY_VERSION {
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

    pub fn to_bytes(self) -> Word32 {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&[
            POLICY_VERSION,
            self.mode as u8,
            TREE_DEPTH as u8,
            self.capacity,
        ]);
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

    pub const fn groups(self) -> usize {
        (self.capacity as usize) / 4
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
