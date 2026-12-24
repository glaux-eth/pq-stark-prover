//! Canonical wire encodings, non-colliding post-quantum scheme identifiers,
//! ERC-8569 action digest derivation, and version-1 quorum policy words for
//! FIPS 204 `ML-DSA-65` (`SCHEME_ID = 0x04`).

use ml_dsa_65::{PK_LEN, SIG_LEN};
use pq_field::Fp;
use pq_hash::keccak256;

/// `SLH-DSA-SHA2-128s` scheme identifier (`32 B` public keys).
pub const SCHEME_ID_SLH_DSA: u8 = 0x01;
/// `leanSPHINCS-160` scheme identifier (`40 B` public keys).
pub const SCHEME_ID_LEAN_SPHINCS: u8 = 0x02;
/// `Falcon-512` scheme identifier (`897 B` public keys).
pub const SCHEME_ID_FALCON_512: u8 = 0x03;
/// FIPS 204 `ML-DSA-65` scheme identifier (`1,952 B` public keys).
pub const SCHEME_ID_ML_DSA_65: u8 = 0x04;
/// Experimental `Calendar-SHRINCS` scheme identifier (`40 B` master commitment).
pub const SCHEME_ID_CALENDAR_SHRINCS: u8 = 0x05;
/// `leanXMSS` scheme identifier.
pub const SCHEME_ID_LEAN_XMSS: u8 = 0x06;

/// All assigned scheme identifiers in canonical order.
pub const ALL_SCHEME_IDS: [u8; 6] = [
    SCHEME_ID_SLH_DSA,
    SCHEME_ID_LEAN_SPHINCS,
    SCHEME_ID_FALCON_512,
    SCHEME_ID_ML_DSA_65,
    SCHEME_ID_CALENDAR_SHRINCS,
    SCHEME_ID_LEAN_XMSS,
];

const _: () = {
    let mut i = 0;
    while i < ALL_SCHEME_IDS.len() {
        let mut j = i + 1;
        while j < ALL_SCHEME_IDS.len() {
            assert!(ALL_SCHEME_IDS[i] != ALL_SCHEME_IDS[j]);
            j += 1;
        }
        i += 1;
    }
    assert!(SCHEME_ID_ML_DSA_65 == 0x04);
};

/// Pure FIPS 204 `ML-DSA-65` mode byte (`0x00`, empty context).
pub const MLDSA_PURE_MODE: u8 = 0x00;

/// 1,952-byte FIPS 204 `ML-DSA-65` public key (`32 B rho || 1,920 B t1`).
pub const MLDSA_PK_LEN: usize = PK_LEN;
/// 3,309-byte FIPS 204 `ML-DSA-65` signature (`48 B c_tilde || 3,200 B z || 61 B hints`).
pub const MLDSA_SIG_LEN: usize = SIG_LEN;
/// 64-byte canonical quorum message signed by each member (`32 B domainHash || 32 B actionHash`).
pub const MLDSA_SIGNING_MSG_LEN: usize = 64;

/// Fixed 128-leaf roster Merkle tree depth.
pub const TREE_DEPTH: usize = 7;
/// Maximum enrolled roster size (`2^TREE_DEPTH`).
pub const ROSTER_SIZE: usize = 1 << TREE_DEPTH;
/// Version byte for canonical 32-byte quorum policy words.
pub const POLICY_VERSION: u8 = 1;

/// Domain string for the `ML-DSA-65` STARK L2 verifier program ID and K384 transcript.
pub const PROGRAM_ID_DOMAIN: &[u8] = b"glaux.mldsa65.stark.l2.v1";
/// Domain string for the ERC-8569 `ML-DSA-65` action digest tag.
pub const ACTION_TAG_DOMAIN: &[u8] = b"glaux.quorum.mldsa65.action.v1";

pub type Word32 = [u8; 32];
pub type DigestBytes = [u8; 48];
pub type Hash = [Fp; 6];

/// Program identifier (`keccak256("glaux.mldsa65.stark.l2.v1")`).
pub fn program_id() -> Word32 {
    keccak256(PROGRAM_ID_DOMAIN)
}

/// Action tag (`keccak256("glaux.quorum.mldsa65.action.v1")`).
pub fn action_tag() -> Word32 {
    keccak256(ACTION_TAG_DOMAIN)
}

/// Compute the ERC-8569 `actionDigest` matching Solidity
/// `keccak256(abi.encode(ACTION_TAG, PROGRAM_ID, rosterRoot, policyWord, domainHash, actionHash))`.
pub fn action_digest_for(
    roster_root: &Word32,
    policy_word: &Word32,
    domain_hash: &Word32,
    action_hash: &Word32,
) -> Word32 {
    let mut preimage = [0u8; 192];
    preimage[..32].copy_from_slice(&action_tag());
    preimage[32..64].copy_from_slice(&program_id());
    preimage[64..96].copy_from_slice(roster_root);
    preimage[96..128].copy_from_slice(policy_word);
    preimage[128..160].copy_from_slice(domain_hash);
    preimage[160..192].copy_from_slice(action_hash);
    keccak256(&preimage)
}

/// Construct the canonical 64-byte FIPS 204 `ML-DSA-65` signing message
/// `domainHash || actionHash` verified in-circuit with empty context (`b""`).
pub fn signing_message(domain_hash: &Word32, action_hash: &Word32) -> [u8; MLDSA_SIGNING_MSG_LEN] {
    let mut out = [0u8; MLDSA_SIGNING_MSG_LEN];
    out[..32].copy_from_slice(domain_hash);
    out[32..].copy_from_slice(action_hash);
    out
}

/// Errors returned when validating raw `ML-DSA-65` public key bytes or scheme IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyEncodingError {
    /// Expected `SCHEME_ID_ML_DSA_65` (`0x04`), received another scheme ID.
    UnsupportedScheme(u8),
    /// Public key byte length did not equal 1,952 bytes.
    InvalidLength { expected: usize, actual: usize },
}

/// Validated 1,952-byte FIPS 204 `ML-DSA-65` public key (`rho || t1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey1952(pub Box<[u8; MLDSA_PK_LEN]>);

impl PublicKey1952 {
    /// Parse a 1,952-byte public key slice, rejecting keys from all other schemes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeyEncodingError> {
        let actual = bytes.len();
        let arr: [u8; MLDSA_PK_LEN] =
            bytes
                .try_into()
                .map_err(|_| KeyEncodingError::InvalidLength {
                    expected: MLDSA_PK_LEN,
                    actual,
                })?;
        Ok(Self(Box::new(arr)))
    }

    /// Parse a public key slice while explicitly verifying `scheme_id == 0x04`.
    pub fn from_scheme_and_slice(scheme_id: u8, bytes: &[u8]) -> Result<Self, KeyEncodingError> {
        if scheme_id != SCHEME_ID_ML_DSA_65 {
            return Err(KeyEncodingError::UnsupportedScheme(scheme_id));
        }
        Self::from_slice(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; MLDSA_PK_LEN] {
        &self.0
    }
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
