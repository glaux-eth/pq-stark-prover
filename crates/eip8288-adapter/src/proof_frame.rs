//! Proof and stripped-proof frames from EIP-8288 PR #13057.
use crate::Error;

pub const PROOF: u8 = 3;
pub const STRIPPED_FLAG: u8 = 0x40;
pub const FRAME_TX_TYPE: u8 = 6;
pub const LEANSPHINCS_SCHEME: u8 = 0x10;
pub const LEANSTARK_SCHEME: u8 = 0x11;
pub const LEANSPHINCS_VERIFIER: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0xa3,
];
pub const SECP256K1_VERIFIER: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0xa1,
];
pub const LEANSPHINCS_CLAIM_BYTES: usize = 82;
pub const LEANSPHINCS_PROOF_BYTES: u32 = 6_772;
pub const STRIPPED_DATA_BYTES: usize = LEANSPHINCS_CLAIM_BYTES + 4;
pub const LEANSPHINCS_VERIFIER_CALL_GAS: u64 = 23_600;
pub const LEANVM_AGGREGATION_VERSION: u8 = 18;
pub const MAX_DEPENDENCY_PROOF_BYTES: usize = 1_048_576;
pub const AGGREGATION_INTERVAL_MS: u64 = 1_000;
pub const FLOOR_GAS_PER_BYTE: u64 = 64;
pub const PROOF_FLOOR_GAS_PER_BYTE: u64 = 48;
pub const MAX_VERIFY_GAS: u64 = 100_000;
pub const DEPENDENCY_BYTES: usize = 112;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Context {
    Standalone,
    Block,
    MempoolAggregate,
}

/// Decoded EIP-8141 fields. The value is represented in little-endian order
/// for use by SSZ. An RLP caller converts its integer on input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    pub mode: u8,
    pub flags: u8,
    pub target: [u8; 20],
    pub execution_gas: u64,
    pub state_gas: u64,
    pub value_le: [u8; 32],
    pub data: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Validate proof-frame encoding. Other frame modes return None if they
    /// carry no stripped flag. Their EIP-8141 rules belong to the caller.
    pub fn proof(self, context: Context) -> Result<Option<Pr13057ProofFrame<'a>>, Error> {
        if self.mode == PROOF {
            return Pr13057ProofFrame::decode(self, context).map(Some);
        }
        if self.flags & STRIPPED_FLAG != 0 {
            return Err(Error::Flags);
        }
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Claim<'a> {
    bytes: &'a [u8],
    key_end: usize,
}

impl<'a> Claim<'a> {
    pub fn split(data: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let [key_len, msg_len, ..] = *data else {
            return Err(Error::Length);
        };
        if !(32..=64).contains(&key_len) || !(32..=64).contains(&msg_len) {
            return Err(Error::Length);
        }
        let key_end = 2 + usize::from(key_len);
        let end = key_end + usize::from(msg_len);
        let (bytes, remainder) = data.split_at_checked(end).ok_or(Error::Length)?;
        let claim = Self { bytes, key_end };
        if claim.key().iter().all(|&byte| byte == 0) {
            return Err(Error::ZeroKey);
        }
        Ok((claim, remainder))
    }

    pub fn encoded(self) -> &'a [u8] {
        self.bytes
    }

    pub fn key(self) -> &'a [u8] {
        &self.bytes[2..self.key_end]
    }

    pub fn message(self) -> &'a [u8] {
        &self.bytes[self.key_end..]
    }

    pub fn resolved_message<'b>(self, signature_hash: &'b [u8; 40]) -> &'b [u8]
    where
        'a: 'b,
    {
        let message = self.message();
        if matches!(message.len(), 32 | 40) && message.iter().all(|&byte| byte == 0) {
            &signature_hash[..message.len()]
        } else {
            message
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pr13057ProofFrame<'a> {
    frame: Frame<'a>,
    claim: Claim<'a>,
    proof_length: u32,
    /// The empty entry for stripped proofs is also their trie contribution.
    trie_proof: &'a [u8],
}

impl<'a> Pr13057ProofFrame<'a> {
    pub fn decode(frame: Frame<'a>, context: Context) -> Result<Self, Error> {
        if frame.mode != PROOF {
            return Err(Error::Mode);
        }
        if !matches!(frame.flags, 0 | STRIPPED_FLAG) {
            return Err(Error::Flags);
        }
        let stripped = frame.flags == STRIPPED_FLAG;
        if stripped && context == Context::Standalone {
            return Err(Error::StrippedContext);
        }
        if frame.value_le != [0; 32] {
            return Err(Error::Value);
        }
        if frame.state_gas != 0 {
            return Err(Error::Gas);
        }
        let (claim, remainder) = Claim::split(frame.data)?;
        let (proof_length, trie_proof) = if stripped {
            let length = remainder.try_into().map_err(|_| Error::Length)?;
            (u32::from_be_bytes(length), &[][..])
        } else {
            let length = u32::try_from(remainder.len()).map_err(|_| Error::Overflow)?;
            (length, remainder)
        };
        let decoded = Self {
            frame,
            claim,
            proof_length,
            trie_proof,
        };
        if stripped && !decoded.is_aggregatable() {
            return Err(Error::NotAggregatable);
        }
        Ok(decoded)
    }

    pub fn claim(self) -> Claim<'a> {
        self.claim
    }

    pub fn proof_length(self) -> u32 {
        self.proof_length
    }

    pub fn trie_proof(self) -> &'a [u8] {
        self.trie_proof
    }

    pub fn is_stripped(self) -> bool {
        self.frame.flags == STRIPPED_FLAG
    }

    /// Structural eligibility. Inline signatures still require verification.
    pub fn is_aggregatable(self) -> bool {
        self.frame.target == LEANSPHINCS_VERIFIER
            && self.claim.encoded()[..2] == [40, 40]
            && self.proof_length == LEANSPHINCS_PROOF_BYTES
            && self.frame.execution_gas >= LEANSPHINCS_VERIFIER_CALL_GAS
    }

    pub fn dependency(self, signature_hash: &[u8; 40]) -> Option<ProofDependency> {
        self.is_aggregatable().then(|| ProofDependency {
            key: self.claim.key().try_into().unwrap(),
            message: self
                .claim
                .resolved_message(signature_hash)
                .try_into()
                .unwrap(),
        })
    }

    pub fn encode_stripped_data(self) -> Result<[u8; STRIPPED_DATA_BYTES], Error> {
        if !self.is_aggregatable() {
            return Err(Error::NotAggregatable);
        }
        let mut data = [0; STRIPPED_DATA_BYTES];
        data[..LEANSPHINCS_CLAIM_BYTES].copy_from_slice(self.claim.encoded());
        data[LEANSPHINCS_CLAIM_BYTES..].copy_from_slice(&self.proof_length.to_be_bytes());
        Ok(data)
    }

    pub fn complete_data_length(self) -> u64 {
        self.claim.encoded().len() as u64 + u64::from(self.proof_length)
    }

    pub fn execution_flags(self) -> u8 {
        0
    }

    pub fn execution_gas_used(self) -> u64 {
        self.frame.execution_gas
    }

    pub fn data_tokens(self) -> u64 {
        let claim_tokens: u64 = self
            .claim
            .encoded()
            .iter()
            .map(|&byte| if byte == 0 { 1 } else { 4 })
            .sum();
        claim_tokens + 4 * u64::from(self.proof_length)
    }

    pub fn floor_gas(self) -> u64 {
        let proof_rate = if matches!(self.frame.target, LEANSPHINCS_VERIFIER | SECP256K1_VERIFIER) {
            PROOF_FLOOR_GAS_PER_BYTE
        } else {
            FLOOR_GAS_PER_BYTE
        };
        FLOOR_GAS_PER_BYTE * (70 + self.claim.encoded().len() as u64)
            + proof_rate * u64::from(self.proof_length)
    }
}

/// A resolved PR #13057 dependency. Derived ordering follows key then message.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProofDependency {
    key: [u8; 40],
    message: [u8; 40],
}

impl ProofDependency {
    pub fn new(key: [u8; 40], message: [u8; 40]) -> Result<Self, Error> {
        if key == [0; 40] {
            return Err(Error::ZeroKey);
        }
        Ok(Self { key, message })
    }

    pub fn key(self) -> [u8; 40] {
        self.key
    }

    pub fn message(self) -> [u8; 40] {
        self.message
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: &[u8; DEPENDENCY_BYTES] = bytes.try_into().map_err(|_| Error::Length)?;
        if bytes[..31] != [0; 31] {
            return Err(Error::Padding);
        }
        if bytes[31] != LEANSPHINCS_SCHEME {
            return Err(Error::Scheme);
        }
        Self::new(
            bytes[32..72].try_into().unwrap(),
            bytes[72..].try_into().unwrap(),
        )
    }

    pub fn encode(self) -> [u8; DEPENDENCY_BYTES] {
        let mut bytes = [0; DEPENDENCY_BYTES];
        bytes[31] = LEANSPHINCS_SCHEME;
        bytes[32..72].copy_from_slice(&self.key);
        bytes[72..].copy_from_slice(&self.message);
        bytes
    }
}

#[cfg(feature = "alloc")]
pub fn block_deps_hash(dependencies: &[ProofDependency]) -> Result<[u8; 32], Error> {
    if dependencies.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(Error::NonCanonical);
    }
    let length = dependencies
        .len()
        .checked_mul(DEPENDENCY_BYTES)
        .ok_or(Error::Overflow)?;
    let mut bytes = alloc::vec::Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| Error::Overflow)?;
    for dependency in dependencies {
        bytes.extend_from_slice(&dependency.encode());
    }
    Ok(pq_hash::keccak256(&bytes))
}

/// Size is checked before any hashing. The hash commits to a bare aggregate.
pub fn dependency_proof_hash(proof: &[u8]) -> Result<[u8; 32], Error> {
    if proof.len() > MAX_DEPENDENCY_PROOF_BYTES {
        return Err(Error::ProofTooLarge);
    }
    Ok(pq_hash::keccak256(proof))
}

/// Validate commitments, then delegate verification with the exact canonical
/// list derived from the validated stripped frames. The backend must enforce
/// version 18, empty XMSS/PCS claims and the bare-proof encoding.
#[cfg(feature = "alloc")]
pub fn check_block_dependency_proof(
    dependencies: &[ProofDependency],
    proof: &[u8],
    expected_deps_hash: [u8; 32],
    expected_proof_hash: [u8; 32],
    verify_aggregate: impl FnOnce(&[u8], &[ProofDependency]) -> Result<(), Error>,
) -> Result<(), Error> {
    if block_deps_hash(dependencies)? != expected_deps_hash {
        return Err(Error::DependencyHash);
    }
    if dependency_proof_hash(proof)? != expected_proof_hash {
        return Err(Error::ProofHash);
    }
    if dependencies.is_empty() != proof.is_empty() {
        return Err(Error::ProofPresence);
    }
    if dependencies.is_empty() {
        return Ok(());
    }
    verify_aggregate(proof, dependencies)
}
