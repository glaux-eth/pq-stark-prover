//! EIP-8288 master dependency verification frames.
use crate::Error;

pub const DEP_VERIFY_FRAME_MODE: u8 = 5;
pub const ATOMIC_BATCH_FLAG: u8 = 4;
pub const LEANSPHINCS_SCHEME: u8 = 0x10;
pub const LEANSTARK_SCHEME: u8 = 0x11;
pub const DEPENDENCY_BYTES: usize = 96;
pub const MAX_DEPENDENCIES_PER_FRAME: usize = 256;
pub const LEANSPHINCS_VERIFICATION_GAS: u64 = 3_000;
pub const LEANSTARK_VERIFICATION_GAS: u64 = 30_000;
pub const AGGREGATION_INTERVAL_MS: u64 = 1_000;
pub const MAX_SIGS_PER_TX: usize = 16;
pub const MAX_STARKS_PER_TX: usize = 1;
pub const MAX_LEANSIG_DEPS_PER_WRAPPER: usize = 16;
pub const MAX_LEANSTARK_DEPS_PER_WRAPPER: usize = 1;
pub const MAX_DEPENDENCY_PROOF_BYTES: usize = 1_048_576;

/// The scheme is implicitly 0x10. The final field holds the 32-byte public key.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MasterDependency {
    pub data_hash: [u8; 32],
    pub verification_key_hash: [u8; 32],
}

impl MasterDependency {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: &[u8; DEPENDENCY_BYTES] = bytes.try_into().map_err(|_| Error::Length)?;
        if bytes[..31] != [0; 31] {
            return Err(Error::Padding);
        }
        if bytes[31] != LEANSPHINCS_SCHEME {
            return Err(Error::Scheme);
        }
        Ok(Self {
            data_hash: bytes[32..64].try_into().unwrap(),
            verification_key_hash: bytes[64..].try_into().unwrap(),
        })
    }

    pub fn encode(self) -> [u8; DEPENDENCY_BYTES] {
        let mut bytes = [0; DEPENDENCY_BYTES];
        bytes[31] = LEANSPHINCS_SCHEME;
        bytes[32..64].copy_from_slice(&self.data_hash);
        bytes[64..].copy_from_slice(&self.verification_key_hash);
        bytes
    }

    pub fn resolve(mut self, signature_hash: [u8; 32]) -> Self {
        if self.data_hash == [0; 32] {
            self.data_hash = signature_hash;
        }
        self
    }
}

/// EIP-8288 frame fields. The caller supplies the preceding frame's flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MasterFrameFields {
    pub mode: u8,
    pub flags: u8,
    pub target: Option<[u8; 20]>,
    pub value: [u8; 32],
    pub execution_gas: u64,
    pub state_gas: u64,
    pub preceding_flags: Option<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MasterDependencyFrame<'a> {
    data: &'a [u8],
}

impl<'a> MasterDependencyFrame<'a> {
    pub fn decode(fields: MasterFrameFields, data: &'a [u8]) -> Result<Self, Error> {
        if fields.mode != DEP_VERIFY_FRAME_MODE {
            return Err(Error::Mode);
        }
        if fields.flags != 0 {
            return Err(Error::Flags);
        }
        if fields.target.is_some() {
            return Err(Error::Target);
        }
        if fields.value != [0; 32] {
            return Err(Error::Value);
        }
        if fields.preceding_flags.unwrap_or(0) & ATOMIC_BATCH_FLAG != 0 {
            return Err(Error::AtomicBatch);
        }
        let (triples, remainder) = data.as_chunks::<DEPENDENCY_BYTES>();
        if !remainder.is_empty() {
            return Err(Error::Length);
        }
        let count = triples.len();
        if !(1..=MAX_DEPENDENCIES_PER_FRAME).contains(&count) {
            return Err(Error::Count);
        }
        for bytes in triples {
            MasterDependency::decode(bytes)?;
        }
        if fields.state_gas != 0
            || fields.execution_gas != count as u64 * LEANSPHINCS_VERIFICATION_GAS
        {
            return Err(Error::Gas);
        }
        Ok(Self { data })
    }

    pub fn data(self) -> &'a [u8] {
        self.data
    }

    pub fn dependencies(self) -> impl ExactSizeIterator<Item = MasterDependency> + 'a {
        self.data
            .as_chunks::<DEPENDENCY_BYTES>()
            .0
            .iter()
            .map(|bytes| MasterDependency::decode(bytes).expect("validated dependency"))
    }
}

/// Transaction intrinsic surcharge. Count declarations before deduplication.
pub fn dependency_proof_gas(declarations: u64) -> Result<u64, Error> {
    declarations
        .checked_mul(LEANSTARK_VERIFICATION_GAS)
        .ok_or(Error::Overflow)
}

#[cfg(feature = "alloc")]
pub fn transaction_dependencies(
    frames: &[MasterDependencyFrame<'_>],
    signature_hash: [u8; 32],
) -> alloc::vec::Vec<MasterDependency> {
    let mut dependencies: alloc::vec::Vec<_> = frames
        .iter()
        .flat_map(|frame| frame.dependencies())
        .map(|dependency| dependency.resolve(signature_hash))
        .collect();
    dependencies.sort_unstable();
    dependencies.dedup();
    dependencies
}
