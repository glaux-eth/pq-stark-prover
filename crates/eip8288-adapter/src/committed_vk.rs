//! Verification-key identifier from PR #12667.
use crate::Error;

pub const VK_DOMAIN: &[u8; 13] = b"EIP8288:vk:v1";

/// An externally constructed canonical 32-byte Lean program commitment.
/// The byte width is checked here. Program authentication belongs to Lean.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProgramCommitment([u8; 32]);

/// Protocol identifier derived from a Lean program commitment by PR #12667.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pr12667CommittedVk([u8; 32]);

impl Pr12667CommittedVk {
    pub const fn into_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl ProgramCommitment {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn vk_hash(self) -> Pr12667CommittedVk {
        let mut preimage = [0; VK_DOMAIN.len() + 32];
        preimage[..VK_DOMAIN.len()].copy_from_slice(VK_DOMAIN);
        preimage[VK_DOMAIN.len()..].copy_from_slice(&self.0);
        Pr12667CommittedVk(pq_hash::keccak256(&preimage))
    }

    pub fn check_vk_hash(self, expected: [u8; 32]) -> Result<(), Error> {
        if self.vk_hash().into_bytes() != expected {
            return Err(Error::DependencyHash);
        }
        Ok(())
    }
}

impl TryFrom<&[u8]> for ProgramCommitment {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(bytes.try_into().map_err(|_| Error::Length)?))
    }
}
