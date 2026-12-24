//! Stateful Target-Sum XMSS over Poseidon2, modeled on `leanEthereum/leanSig`.
//!
//! **Unaudited research benchmark. STATEFUL.** Every epoch is a one-time key.
//! Signing two messages at one epoch breaks unforgeability. See [`SecretKey`].
//!
//! Two profiles share the encoding, tree and tweaks. [`Eip8310KoalaBear`] follows
//! the 31-bit upstream shape with locally derived reference constants, so it does
//! not interoperate with upstream. [`GoldilocksPoseidon2W12`] uses the pinned
//! permutation of `pq-hash`. Neither profile is checked against upstream vectors.
#![forbid(unsafe_code)]

mod eip8310;
mod goldilocks;
pub mod koalabear;
mod signer;
#[cfg(test)]
mod tests;
mod words;

pub use eip8310::Eip8310KoalaBear;
pub use goldilocks::{GoldilocksPoseidon2W12, LEAF_DOMAIN, message_words};
pub use signer::{KeygenError, MAX_ACTIVE_LOG, SecretKey, SignError, keygen, keygen_window};
use std::{fmt::Debug, ops::Range};
pub use words::{Element, Stream, Words};

/// Number of WOTS chains. The encoding has no checksum chains.
pub const DIMENSION: usize = 46;
/// Digits lie in `0..BASE`.
pub const BASE: u8 = 8;
/// Required digit sum. A digit is the number of steps the signer walks.
pub const TARGET_SUM: u32 = 200;
/// Steps left for the verifier, constant because the digit sum is constant.
pub const VERIFIER_STEPS: u32 = DIMENSION as u32 * (BASE as u32 - 1) - TARGET_SUM;
/// Epochs are 32-bit.
pub const MAX_HEIGHT: u32 = 32;

/// Domain-separated 59-bit tweaks. Fields never overlap.
pub mod tweak {
    pub const MESSAGE: u64 = 1 << 56;
    pub const CHAIN: u64 = 2 << 56;
    pub const LEAF: u64 = 3 << 56;
    pub const TREE: u64 = 4 << 56;

    pub const fn message(height: u32, epoch: u32) -> u64 {
        MESSAGE | ((height as u64) << 48) | ((epoch as u64) << 16)
    }
    /// The step that advances `chain` from `position` to `position + 1`.
    pub const fn chain(epoch: u32, chain: u8, position: u8) -> u64 {
        CHAIN | ((epoch as u64) << 16) | ((chain as u64) << 8) | position as u64
    }
    pub const fn leaf(epoch: u32) -> u64 {
        LEAF | ((epoch as u64) << 16)
    }
    /// The parent at `level`, with leaves at level zero.
    pub const fn tree(level: u32, index: u32) -> u64 {
        TREE | ((level as u64) << 40) | index as u64
    }
}

/// Poseidon2 permutations by role, incremented where each one is applied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub message: u32,
    pub chain: u32,
    pub leaf: u32,
    pub tree: u32,
}
impl Counts {
    pub const fn total(self) -> u32 {
        self.message + self.chain + self.leaf + self.tree
    }
}

/// Tweakable hash functions of one parameter set.
pub trait Profile: Copy + Debug + Eq + 'static {
    const NAME: &'static str;
    /// High half of the parameter identifier. The low half holds the height.
    const ID: u32;
    type Digest: Words;
    type Parameter: Words;
    type Randomness: Words;

    /// Target-Sum candidate digits, or `None` when a word falls in the
    /// rejection region that keeps the digits exactly uniform.
    fn encode(
        parameter: &Self::Parameter,
        tweak: u64,
        randomness: &Self::Randomness,
        message: &[u8; 32],
        counts: &mut Counts,
    ) -> Option<[u8; DIMENSION]>;
    fn step(
        parameter: &Self::Parameter,
        tweak: u64,
        value: &Self::Digest,
        counts: &mut Counts,
    ) -> Self::Digest;
    fn leaf(
        parameter: &Self::Parameter,
        tweak: u64,
        ends: &[Self::Digest; DIMENSION],
        counts: &mut Counts,
    ) -> Self::Digest;
    fn parent(
        parameter: &Self::Parameter,
        tweak: u64,
        left: &Self::Digest,
        right: &Self::Digest,
        counts: &mut Counts,
    ) -> Self::Digest;
}

/// Identifies the profile and tree height.
pub const fn param_id<P: Profile>(height: u32) -> u32 {
    P::ID | height
}

/// The height is an out-of-band parameter and is not part of the encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey<P: Profile> {
    pub root: P::Digest,
    pub parameter: P::Parameter,
    pub height: u32,
}
impl<P: Profile> PublicKey<P> {
    pub const LEN: usize = <P::Digest as Words>::BYTES + <P::Parameter as Words>::BYTES;

    /// `root || parameter` with canonical big-endian words.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        self.root.write(&mut out);
        self.parameter.write(&mut out);
        out
    }
    pub fn from_bytes(bytes: &[u8], height: u32) -> Option<Self> {
        if !valid_height(height) || bytes.len() != Self::LEN {
            return None;
        }
        let (root, parameter) = bytes.split_at(<P::Digest as Words>::BYTES);
        Some(Self {
            root: <P::Digest as Words>::read(root)?,
            parameter: <P::Parameter as Words>::read(parameter)?,
            height,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature<P: Profile> {
    pub epoch: u32,
    pub randomness: P::Randomness,
    pub chains: [P::Digest; DIMENSION],
    /// Siblings from the leaf upward.
    pub path: Vec<P::Digest>,
}
impl<P: Profile> Signature<P> {
    pub const fn encoded_len(height: u32) -> usize {
        let nodes = DIMENSION + height as usize;
        4 + <P::Randomness as Words>::BYTES + nodes * <P::Digest as Words>::BYTES
    }

    /// `epoch || randomness || chains || path` with canonical big-endian words.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.path.len() as u32));
        out.extend(self.epoch.to_be_bytes());
        self.randomness.write(&mut out);
        for node in self.chains.iter().chain(&self.path) {
            node.write(&mut out);
        }
        out
    }
    pub fn from_bytes(bytes: &[u8], height: u32) -> Option<Self> {
        if !valid_height(height) || bytes.len() != Self::encoded_len(height) {
            return None;
        }
        let (epoch, rest) = bytes.split_first_chunk::<4>()?;
        let (randomness, nodes) = rest.split_at(<P::Randomness as Words>::BYTES);
        let nodes = nodes
            .chunks_exact(<P::Digest as Words>::BYTES)
            .map(<P::Digest as Words>::read)
            .collect::<Option<Vec<_>>>()?;
        let (chains, path) = nodes.split_first_chunk::<DIMENSION>()?;
        Some(Self {
            epoch: u32::from_be_bytes(*epoch),
            randomness: <P::Randomness as Words>::read(randomness)?,
            chains: *chains,
            path: path.to_vec(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Unsupported height, or a path of a different length.
    Shape,
    /// Epoch outside the lifetime.
    Epoch,
    /// The message hash hit the rejection region.
    Aborted,
    TargetSum,
    Root,
}

pub fn verify<P: Profile>(
    pk: &PublicKey<P>,
    message: &[u8; 32],
    signature: &Signature<P>,
) -> Result<(), VerifyError> {
    verify_counted(pk, message, signature).map(|_| ())
}

/// Verify and report the exact number of Poseidon2 permutations.
pub fn verify_counted<P: Profile>(
    pk: &PublicKey<P>,
    message: &[u8; 32],
    signature: &Signature<P>,
) -> Result<Counts, VerifyError> {
    if !valid_height(pk.height) || signature.path.len() != pk.height as usize {
        return Err(VerifyError::Shape);
    }
    let epoch = signature.epoch;
    if !epoch_in_range(epoch, pk.height) {
        return Err(VerifyError::Epoch);
    }
    let mut counts = Counts::default();
    let digits = P::encode(
        &pk.parameter,
        tweak::message(pk.height, epoch),
        &signature.randomness,
        message,
        &mut counts,
    )
    .ok_or(VerifyError::Aborted)?;
    if digit_sum(&digits) != TARGET_SUM {
        return Err(VerifyError::TargetSum);
    }
    let mut ends = signature.chains;
    for (chain, (value, digit)) in (0u8..).zip(ends.iter_mut().zip(digits)) {
        *value = walk::<P>(
            &pk.parameter,
            (epoch, chain),
            *value,
            digit..BASE - 1,
            &mut counts,
        );
    }
    let leaf = P::leaf(&pk.parameter, tweak::leaf(epoch), &ends, &mut counts);
    let path = &signature.path;
    if climb::<P>(&pk.parameter, epoch, 0, leaf, path, &mut counts) != pk.root {
        return Err(VerifyError::Root);
    }
    Ok(counts)
}

pub fn digit_sum(digits: &[u8; DIMENSION]) -> u32 {
    digits.iter().map(|&d| u32::from(d)).sum()
}

pub const fn valid_height(height: u32) -> bool {
    height >= 1 && height <= MAX_HEIGHT
}

pub const fn epoch_in_range(epoch: u32, height: u32) -> bool {
    (epoch as u64) >> height == 0
}

fn walk<P: Profile>(
    parameter: &P::Parameter,
    (epoch, chain): (u32, u8),
    start: P::Digest,
    positions: Range<u8>,
    counts: &mut Counts,
) -> P::Digest {
    positions.fold(start, |value, position| {
        let tweak = tweak::chain(epoch, chain, position);
        P::step(parameter, tweak, &value, counts)
    })
}

/// Climb from the ancestor of `epoch` at `level` through the given siblings.
fn climb<P: Profile>(
    parameter: &P::Parameter,
    epoch: u32,
    level: u32,
    mut node: P::Digest,
    siblings: &[P::Digest],
    counts: &mut Counts,
) -> P::Digest {
    let mut index = u64::from(epoch) >> level;
    for (level, sibling) in (level + 1..).zip(siblings) {
        let (left, right) = if index & 1 == 0 {
            (&node, sibling)
        } else {
            (sibling, &node)
        };
        index >>= 1;
        let tweak = tweak::tree(level, index as u32);
        node = P::parent(parameter, tweak, left, right, counts);
    }
    node
}
