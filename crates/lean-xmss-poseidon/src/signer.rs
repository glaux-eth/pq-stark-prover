//! Deterministic key generation and the stateful signer.
use crate::{
    BASE, Counts, DIMENSION, Profile, PublicKey, Signature, Stream, TARGET_SUM, Words, climb,
    digit_sum, epoch_in_range, param_id, tweak, valid_height, walk,
};
use std::array::from_fn;

/// Key generation holds the whole active subtree in memory.
pub const MAX_ACTIVE_LOG: u32 = 20;
/// About 900 attempts are expected, so exhaustion is negligible.
const MAX_ATTEMPTS: u32 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeygenError {
    Height,
    /// Oversized, misaligned or outside the lifetime.
    Window,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    OutsideWindow,
    /// The epoch is below the next unused one.
    EpochReused,
    /// The persistence callback failed. The epoch is spent.
    NotPersisted,
    /// No encoding found. The epoch is spent.
    EncodingExhausted,
}

/// One-time keys for a window of epochs, plus the next unused epoch.
///
/// The type is not `Clone`, but a process restart, backup or second device can
/// still fork the state. The seed always regenerates a key at its first epoch.
/// After any restart, restore the persisted counter with [`Self::advance_to`]
/// before signing. The seed-derived material is not zeroized on drop.
pub struct SecretKey<P: Profile> {
    master: [u8; 32],
    public: PublicKey<P>,
    first: u32,
    /// Leaves first, ending with the root of the active subtree.
    layers: Vec<Vec<P::Digest>>,
    /// Siblings above the active subtree.
    padding: Vec<P::Digest>,
    next: u64,
}

/// A key whose window covers the whole lifetime.
pub fn keygen<P: Profile>(
    seed: &[u8; 32],
    height: u32,
) -> Result<(PublicKey<P>, SecretKey<P>), KeygenError> {
    keygen_window(seed, height, 0, height)
}

/// A key for the `2^log_active` epochs from the aligned `first_epoch`. Siblings
/// above that subtree are pseudorandom nodes with no known preimage, so all
/// other epochs are unusable. This makes `height = 32` practical.
pub fn keygen_window<P: Profile>(
    seed: &[u8; 32],
    height: u32,
    first_epoch: u32,
    log_active: u32,
) -> Result<(PublicKey<P>, SecretKey<P>), KeygenError> {
    if !valid_height(height) {
        return Err(KeygenError::Height);
    }
    if log_active > height.min(MAX_ACTIVE_LOG)
        || !first_epoch.is_multiple_of(1 << log_active)
        || !epoch_in_range(first_epoch, height)
    {
        return Err(KeygenError::Window);
    }
    // Different heights or windows never share one-time keys, even for one seed.
    let shape = [param_id::<P>(height), first_epoch, log_active].map(u32::to_be_bytes);
    let mut expand = Stream::new("lean-xmss/v1/master", &[seed, shape.as_flattened()]);
    let mut master = [0u8; 32];
    for word in master.as_chunks_mut::<4>().0 {
        *word = expand.next_u32().to_le_bytes();
    }
    let parameter = P::Parameter::sample(&mut Stream::new("lean-xmss/v1/parameter", &[&master]));

    let mut counts = Counts::default();
    let leaves = (0..1 << log_active)
        .map(|offset| {
            let epoch = first_epoch + offset;
            let ends = from_fn(|i| {
                let chain = i as u8;
                let start = chain_secret::<P>(&master, epoch, chain);
                let steps = 0..BASE - 1;
                walk::<P>(&parameter, (epoch, chain), start, steps, &mut counts)
            });
            P::leaf(&parameter, tweak::leaf(epoch), &ends, &mut counts)
        })
        .collect();
    let mut layers: Vec<Vec<P::Digest>> = vec![leaves];
    for level in 1..=log_active {
        let below = layers.last().unwrap().as_chunks::<2>().0;
        let nodes = (first_epoch >> level..)
            .zip(below)
            .map(|(index, [left, right])| {
                let tweak = tweak::tree(level, index);
                P::parent(&parameter, tweak, left, right, &mut counts)
            })
            .collect();
        layers.push(nodes);
    }
    let padding: Vec<P::Digest> = (log_active..height)
        .map(|level| {
            let context: [&[u8]; 2] = [&master, &level.to_be_bytes()];
            P::Digest::sample(&mut Stream::new("lean-xmss/v1/padding", &context))
        })
        .collect();
    let subtree = layers.last().unwrap()[0];
    let root = climb::<P>(
        &parameter,
        first_epoch,
        log_active,
        subtree,
        &padding,
        &mut counts,
    );
    let public = PublicKey {
        root,
        parameter,
        height,
    };
    let secret = SecretKey {
        master,
        public,
        first: first_epoch,
        layers,
        padding,
        next: first_epoch.into(),
    };
    Ok((public, secret))
}

fn chain_secret<P: Profile>(master: &[u8; 32], epoch: u32, chain: u8) -> P::Digest {
    let context: [&[u8]; 3] = [master, &epoch.to_be_bytes(), &[chain]];
    P::Digest::sample(&mut Stream::new("lean-xmss/v1/chain", &context))
}

impl<P: Profile> SecretKey<P> {
    pub fn public_key(&self) -> PublicKey<P> {
        self.public
    }

    /// Lowest epoch that may still sign. Persist this value.
    pub fn next_epoch(&self) -> u64 {
        self.next
    }

    /// Restore a persisted counter. The state never moves backward.
    pub fn advance_to(&mut self, next_epoch: u64) {
        self.next = self.next.max(next_epoch);
    }

    /// Sign with in-memory state only. See [`Self::sign_durable`].
    pub fn sign(&mut self, epoch: u32, message: &[u8; 32]) -> Result<Signature<P>, SignError> {
        self.sign_durable(epoch, message, |_| true)
    }

    /// Spend `epoch` and every earlier one, call `persist` with the new counter,
    /// then sign. `persist` must return true only after a durable write. A failed
    /// attempt also spends the epoch.
    pub fn sign_durable(
        &mut self,
        epoch: u32,
        message: &[u8; 32],
        persist: impl FnOnce(u64) -> bool,
    ) -> Result<Signature<P>, SignError> {
        let offset = epoch
            .checked_sub(self.first)
            .ok_or(SignError::OutsideWindow)?;
        if offset as usize >= self.layers[0].len() {
            return Err(SignError::OutsideWindow);
        }
        if u64::from(epoch) < self.next {
            return Err(SignError::EpochReused);
        }
        self.next = u64::from(epoch) + 1;
        if !persist(self.next) {
            return Err(SignError::NotPersisted);
        }
        self.sign_where(epoch, message, |sum| sum == TARGET_SUM)
    }

    /// Stateless core. Tests use other predicates to build bad digit sums.
    pub(crate) fn sign_where(
        &self,
        epoch: u32,
        message: &[u8; 32],
        accept: impl Fn(u32) -> bool,
    ) -> Result<Signature<P>, SignError> {
        let parameter = &self.public.parameter;
        let message_tweak = tweak::message(self.public.height, epoch);
        let mut counts = Counts::default();
        for attempt in 0..MAX_ATTEMPTS {
            let context: [&[u8]; 4] = [
                &self.master,
                &epoch.to_be_bytes(),
                message,
                &attempt.to_be_bytes(),
            ];
            let mut stream = Stream::new("lean-xmss/v1/randomness", &context);
            let randomness = P::Randomness::sample(&mut stream);
            let encoded = P::encode(parameter, message_tweak, &randomness, message, &mut counts);
            let Some(digits) = encoded.filter(|d| accept(digit_sum(d))) else {
                continue;
            };
            let chains: [P::Digest; DIMENSION] = from_fn(|i| {
                let chain = i as u8;
                let start = chain_secret::<P>(&self.master, epoch, chain);
                let steps = 0..digits[i];
                walk::<P>(parameter, (epoch, chain), start, steps, &mut counts)
            });
            return Ok(Signature {
                epoch,
                randomness,
                chains,
                path: self.path(epoch),
            });
        }
        Err(SignError::EncodingExhausted)
    }

    fn path(&self, epoch: u32) -> Vec<P::Digest> {
        let offset = (epoch - self.first) as usize;
        let (_, below_root) = self.layers.split_last().unwrap();
        below_root
            .iter()
            .enumerate()
            .map(|(level, nodes)| nodes[(offset >> level) ^ 1])
            .chain(self.padding.iter().copied())
            .collect()
    }
}
