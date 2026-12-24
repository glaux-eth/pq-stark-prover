//! Canonical, transparent exact-set policy for up to sixteen signers.
use super::*;

pub const PROGRAM: &[u8] = b"glaux.quorum.calendar-shrincs.l2.v1";
pub type Word = [u8; 32];
pub type PublicKey = [u8; 40];
pub const CAPACITY: usize = 16;
const KEYS: usize = 161;

pub fn program_id() -> Word {
    keccak256(PROGRAM)
}

/// Both paths enroll the same calendar seed and master root.
pub fn key_commitment(key: &PublicKey) -> Word {
    keccak256(&[b"glaux.calendar-shrincs.key.v1".as_slice(), key].concat())
}

pub fn roster_root(keys: &[PublicKey]) -> Result<Word> {
    if !(1..=CAPACITY).contains(&keys.len()) || keys.windows(2).any(|p| p[0] >= p[1]) {
        return Err(Error::Parameters);
    }
    let mut roster = b"glaux.calendar-shrincs.roster.v1".to_vec();
    roster.extend([SCHEME_ID, keys.len() as u8]);
    for key in keys {
        if key[..20] == [0; 20] || key[20..] == [0; 20] {
            return Err(Error::Parameters);
        }
        roster.extend(key_commitment(key));
    }
    Ok(keccak256(&roster))
}

/// All four fields come from the relying application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement {
    pub domain_hash: Word,
    pub roster_root: Word,
    pub action_digest: Word,
    pub policy_word: Word,
}

impl Statement {
    pub fn new(domain_hash: Word, keys: &[PublicKey], action_digest: Word) -> Result<Self> {
        let roster_root = roster_root(keys)?;
        let mut policy_word = [0; 32];
        policy_word[31] = keys.len() as u8;
        Ok(Self {
            domain_hash,
            roster_root,
            action_digest,
            policy_word,
        })
    }

    fn prefix(&self) -> Vec<u8> {
        let mut prefix = vec![SCHEME_ID];
        prefix.extend(program_id());
        prefix.extend(self.domain_hash);
        prefix.extend(self.roster_root);
        prefix.extend(self.action_digest);
        prefix.extend(self.policy_word);
        prefix
    }

    /// The digest passed to the native Calendar-SHRINCS signer.
    pub fn message(&self) -> Word {
        keccak256(
            &[
                b"glaux.calendar-shrincs.approval.v1".as_slice(),
                &self.prefix(),
            ]
            .concat(),
        )
    }

    pub(crate) fn parse(&self, wire: &[u8]) -> Result<Batch> {
        let n = usize::from(self.policy_word[31]);
        let raw = wire.get(KEYS..KEYS + 40 * n).ok_or(Error::Shape)?;
        let modes = wire.get(KEYS + 40 * n..KEYS + 41 * n).ok_or(Error::Shape)?;
        self.batch(raw.as_chunks::<40>().0, modes)
    }

    pub(crate) fn batch(&self, keys: &[PublicKey], modes: &[u8]) -> Result<Batch> {
        if keys.len() != modes.len()
            || *self != Self::new(self.domain_hash, keys, self.action_digest)?
        {
            return Err(Error::Parameters);
        }
        let mut header = self.prefix();
        header.extend(keys.as_flattened());
        header.extend(modes);
        let hash = keccak256(&header);
        header.extend(hash);
        let message = self.message();
        let mut instances = Vec::new();
        let mut public = Vec::with_capacity(Outer::PUBLIC_INPUTS_LEN);
        for (key, &mode) in keys.iter().zip(modes) {
            let instance = Instance::new(mode, key, &message)?;
            public.extend(recursive::public_words(&instance));
            instances.push(instance);
        }
        let last = public.len() - recursive::WORDS;
        while public.len() < Outer::PUBLIC_INPUTS_LEN {
            public.extend_from_within(last..last + recursive::WORDS);
        }
        Ok(Batch {
            hash,
            header,
            instances,
            public,
        })
    }
}

pub(crate) struct Batch {
    pub hash: Word,
    pub header: Vec<u8>,
    pub instances: Vec<Instance>,
    pub public: Vec<Fp>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_modes_share_enrollment_but_change_the_transcript() {
        let keys = [[1; 40], [2; 40]];
        let stmt = Statement::new([3; 32], &keys, [4; 32]).unwrap();
        let mixed = stmt.batch(&keys, &[1, 2]).unwrap();
        let fast = stmt.batch(&keys, &[1, 1]).unwrap();
        assert_ne!(mixed.hash, fast.hash);
        assert_eq!(&mixed.public[..38], &fast.public[..38]);
        assert_eq!(mixed.public[38], Fp::from(2));
        assert_eq!(mixed.public[39], Fp::from(5));
        assert_eq!(mixed.public.len(), 320);
        assert_eq!(&mixed.public[20..40], &mixed.public[300..]);
        assert_eq!(stmt.parse(&mixed.header).unwrap().hash, mixed.hash);
        assert!(stmt.batch(&keys, &[1, 3]).is_err());
        assert!(roster_root(&[keys[0]; 2]).is_err());
        assert!(roster_root(&[keys[1], keys[0]]).is_err());
        assert!(roster_root(&[]).is_err());
        for pos in [0, 19, 20, 39] {
            let mut other = keys;
            other[1][pos] ^= 1;
            assert!(stmt.batch(&other, &[1, 2]).is_err());
        }
        for field in 0..4 {
            let mut other = stmt;
            match field {
                0 => other.domain_hash[0] ^= 1,
                1 => other.action_digest[0] ^= 1,
                2 => other.roster_root[0] ^= 1,
                _ => other.policy_word[0] ^= 1,
            }
            assert_ne!(stmt.message(), other.message());
        }
    }
}
