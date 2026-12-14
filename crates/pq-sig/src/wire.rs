use super::*;
use pq_field::Fp2;
const TAG: u8 = 0xa2;
const NODE_BYTES: usize = N_ELEMS * 8;
pub const PUBLIC_KEY_BYTES: usize = 1 + 2 * NODE_BYTES;
pub const SIGNATURE_BYTES: usize =
    NODE_BYTES * (1 + TREES * (1 + FORS_A)) + D * (8 + NODE_BYTES * (WOTS_LEN + H_PRIME));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    Length,
    Tag,
    NonCanonical,
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let (value, rest) = self.0.split_first_chunk().ok_or(DecodeError::Length)?;
        self.0 = rest;
        Ok(*value)
    }
    fn node(&mut self) -> Result<Node, DecodeError> {
        Fp2::from_be_bytes_checked(self.take()?)
            .map(|n| n.0)
            .ok_or(DecodeError::NonCanonical)
    }
    fn fill(&mut self, nodes: &mut [Node]) -> Result<(), DecodeError> {
        for x in nodes {
            *x = self.node()?;
        }
        Ok(())
    }
}

impl PublicKey {
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
        let mut bytes = [0; PUBLIC_KEY_BYTES];
        bytes[0] = TAG;
        bytes[1..17].copy_from_slice(&Fp2(self.seed).to_be_bytes());
        bytes[17..].copy_from_slice(&Fp2(self.root).to_be_bytes());
        bytes
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(DecodeError::Length);
        }
        if bytes[0] != TAG {
            return Err(DecodeError::Tag);
        }
        let mut r = Reader(&bytes[1..]);
        Ok(Self {
            seed: r.node()?,
            root: r.node()?,
        })
    }
}

impl Signature {
    pub fn to_bytes(&self) -> [u8; SIGNATURE_BYTES] {
        let mut bytes = [0; SIGNATURE_BYTES];
        let mut chunks = bytes.as_chunks_mut::<8>().0.iter_mut();
        let mut write = |limbs: &[Fp]| {
            for limb in limbs {
                chunks.next().unwrap().copy_from_slice(&limb.to_be_bytes());
            }
        };
        write(&self.r);
        write(self.fors_sk.as_flattened());
        write(self.fors_auth.as_flattened().as_flattened());
        for layer in &self.layers {
            write(&[layer.counter]);
            write(layer.wots.as_flattened());
            write(layer.auth.as_flattened());
        }
        debug_assert!(chunks.next().is_none());
        bytes
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() != SIGNATURE_BYTES {
            return Err(DecodeError::Length);
        }
        let mut r = Reader(bytes);
        let mut sig = Self {
            r: r.node()?,
            fors_sk: Default::default(),
            fors_auth: Default::default(),
            layers: core::array::from_fn(|_| Layer::default()),
        };
        r.fill(&mut sig.fors_sk)?;
        r.fill(sig.fors_auth.as_flattened_mut())?;
        for layer in &mut sig.layers {
            layer.counter =
                Fp::from_be_bytes_checked(r.take()?).ok_or(DecodeError::NonCanonical)?;
            r.fill(&mut layer.wots)?;
            r.fill(&mut layer.auth)?;
        }
        Ok(sig)
    }
}
