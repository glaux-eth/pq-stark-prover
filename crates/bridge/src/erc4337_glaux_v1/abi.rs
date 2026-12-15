use super::*;

pub const HEADER_BYTES: usize = 352;
pub(super) fn word(x: u64) -> Digest {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}
pub(super) fn address(a: Address) -> Digest {
    let mut w = [0; 32];
    w[12..].copy_from_slice(&a);
    w
}
fn number(w: Digest, bits: u32) -> Result<u64, Error> {
    let x = u64::from_be_bytes(w[24..].try_into().unwrap());
    if w[..24] != [0; 24] || x.leading_zeros() < 64 - bits {
        return Err(Error::Encoding);
    }
    Ok(x)
}
fn read_address(w: Digest) -> Result<Address, Error> {
    if w[..12] != [0; 12] {
        return Err(Error::Encoding);
    }
    Ok(w[12..].try_into().unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchHeader {
    pub version: u32,
    pub chain_id: u64,
    pub entry_point: Address,
    pub aggregator: Address,
    pub batch_seq: u64,
    pub prev_header_hash: Digest,
    pub op_count: u32,
    pub merkle_batch_root: Digest,
    pub valid_until: u64,
    pub program_id: Digest,
    pub da_commitment: Digest,
}
impl BatchHeader {
    pub fn encode(&self) -> Result<[u8; HEADER_BYTES], Error> {
        if self.valid_until >= 1 << 48 {
            return Err(Error::Encoding);
        }
        let words = [
            word(self.version.into()),
            word(self.chain_id),
            address(self.entry_point),
            address(self.aggregator),
            word(self.batch_seq),
            self.prev_header_hash,
            word(self.op_count.into()),
            self.merkle_batch_root,
            word(self.valid_until),
            self.program_id,
            self.da_commitment,
        ];
        Ok(*words.as_flattened().first_chunk().unwrap())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != HEADER_BYTES {
            return Err(Error::Length);
        }
        let (w, _) = bytes.as_chunks::<32>();
        Ok(Self {
            version: number(w[0], 32)? as u32,
            chain_id: number(w[1], 64)?,
            entry_point: read_address(w[2])?,
            aggregator: read_address(w[3])?,
            batch_seq: number(w[4], 64)?,
            prev_header_hash: w[5],
            op_count: number(w[6], 32)? as u32,
            merkle_batch_root: w[7],
            valid_until: number(w[8], 48)?,
            program_id: w[9],
            da_commitment: w[10],
        })
    }
    pub fn hash_header(&self) -> Result<Digest, Error> {
        let mut bytes = [0; 32 + HEADER_BYTES];
        bytes[..32].copy_from_slice(&HEADER_TAG);
        bytes[32..].copy_from_slice(&self.encode()?);
        Ok(keccak256(&bytes))
    }
    /// V2 commits directly to the encoded header, which already includes the program ID.
    pub fn public_inputs_hash(&self) -> Result<Digest, Error> {
        let hash = keccak256(&self.encode()?);
        if self.version == crate::erc4337_glaux_v2::HEADER_VERSION {
            return Ok(hash);
        }
        Ok(keccak256([self.program_id, hash].as_flattened()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerOpSignature<const MAX_DEPTH: usize> {
    pub header_hash: Digest,
    pub leaf_index: u32,
    pub scheme_id: u8,
    pub valid_until: u64,
    pub key_ids: Vec<Digest>,
    pub path: Vec<Digest>,
}
impl<const MAX_DEPTH: usize> PerOpSignature<MAX_DEPTH> {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        key_set_hash(&self.key_ids)?;
        if self.valid_until >= 1 << 48 || self.path.len() > MAX_DEPTH {
            return Err(Error::Encoding);
        }
        if !matches!(
            self.scheme_id,
            SCHEME_ID_SLH_DSA | SCHEME_ID_P2SPX_C_GL8_128S
        ) {
            return Err(Error::Scheme);
        }
        let n = self.key_ids.len() as u64;
        let mut data = vec![
            self.header_hash,
            word(self.leaf_index.into()),
            word(self.scheme_id.into()),
            word(self.valid_until),
            word(192),
            word(224 + 32 * n),
            word(n),
        ];
        data.extend_from_slice(&self.key_ids);
        data.push(word(self.path.len() as u64));
        data.extend_from_slice(&self.path);
        Ok(data.into_flattened())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (w, tail) = bytes.as_chunks::<32>();
        if !tail.is_empty() || !(9..=10 + MAX_DEPTH).contains(&w.len()) {
            return Err(Error::Length);
        }
        let n = number(w[6], 8)? as usize;
        if !(1..=2).contains(&n) || w.len() < 8 + n {
            return Err(Error::Keys);
        }
        let sig = Self {
            header_hash: w[0],
            leaf_index: number(w[1], 32)? as u32,
            scheme_id: number(w[2], 8)? as u8,
            valid_until: number(w[3], 48)?,
            key_ids: w[7..7 + n].to_vec(),
            path: w[8 + n..].to_vec(),
        };
        // Re-encoding checks both offsets, path count and all padding.
        if sig.encode()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(sig)
    }
}
