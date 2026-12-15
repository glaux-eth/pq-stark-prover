//! StarkBatchAggregator commitments, openings and packed statement records.
pub(crate) mod abi;
mod records;
pub use abi::{BatchHeader, HEADER_BYTES};
pub type PerOpSignature = abi::PerOpSignature<16>;
use alloc::{vec, vec::Vec};
pub use pq_hash::Digest;
use pq_hash::keccak256;
pub use records::{
    Erc4337GlauxV1, Record, Statement, decode_bridge, encode_bridge, reconstruct_statement,
};
pub type Address = [u8; 20];

pub const SCHEME_ID_SLH_DSA: u8 = 1;
pub const SCHEME_ID_LEAN_SPHINCS_RESERVED: u8 = 2;
pub const SCHEME_ID_P2SPX_C_GL8_128S: u8 = 3;
pub const MAX_BATCH_SIZE: usize = 1 << 16;
pub const OP_TAG: Digest = [
    0x04, 0xec, 0x13, 0xd3, 0x86, 0x10, 0xde, 0x18, 0x5d, 0x93, 0xc0, 0xcf, 0xbd, 0x77, 0x03, 0xab,
    0x6a, 0x4b, 0x33, 0xd4, 0xc0, 0x88, 0x0d, 0xc5, 0x7d, 0xd0, 0xbf, 0x89, 0x3c, 0x74, 0xd5, 0x56,
];
pub const HEADER_TAG: Digest = [
    0xf2, 0x7c, 0xef, 0x9d, 0x1f, 0x28, 0x8c, 0xfb, 0x44, 0xb1, 0xa8, 0x80, 0xe1, 0x43, 0x6a, 0x43,
    0x1d, 0xbe, 0xaa, 0x64, 0x96, 0x18, 0x4b, 0x69, 0xd0, 0x97, 0xfa, 0xc8, 0xce, 0x02, 0x72, 0x44,
];
pub const SIG_TAG: Digest = [
    0x5c, 0x4a, 0x29, 0xbd, 0xe8, 0xa8, 0x77, 0x3b, 0x7f, 0xc2, 0x8e, 0xc2, 0x30, 0x16, 0xa7, 0x22,
    0x8d, 0x45, 0x6a, 0xe6, 0x87, 0x4d, 0x62, 0x58, 0xa3, 0xf6, 0x62, 0x5b, 0x23, 0xcb, 0xbc, 0xd1,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Encoding,
    Header,
    Keys,
    Scheme,
    Index,
    Path,
    PublicInputs,
    Root,
}

pub fn key_id(pk: &[u8]) -> Digest {
    keccak256(pk)
}

pub fn key_set_hash(ids: &[Digest]) -> Result<Digest, Error> {
    if !(1..=2).contains(&ids.len()) || ids[0] == [0; 32] || ids.windows(2).any(|p| p[0] >= p[1]) {
        return Err(Error::Keys);
    }
    let mut words = vec![abi::word(32), abi::word(ids.len() as u64)];
    words.extend_from_slice(ids);
    Ok(keccak256(words.as_flattened()))
}

pub fn op_digest(user_op_hash: Digest, key_set_hash: Digest) -> Digest {
    keccak256([SIG_TAG, user_op_hash, key_set_hash].as_flattened())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operation {
    pub user_op_hash: Digest,
    pub sender: Address,
    pub nonce: Digest,
}

pub fn op_leaf(op: &Operation, scheme_id: u8, ids: &[Digest]) -> Result<Digest, Error> {
    if !matches!(scheme_id, SCHEME_ID_SLH_DSA | SCHEME_ID_P2SPX_C_GL8_128S) {
        return Err(Error::Scheme);
    }
    let words = [
        OP_TAG,
        op.user_op_hash,
        abi::address(op.sender),
        op.nonce,
        abi::word(scheme_id.into()),
        abi::word(ids.len() as u64),
        key_set_hash(ids)?,
    ];
    Ok(keccak256(words.as_flattened()))
}

pub fn leaf_node(op_leaf: Digest) -> Digest {
    let mut bytes = [0; 33];
    bytes[1..].copy_from_slice(&op_leaf);
    keccak256(&bytes)
}
pub fn inner_node(left: Digest, right: Digest) -> Digest {
    let mut bytes = [1; 65];
    bytes[1..33].copy_from_slice(&left);
    bytes[33..].copy_from_slice(&right);
    keccak256(&bytes)
}

pub struct BatchTree {
    levels: Vec<Vec<Digest>>,
    count: usize,
}
impl BatchTree {
    /// Hash operation leaves before padding the bottom level with zero words.
    pub fn new(op_leaves: &[Digest]) -> Result<Self, Error> {
        let count = op_leaves.len();
        if !(1..=MAX_BATCH_SIZE).contains(&count) {
            return Err(Error::Length);
        }
        let mut bottom: Vec<_> = op_leaves.iter().copied().map(leaf_node).collect();
        bottom.resize(count.next_power_of_two(), [0; 32]);
        let mut levels = vec![bottom];
        while levels.last().unwrap().len() > 1 {
            let next = levels
                .last()
                .unwrap()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| inner_node(p[0], p[1]))
                .collect();
            levels.push(next);
        }
        Ok(Self { levels, count })
    }
    pub fn root(&self) -> Digest {
        self.levels.last().unwrap()[0]
    }
    pub fn opening(&self, index: usize) -> Result<Vec<Digest>, Error> {
        if index >= self.count {
            return Err(Error::Index);
        }
        Ok(self.levels[..self.levels.len() - 1]
            .iter()
            .enumerate()
            .map(|(i, level)| level[(index >> i) ^ 1])
            .collect())
    }
    pub fn verify(
        root: Digest,
        count: usize,
        index: usize,
        op_leaf: Digest,
        path: &[Digest],
    ) -> Result<(), Error> {
        if count > MAX_BATCH_SIZE || index >= count {
            return Err(Error::Index);
        }
        if path.len() != count.next_power_of_two().ilog2() as usize {
            return Err(Error::Path);
        }
        let mut node = leaf_node(op_leaf);
        for (i, &other) in path.iter().enumerate() {
            node = if (index >> i) & 1 == 0 {
                inner_node(node, other)
            } else {
                inner_node(other, node)
            };
        }
        if node != root {
            return Err(Error::Root);
        }
        Ok(())
    }
}
