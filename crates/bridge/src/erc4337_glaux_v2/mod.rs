//! Compact scheme 3 records. EntryPoint commits sender and nonce in userOpHash.
mod records;
pub use crate::erc4337_glaux_v1::{
    Address, BatchHeader, BatchTree, Digest, Error, HEADER_BYTES, HEADER_TAG, SIG_TAG, Statement,
    key_id, key_set_hash, op_digest,
};
use alloc::vec::Vec;
pub use records::*;
pub const HEADER_VERSION: u32 = 2;
pub const SCHEME_ID: u8 = 3;
pub const MAX_DEPTH: usize = 7;
pub const MAX_BATCH_SIZE: usize = 1 << MAX_DEPTH;
pub type PerOpSignature = crate::erc4337_glaux_v1::abi::PerOpSignature<MAX_DEPTH>;
pub fn program_id() -> Digest {
    pq_hash::keccak256(b"glaux.p2spx.stark.v2.scheme3")
}
pub const OP_TAG_V2: Digest = [
    0x1d, 0x27, 0x85, 0x60, 0xb2, 0x1c, 0xe1, 0x70, 0x22, 0xff, 0xe9, 0x67, 0x3d, 0xf9, 0x78, 0x8f,
    0xec, 0xd5, 0x58, 0x7e, 0x66, 0x04, 0x59, 0xe3, 0xa2, 0xf0, 0x8d, 0x39, 0x69, 0x2c, 0xc6, 0x2c,
];
pub fn op_leaf(user_op_hash: Digest, ids: &[Digest]) -> Result<Digest, Error> {
    let set = key_set_hash(ids)?;
    let mut scheme = [0; 32];
    scheme[31] = SCHEME_ID;
    let mut count = [0; 32];
    count[31] = ids.len() as u8;
    Ok(pq_hash::keccak256(
        [OP_TAG_V2, op_digest(user_op_hash, set), scheme, count, set].as_flattened(),
    ))
}
