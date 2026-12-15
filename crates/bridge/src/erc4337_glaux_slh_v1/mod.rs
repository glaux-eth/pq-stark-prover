//! Compact SLH-DSA-SHA2-128s records. EntryPoint commits sender and nonce in userOpHash.
mod records;
pub use crate::erc4337_glaux_v1::{
    Address, BatchHeader, BatchTree, Digest, Error, HEADER_BYTES, HEADER_TAG, SCHEME_ID_SLH_DSA,
    SIG_TAG, key_id, key_set_hash, op_digest,
};
use alloc::vec::Vec;
pub use records::*;
pub const HEADER_VERSION: u32 = 2;
pub const SCHEME_ID: u8 = SCHEME_ID_SLH_DSA;
pub const PUBLIC_KEY_BYTES: usize = slh_dsa::PK_LEN;
pub const MAX_DEPTH: usize = 7;
pub const MAX_BATCH_SIZE: usize = 1 << MAX_DEPTH;
pub type PerOpSignature = crate::erc4337_glaux_v1::abi::PerOpSignature<MAX_DEPTH>;
pub fn program_id() -> Digest {
    pq_hash::keccak256(b"glaux.slh.sha2_128s.stark.v1.scheme1")
}
pub use crate::erc4337_glaux_v2::OP_TAG_V2;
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use slh_dsa::PublicKey;

    fn header(records: &[Record]) -> BatchHeader {
        let leaves: Vec<_> = records.iter().map(|r| r.leaf().unwrap()).collect();
        BatchHeader {
            version: HEADER_VERSION,
            chain_id: 1,
            entry_point: [1; 20],
            aggregator: [2; 20],
            batch_seq: 1,
            prev_header_hash: [0; 32],
            op_count: records.len() as u32,
            merkle_batch_root: BatchTree::new(&leaves).unwrap().root(),
            valid_until: 123,
            program_id: program_id(),
            da_commitment: [4; 32],
        }
    }
    #[test]
    fn compact_batch_and_padding() {
        let mut keys = [
            PublicKey::from_bytes(&[1; 32]),
            PublicKey::from_bytes(&[2; 32]),
        ];
        keys.sort_by_key(|pk| key_id(&pk.to_bytes()));
        let mut records: Vec<_> = (7..11)
            .map(|i| Record {
                user_op_hash: [i; 32],
                keys: vec![keys[0]],
            })
            .collect();
        records[0].keys = keys.to_vec();
        let h = header(&records);
        let hash = h.public_inputs_hash().unwrap();
        assert_eq!(hash, pq_hash::keccak256(&h.encode().unwrap()));
        let bytes = encode_bridge(&h, &records).unwrap();
        assert_eq!(bytes.len(), 352 + 97 + 3 * 65);
        assert_eq!(decode_bridge(&bytes).unwrap(), (h.clone(), records.clone()));
        let mut wire = bytes.clone();
        wire.extend([1, 2, 3]);
        assert_eq!(split_bridge(&wire).unwrap(), (&bytes[..], &[1, 2, 3][..]));
        assert!(decode_bridge(&wire).is_err());
        assert!(split_bridge(&bytes[..bytes.len() - 1]).is_err());
        let st = reconstruct_statement(hash, program_id(), SCHEME_ID, &bytes).unwrap();
        assert_eq!(st.inputs.len(), 5);
        let msg = op_digest([7; 32], key_set_hash(&records[0].key_ids()).unwrap());
        assert_eq!(&st.inputs[..2], &[(keys[0], msg), (keys[1], msg)]);
        let padded = st.padded_inputs().unwrap();
        assert_eq!(padded.len(), 16);
        assert!(padded[5..].iter().all(|p| *p == padded[4]));
        assert_eq!(
            reconstruct_statement(hash, program_id(), 3, &bytes),
            Err(Error::Scheme)
        );
        let other = crate::erc4337_glaux_v2::program_id();
        assert!(reconstruct_statement(hash, other, 1, &bytes).is_err());
        let mut wrong = h.clone();
        wrong.program_id = other;
        assert!(encode_bridge(&wrong, &records).is_err());
        let mut changed = h.clone();
        changed.valid_until += 1;
        assert!(
            reconstruct_statement(
                changed.public_inputs_hash().unwrap(),
                program_id(),
                1,
                &bytes
            )
            .is_err()
        );
        for pos in [HEADER_BYTES, HEADER_BYTES + 33, HEADER_BYTES + 32] {
            let mut bad = bytes.clone();
            bad[pos] ^= 1;
            assert!(reconstruct_statement(hash, program_id(), 1, &bad).is_err());
        }
        records[0].keys.reverse();
        assert_eq!(encode_bridge(&h, &records), Err(Error::Keys));
        records[0].keys = vec![keys[0]; 2];
        assert_eq!(encode_bridge(&h, &records), Err(Error::Keys));
        let mut bad = bytes.clone();
        bad.copy_within(HEADER_BYTES + 33..HEADER_BYTES + 65, HEADER_BYTES + 65);
        assert_eq!(decode_bridge(&bad), Err(Error::Keys));
    }

    #[test]
    fn duplicate_user_op_hash_is_rejected_with_distinct_keys() {
        let records = [1, 2].map(|i| Record {
            user_op_hash: [7; 32],
            keys: vec![PublicKey::from_bytes(&[i; 32])],
        });
        assert_ne!(records[0].leaf().unwrap(), records[1].leaf().unwrap());
        let h = header(&records);
        let bytes = encode_bridge(&h, &records).unwrap();
        assert_eq!(
            reconstruct_statement(
                h.public_inputs_hash().unwrap(),
                program_id(),
                SCHEME_ID,
                &bytes
            ),
            Err(Error::Encoding)
        );
    }

    #[test]
    fn signature_capacity() {
        let pk = PublicKey::from_bytes(&[3; 32]);
        let mut records: Vec<_> = (0..128)
            .map(|i| Record {
                user_op_hash: [i; 32],
                keys: vec![pk],
            })
            .collect();
        let h = header(&records);
        let mut bytes = encode_bridge(&h, &records).unwrap();
        assert_eq!(bytes.len(), 8672);
        assert!(
            reconstruct_statement(h.public_inputs_hash().unwrap(), program_id(), 1, &bytes).is_ok()
        );
        records[127].keys.push(pk);
        assert_eq!(encode_bridge(&h, &records), Err(Error::Length));
        bytes[HEADER_BYTES + 127 * 65 + 32] = 2;
        bytes.extend(pk.to_bytes());
        assert_eq!(split_bridge(&bytes), Err(Error::Keys));
    }
}
