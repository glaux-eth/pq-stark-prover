use bridge::erc4337_glaux_v2::*;
use pq_hash::keccak256;
#[test]
fn per_op_path_depth() {
    let mut sig = PerOpSignature {
        header_hash: [1; 32],
        leaf_index: 0,
        scheme_id: SCHEME_ID,
        valid_until: 123,
        key_ids: vec![[2; 32]],
        path: vec![[3; 32]; 7],
    };
    assert_eq!(PerOpSignature::decode(&sig.encode().unwrap()).unwrap(), sig);
    sig.path.push([4; 32]);
    assert!(sig.encode().is_err());
    // Supply a canonical depth-eight encoding, which remains valid for v1.
    let deeper = bridge::erc4337_glaux_v1::PerOpSignature {
        header_hash: sig.header_hash,
        leaf_index: sig.leaf_index,
        scheme_id: sig.scheme_id,
        valid_until: sig.valid_until,
        key_ids: sig.key_ids,
        path: sig.path,
    };
    assert!(PerOpSignature::decode(&deeper.encode().unwrap()).is_err());
}

#[test]
fn compact_records() {
    assert_eq!(OP_TAG_V2, keccak256(b"glaux.stark.op.v2"));
    assert_eq!(SIG_TAG, keccak256(b"glaux.stark.sig.v1"));
    let mut keys = vec![
        pq_sig::keygen_from_seed([4; 32]).public_key,
        pq_sig::keygen_from_seed([9; 32]).public_key,
    ];
    keys.sort_by_key(|k| key_id(&k.to_bytes()));
    let records = [
        Record {
            user_op_hash: [1; 32],
            keys: keys[..1].to_vec(),
        },
        Record {
            user_op_hash: [2; 32],
            keys: keys.clone(),
        },
    ];
    let tree = BatchTree::new(&records.each_ref().map(|r| r.leaf().unwrap())).unwrap();
    let h = BatchHeader {
        version: 2,
        chain_id: 1,
        entry_point: [1; 20],
        aggregator: [2; 20],
        batch_seq: 1,
        prev_header_hash: [0; 32],
        op_count: 2,
        merkle_batch_root: tree.root(),
        valid_until: 123,
        program_id: [7; 32],
        da_commitment: [0; 32],
    };
    let b = encode_bridge(&h, &records).unwrap();
    assert_eq!(
        h.public_inputs_hash().unwrap(),
        keccak256(&b[..HEADER_BYTES])
    );
    assert_eq!(b.len(), 352 + 66 + 99);
    assert_eq!(decode_bridge(&b).unwrap(), (h.clone(), records.to_vec()));
    let verify = |x: &[u8], scheme| {
        reconstruct_statement(h.public_inputs_hash().unwrap(), h.program_id, scheme, x)
    };
    let inputs = verify(&b, 3).unwrap().inputs;
    assert_eq!(inputs.len(), 3);
    assert_eq!(inputs[1].1, inputs[2].1);
    assert_eq!(inputs[1].0, keys[0]);
    assert_eq!(inputs[2].0, keys[1]);
    assert!(verify(&b, 2).is_err());
    for i in 0..b.len() {
        assert!(split_bridge(&b[..i]).is_err());
    }
    for i in [31, 352, 384, 385, 386, 418, 450, 451, 484] {
        let mut bad = b.clone();
        bad[i] ^= 1;
        assert!(verify(&bad, 3).is_err());
    }
    let mut bad = b.clone();
    bad[451..].rotate_left(33);
    assert!(decode_bridge(&bad).is_err());
    bad[451..].copy_within(0..33, 33);
    assert!(decode_bridge(&bad).is_err());
    let mut bad = b.clone();
    bad.push(0);
    assert!(decode_bridge(&bad).is_err());
    assert_eq!(split_bridge(&bad).unwrap(), (b.as_slice(), &[0][..]));
}
