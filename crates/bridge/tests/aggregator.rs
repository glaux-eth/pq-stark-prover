use bridge::erc4337_glaux_v1::*;
use pq_hash::keccak256;
use pq_sig::PublicKey;

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
fn op() -> Operation {
    let mut nonce = [0; 32];
    nonce[31] = 7;
    Operation {
        user_op_hash: [0xaa; 32],
        sender: bytes("1000000000000000000000000000000000000001"),
        nonce,
    }
}
fn header(root: Digest, n: usize) -> BatchHeader {
    BatchHeader {
        version: 1,
        chain_id: 1,
        entry_point: bytes("0000000071727De22E5E9d8BAf0edAc6f37da032"),
        aggregator: bytes("2000000000000000000000000000000000000002"),
        batch_seq: 1,
        prev_header_hash: [0; 32],
        op_count: n as u32,
        merkle_batch_root: root,
        valid_until: 1800000000,
        program_id: [0xbb; 32],
        da_commitment: [0; 32],
    }
}

#[test]
fn aggregator_golden_vectors() {
    assert_eq!(OP_TAG, keccak256(b"glaux.stark.op.v1"));
    assert_eq!(HEADER_TAG, keccak256(b"glaux.stark.header.v1"));
    assert_eq!(SIG_TAG, keccak256(b"glaux.stark.sig.v1"));
    assert_eq!(
        OP_TAG,
        bytes("04ec13d38610de185d93c0cfbd7703ab6a4b33d4c0880dc57dd0bf893c74d556")
    );
    assert_eq!(
        HEADER_TAG,
        bytes("f27cef9d1f288cfb44b1a880e1436a431dbeaa6496184b69d097fac8ce027244")
    );
    assert_eq!(
        SIG_TAG,
        bytes("5c4a29bde8a8773b7fc28ec23016a7228d456ae6874d6258a3f6625b23cbbcd1")
    );
    let ids = [key_id(&[0x11; 32]), key_id(&[0x22; 32])];
    assert_eq!(
        ids[0],
        bytes("b569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816")
    );
    assert_eq!(
        ids[1],
        bytes("c4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59")
    );
    let set = key_set_hash(&ids).unwrap();
    assert_eq!(
        set,
        bytes("8c0b79a1edacbef7a2b7192b469e2ce0291a8e1ed64edd247a9d562c7f878ea5")
    );
    assert_eq!(
        op_digest(op().user_op_hash, set),
        bytes("0d181974b103203cd63366ac72469c87addf32f82a5bc45eb136cfd71cedb69a")
    );
    let leaf = op_leaf(&op(), SCHEME_ID_SLH_DSA, &ids).unwrap();
    assert_eq!(
        leaf,
        bytes("138e9bf64ab59b1f0d4d55a9f0cd102c2735b598b52a98e8f52e78fc72267970")
    );
    let root = BatchTree::new(&[leaf]).unwrap().root();
    assert_eq!(
        root,
        bytes("6bd9db1064af993415473d805c33368c82c543b4a8bf19a103159fbeac535591")
    );
    assert_eq!(
        inner_node(root, [0; 32]),
        bytes("5e27d689a5c6593cf22203967b518d86fc59d2f2d2c77acdc29398896f6b5652")
    );
    let h = header(root, 1);
    let hash = h.hash_header().unwrap();
    assert_eq!(
        hash,
        bytes("94ef47d81c3d07dff36c36f01abad3f00106b1318b6ed693ab498cd6fb8c8954")
    );
    // Independent ABI encodings from Foundry's cast abi-encode.
    assert_eq!(
        h.public_inputs_hash().unwrap(),
        bytes("647e393512361def4af44bd6e3ad0d8bf1773ae0a80eae348ae6a4af1008e162")
    );
    let sig = PerOpSignature {
        header_hash: hash,
        leaf_index: 0,
        scheme_id: 1,
        valid_until: h.valid_until,
        key_ids: ids.to_vec(),
        path: vec![],
    };
    let encoded = sig.encode().unwrap();
    assert_eq!(
        keccak256(&encoded),
        bytes("3ba6ff841cfec20af8659f1404cd68770169f3a61b7ad18498cb00b2e409e446")
    );
    for offset in [32, 64, 96, 159, 191, 223, 319] {
        let mut bad = encoded.clone();
        bad[offset] ^= 1;
        assert!(PerOpSignature::decode(&bad).is_err());
    }
    assert!(PerOpSignature::decode(&[encoded, vec![0; 32]].concat()).is_err());
}

fn records(n: usize) -> Vec<Record> {
    (0..n)
        .map(|i| {
            let mut op = op();
            op.nonce[0] = i as u8;
            let mut keys: Vec<_> = (0..1 + i % 2)
                .map(|j| {
                    let mut pk = [(2 * i + j + 1) as u8; 33];
                    pk[0] = 0xa2;
                    PublicKey::from_bytes(&pk).unwrap()
                })
                .collect();
            keys.sort_by_key(|pk| key_id(&pk.to_bytes()));
            Record { op, keys }
        })
        .collect()
}
#[test]
fn batches_and_openings() {
    for n in [1, 2, 3, 4, 16] {
        let records = records(n);
        let leaves: Vec<_> = records.iter().map(|r| r.leaf().unwrap()).collect();
        let tree = BatchTree::new(&leaves).unwrap();
        let h = header(tree.root(), n);
        if n == 3 {
            assert_eq!(tree.opening(2).unwrap()[0], [0; 32]);
        }
        assert!(tree.opening(n).is_err());
        let bridge = encode_bridge(&h, &records).unwrap();
        assert_eq!(bridge.len(), 352 + 118 * n + 33 * (n / 2));
        assert_eq!(
            decode_bridge(&bridge).unwrap(),
            (h.clone(), records.clone())
        );
        let statement =
            reconstruct_statement(h.public_inputs_hash().unwrap(), h.program_id, 3, &bridge)
                .unwrap();
        let mut expected = Vec::new();
        for (i, r) in records.iter().enumerate() {
            let ids = r.key_ids();
            let digest = op_digest(r.op.user_op_hash, key_set_hash(&ids).unwrap());
            expected.extend(r.keys.iter().map(|pk| (*pk, digest)));
            let path = tree.opening(i).unwrap();
            BatchTree::verify(tree.root(), n, i, leaves[i], &path).unwrap();
            assert!(BatchTree::verify(tree.root(), n, i, [0; 32], &path).is_err());
            let sig = PerOpSignature {
                header_hash: h.hash_header().unwrap(),
                leaf_index: i as u32,
                scheme_id: 3,
                valid_until: h.valid_until,
                key_ids: ids,
                path,
            };
            assert_eq!(PerOpSignature::decode(&sig.encode().unwrap()).unwrap(), sig);
        }
        assert_eq!(statement.inputs, expected);
    }
}
#[test]
fn reject_tampering() {
    let mut records = records(2);
    let tree = BatchTree::new(&[records[0].leaf().unwrap(), records[1].leaf().unwrap()]).unwrap();
    let h = header(tree.root(), 2);
    let bridge = encode_bridge(&h, &records).unwrap();
    let hash = h.public_inputs_hash().unwrap();
    let check = |data: &[u8]| reconstruct_statement(hash, h.program_id, 3, data);
    for scheme in [0, 1, 2, 4] {
        assert_eq!(
            reconstruct_statement(hash, h.program_id, scheme, &bridge),
            Err(Error::Scheme)
        );
    }
    assert!(reconstruct_statement(hash, [1; 32], 3, &bridge).is_err());
    assert!(reconstruct_statement([0; 32], h.program_id, 3, &bridge).is_err());
    for i in [
        0,
        64,
        160,
        256,
        351,
        352,
        384,
        404,
        436,
        437,
        438,
        bridge.len() - 1,
    ] {
        let mut bad = bridge.clone();
        bad[i] ^= 1;
        assert!(check(&bad).is_err());
    }
    for i in 0..bridge.len() {
        assert!(check(&bridge[..i]).is_err());
    }
    let mut bad = bridge.clone();
    bad.push(0);
    assert!(check(&bad).is_err());
    let last = bridge.len() - 66;
    let mut bad = bridge.clone();
    bad[last..].rotate_left(33);
    assert_eq!(check(&bad), Err(Error::Keys));
    bad.copy_within(last..last + 33, last + 33);
    assert_eq!(check(&bad), Err(Error::Keys));
    records[1].keys.reverse();
    assert_eq!(encode_bridge(&h, &records), Err(Error::Keys));
}

#[test]
fn verify_reconstructed_signature() {
    use bridge::StatementBridge;
    let keypair = pq_sig::keygen_from_seed([0x19; 32]);
    let record = Record {
        op: op(),
        keys: vec![keypair.public_key],
    };
    let digest = op_digest(
        record.op.user_op_hash,
        key_set_hash(&record.key_ids()).unwrap(),
    );
    let sig = keypair.sign(&digest);
    let h = header(leaf_node(record.leaf().unwrap()), 1);
    let encoded = encode_bridge(&h, &[record]).unwrap();
    let statement = Erc4337GlauxV1::reconstruct_statement(
        h.public_inputs_hash().unwrap(),
        h.program_id,
        SCHEME_ID_P2SPX_C_GL8_128S,
        &encoded,
    )
    .unwrap();
    let [(pk, msg)] = statement.inputs.as_slice() else {
        panic!("expected one signer")
    };
    assert_eq!(pq_sig::verify_counting(pk, msg, &sig), (Ok(()), 2042));
}
