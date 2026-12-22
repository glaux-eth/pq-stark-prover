use lean_sphincs_core::{keccak::*, *};

const RECORD: usize = PK_LEN + MSG_LEN + SIG_LEN;
const FIRST: &[u8; RECORD] = include_bytes!("vectors/key0_0.bin");

fn split(data: &[u8]) -> (&[u8; PK_LEN], &[u8; MSG_LEN], &[u8; SIG_LEN]) {
    let (pk, rest) = data.split_first_chunk().unwrap();
    let (msg, sig) = rest.split_first_chunk().unwrap();
    (pk, msg, sig.try_into().unwrap())
}

#[test]
fn evm_cases() {
    for case in [
        FIRST,
        include_bytes!("vectors/key0_1.bin"),
        include_bytes!("vectors/key1_2.bin"),
        include_bytes!("vectors/key1_3.bin"),
        include_bytes!("vectors/second_counter.bin"),
        include_bytes!("vectors/counter_fedcc9c1.bin"),
        include_bytes!("vectors/top_leaf_fffff.bin"),
        include_bytes!("vectors/top_leaf_aa555.bin"),
        include_bytes!("vectors/top_leaf_55aaa.bin"),
        include_bytes!("vectors/top_leaf_80000.bin"),
    ] {
        let (pk, msg, sig) = split(case);
        assert!(verify(pk, msg, sig));
        assert_eq!(
            verify_with_trace(pk, msg, sig).unwrap().permutations.len(),
            920
        );
    }
    let roots: &[u8; 21 * RECORD] = include_bytes!("vectors/root_bits.bin");
    for case in roots.as_chunks::<RECORD>().0.iter().chain([
        include_bytes!("vectors/sum_below_layer0.bin"),
        include_bytes!("vectors/sum_above_layer0.bin"),
        include_bytes!("vectors/sum_below_layer1.bin"),
        include_bytes!("vectors/sum_above_layer1.bin"),
        include_bytes!("vectors/sum_below_layer2.bin"),
        include_bytes!("vectors/sum_above_layer2.bin"),
    ]) {
        let (pk, msg, sig) = split(case);
        assert!(!verify(pk, msg, sig));
        assert!(verify_with_trace(pk, msg, sig).is_none());
    }
}

#[test]
fn tampering_and_domain_separation() {
    let (pk, msg, sig) = split(FIRST);
    let mut bad_pk = *pk;
    bad_pk[0] ^= 1;
    assert!(!verify(&bad_pk, msg, sig));
    let mut bad_msg = *msg;
    bad_msg[39] ^= 128;
    assert!(!verify(pk, &bad_msg, sig));
    for offset in [0, N, 2 * N, SIG_LEN - 1].into_iter().chain(
        [3760, 4664, 5568]
            .into_iter()
            .flat_map(|at| [at, at + 4, at + 4 + V * N]),
    ) {
        let mut bad = *sig;
        bad[offset] ^= 1;
        assert!(!verify(pk, msg, &bad), "accepted changed byte {offset}");
    }
    assert!(verify_with_pad(pk, msg, sig, DomainPad::Keccak256));
    assert!(!verify_with_pad(pk, msg, sig, DomainPad::Shake256));
    assert!(verify_with_trace_and_pad(pk, msg, sig, DomainPad::Shake256).is_none());
}

#[test]
fn complete_python_trace() {
    use CallTag::*;
    let (pk, msg, sig) = split(FIRST);
    let calls = verify_with_trace(pk, msg, sig).unwrap().permutations;
    assert_eq!(calls.len(), VERIFY_PERMUTATIONS);
    assert_eq!(
        calls.iter().filter(|p| p.block_index == 0).count(),
        VERIFY_HASHES
    );
    for (tag, count) in [
        (MessageDigest, 1),
        (ForsTree, 187),
        (ForsRoots, 3),
        (Encoding, 3),
        (WotsChain, 675),
        (WotsPublicKey, 21),
        (Hypertree, 30),
    ] {
        assert_eq!(calls.iter().filter(|p| p.tag == tag).count(), count);
    }
    let mut bytes = Vec::new();
    for (i, p) in calls.iter().enumerate() {
        if p.block_index == 0 {
            assert_eq!(p.pre_xor, [0; 25]);
        } else {
            assert_eq!(p.block_index, calls[i - 1].block_index + 1);
            assert_eq!(p.tag, calls[i - 1].tag);
            assert_eq!(p.pre_xor, calls[i - 1].output);
        }
        let mut state = p.pre_xor;
        absorb(&mut state, &p.block);
        assert_eq!(state, p.input);
        bytes.extend(
            p.input
                .into_iter()
                .chain(p.output)
                .flat_map(u64::to_le_bytes),
        );
    }
    let hash: String = hash256(&bytes, DomainPad::Keccak256)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        hash,
        "1240a7c7495bcea311b20a5579c5915e893ca6880ad96c69228925268ea47026"
    );
}

// ethereum/lean-sphincs b8baf1b, evm/sphincs.py and test_python_key0_0.
// Compare the raw first absorb block, independent of the Solidity ABI.
#[test]
fn b8baf1b_framing() {
    assert_eq!((N, LAYERS, K, A), (20, [5, 5, 20], 17, 10));
    assert_eq!((V, W, T), (40, 16, 375));
    assert_eq!((PK_LEN, MSG_LEN, SIG_LEN, SEED_LEN), (40, 40, 6772, 32));
    let (pk, msg, sig) = split(FIRST);
    let mut block = [0; 136];
    block[..20].copy_from_slice(&sig[..20]);
    block[20..60].copy_from_slice(pk);
    block[60..80].copy_from_slice(b"\x00\x12leanSPHINCS:160-v1");
    block[80..120].copy_from_slice(msg);
    block[120] = 0x01;
    block[135] = 0x80;
    let trace = verify_with_trace(pk, msg, sig).unwrap();
    assert_eq!(trace.permutations[0].tag, CallTag::MessageDigest);
    assert_eq!(trace.permutations[0].block, block);
}
