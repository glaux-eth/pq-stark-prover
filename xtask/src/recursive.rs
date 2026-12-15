use bridge::erc4337_glaux_v2::*;

use recursion::*;
use stark_core::sig::{SigProof, preprocess, prove_sig};
use std::fs;
fn finish<const M: usize>(
    children: &[SigProof],
    pairs: &[[air::PublicSlot; 4]],
    mut bridge: Vec<u8>,
) {
    let pairs = pairs.try_into().unwrap();
    let cache = preprocess_l1::<M>().unwrap();
    let proof = prove_l1::<M>(children.try_into().unwrap(), pairs, &cache).unwrap();
    verify_l1::<M>(&cache.key(), &public_inputs(pairs), &proof).unwrap();
    drop(cache);
    if M == 4 {
        fs::create_dir_all("vectors/v2").unwrap();
        fs::write("vectors/v2/n16.l1", proof.to_bytes()).unwrap();
    }
    let public_inputs_hash = pq_hash::keccak256(&bridge[..HEADER_BYTES]);
    bridge.extend(wrap::prove_wrap(pairs, public_inputs_hash, &proof).unwrap());
    check::<M>(&bridge, 4 * M);
    fs::create_dir_all("vectors/v2").unwrap();
    fs::write(format!("vectors/v2/n{}.bin", 4 * M), bridge).unwrap();
}
fn check<const M: usize>(bytes: &[u8], expected: usize) {
    let (bridge, wire) = split_bridge(bytes).unwrap();
    let public_inputs_hash = pq_hash::keccak256(&bridge[..HEADER_BYTES]);
    let st = reconstruct_statement(public_inputs_hash, program_id(), 3, bridge).unwrap();
    let mut inputs = st.inputs;
    let count = inputs.len();
    assert_eq!(count, expected);
    inputs.resize(4 * M, *inputs.last().unwrap());
    for (i, r) in decode_bridge(bridge).unwrap().1.iter().enumerate() {
        assert_eq!(r.user_op_hash, super::vectors::operation(i).user_op_hash);
    }
    let pairs = inputs.as_chunks::<4>().0.try_into().unwrap();
    let start = std::time::Instant::now();
    wrap::verify_wrap::<M>(pairs, public_inputs_hash, wire).unwrap();
    println!(
        "N={} wire={} total={} verify={:?}",
        count,
        wire.len(),
        bytes.len(),
        start.elapsed()
    );
}
pub fn generate() {
    if let Some(flag) = std::env::args().nth(2) {
        assert_eq!(flag, "--check");
        let padded = fs::read("vectors/v2/n5.bin").unwrap();
        let (bridge, _) = split_bridge(&padded).unwrap();
        let (_, records) = decode_bridge(bridge).unwrap();
        assert_eq!(
            records.iter().map(|r| r.keys.len()).collect::<Vec<_>>(),
            [1, 1, 1, 2]
        );
        check::<4>(&padded, 5);
        check::<4>(&fs::read("vectors/v2/n16.bin").unwrap(), 16);
        check::<16>(&fs::read("vectors/v2/n64.bin").unwrap(), 64);
        check::<32>(&fs::read("vectors/v2/n128.bin").unwrap(), 128);
        return;
    }

    padded();
    let kp = pq_sig::keygen_from_seed([66; 32]);
    let cache = preprocess::<4>().unwrap();
    let mut records = Vec::new();
    let mut children = Vec::new();
    let mut pairs = Vec::new();
    for j in 1..=32 {
        let chunk = core::array::from_fn::<_, 4, _>(|_| {
            let op = super::vectors::operation(records.len());
            let r = Record {
                user_op_hash: op.user_op_hash,
                keys: vec![kp.public_key],
            };
            let msg = op_digest(r.user_op_hash, key_set_hash(&r.key_ids()).unwrap());
            records.push(r);
            (kp.public_key, msg)
        });
        let sigs = chunk.map(|(_, msg)| kp.sign(&msg));
        children.push(prove_sig(&cache, &chunk, &sigs).unwrap());
        pairs.push(chunk);
        println!("child {j}");
        if matches!(j, 4 | 16 | 32) {
            let bridge = encode(&records);
            match j {
                4 => finish::<4>(&children, &pairs, bridge),
                16 => finish::<16>(&children, &pairs, bridge),
                _ => finish::<32>(&children, &pairs, bridge),
            }
        }
    }
}

fn encode(records: &[Record]) -> Vec<u8> {
    let leaves: Vec<_> = records.iter().map(|r| r.leaf().unwrap()).collect();
    let h = BatchHeader {
        version: HEADER_VERSION,
        chain_id: 1,
        entry_point: [0x11; 20],
        aggregator: [0x22; 20],
        batch_seq: 1,
        prev_header_hash: [0; 32],
        op_count: records.len() as u32,
        merkle_batch_root: BatchTree::new(&leaves).unwrap().root(),
        valid_until: 1800000000,
        program_id: program_id(),
        da_commitment: [0; 32],
    };
    encode_bridge(&h, records).unwrap()
}

// The last operation crosses a child boundary. The CLI must pad the
// fifth slot through slot 16 and reuse the fully repeated child.
fn padded() {
    let a = pq_sig::keygen_from_seed([66; 32]);
    let b = pq_sig::keygen_from_seed([67; 32]);
    let mut records = Vec::new();
    let mut signatures = Vec::new();
    for i in 0..4 {
        let mut keys = vec![&a];
        if i == 3 {
            keys.push(&b);
        }
        keys.sort_by_key(|kp| key_id(&kp.public_key.to_bytes()));
        let r = Record {
            user_op_hash: super::vectors::operation(i).user_op_hash,
            keys: keys.iter().map(|kp| kp.public_key).collect(),
        };
        let msg = op_digest(r.user_op_hash, key_set_hash(&r.key_ids()).unwrap());
        for kp in keys {
            signatures.extend(kp.sign(&msg).to_bytes());
        }
        records.push(r);
    }
    fs::create_dir_all("target").unwrap();
    fs::create_dir_all("vectors/v2").unwrap();
    fs::write("target/padded.bridge", encode(&records)).unwrap();
    fs::write("target/padded.sigs", signatures).unwrap();
    let status = std::process::Command::new("cargo")
        .args([
            "run",
            "--release",
            "--offline",
            "-p",
            "pqsp-cli",
            "--",
            "prove-recursive",
            "--bridge",
            "target/padded.bridge",
            "--signatures",
            "target/padded.sigs",
            "--out",
            "vectors/v2/n5.bin",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    check::<4>(&fs::read("vectors/v2/n5.bin").unwrap(), 5);
}
