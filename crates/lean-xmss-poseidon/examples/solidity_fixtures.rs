//! Deterministic Solidity benchmark and KAT fixture generator for `GoldilocksPoseidon2W12`.
//!
//! Writes `kat.bin` (`H = 32` window KAT, `H = 10` KAT, and `H = 10` ablation-grade wrong
//! target-sum vectors) and `quorum-2of3.bin` (three distinct `H = 32` keys in a 128-leaf
//! Keccak-256 roster with `k = 1` and `k = 2` `2-of-3` signatures) under
//! `quorum/examples/direct-lean-xmss/fixtures/`.
//!
//! `cargo run --release --offline -p lean-xmss-poseidon --example solidity_fixtures`
#![forbid(unsafe_code)]

use lean_xmss_poseidon::{
    BASE, Counts, DIMENSION, GoldilocksPoseidon2W12, Profile, PublicKey, Signature, Stream,
    TARGET_SUM, VERIFIER_STEPS, VerifyError, Words, digit_sum, keygen_window, param_id, tweak,
    verify, verify_counted,
};
use pq_hash::keccak256;
use std::{array::from_fn, fs, path::Path};

type G = GoldilocksPoseidon2W12;
type Digest = <G as Profile>::Digest;
type Parameter = <G as Profile>::Parameter;
type Randomness = <G as Profile>::Randomness;

const ACTION_TAG_INPUT: &[u8] = b"glaux.quorum.direct.leanxmss.action.v1";
const ACTION_HASH_INPUT: &[u8] = b"example action hash";

fn policy_word(threshold: u32) -> [u8; 32] {
    let hi = (0x0100_0710_u128 << 96) | (u128::from(threshold) << 32);
    let lo = 1_u128 << 96;
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&hi.to_be_bytes());
    out[16..].copy_from_slice(&lo.to_be_bytes());
    out
}

fn action_digest(
    action_tag: &[u8; 32],
    roster_root: &[u8; 32],
    policy: &[u8; 32],
    action_hash: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = [0u8; 128];
    preimage[..32].copy_from_slice(action_tag);
    preimage[32..64].copy_from_slice(roster_root);
    preimage[64..96].copy_from_slice(policy);
    preimage[96..].copy_from_slice(action_hash);
    keccak256(&preimage)
}

fn walk_chain(
    parameter: &Parameter,
    epoch: u32,
    chain: u8,
    mut value: Digest,
    start_pos: u8,
    end_pos: u8,
) -> Digest {
    let mut counts = Counts::default();
    for pos in start_pos..end_pos {
        value = G::step(
            parameter,
            tweak::chain(epoch, chain, pos),
            &value,
            &mut counts,
        );
    }
    value
}

fn climb_merkle(
    parameter: &Parameter,
    epoch: u32,
    mut node: Digest,
    siblings: &[Digest],
) -> Digest {
    let mut counts = Counts::default();
    let mut index = u64::from(epoch);
    for (level, sibling) in (1u32..).zip(siblings) {
        let (left, right) = if index & 1 == 0 {
            (&node, sibling)
        } else {
            (sibling, &node)
        };
        index >>= 1;
        node = G::parent(
            parameter,
            tweak::tree(level, index as u32),
            left,
            right,
            &mut counts,
        );
    }
    node
}

/// Builds a signature whose WOTS chains genuinely climb to `pk.root` under `target_digit_sum`,
/// so only the `digit_sum == TARGET_SUM` check rejects it.
fn build_wrong_sum_signature(
    seed: &[u8; 32],
    pk: &PublicKey<G>,
    epoch: u32,
    path: &[Digest],
    message: &[u8; 32],
    target_digit_sum: u32,
) -> Signature<G> {
    let shape = [param_id::<G>(pk.height), epoch, 0].map(u32::to_be_bytes);
    let mut expand = Stream::new("lean-xmss/v1/master", &[seed, shape.as_flattened()]);
    let mut master = [0u8; 32];
    for word in master.as_chunks_mut::<4>().0 {
        *word = expand.next_u32().to_le_bytes();
    }
    let msg_tweak = tweak::message(pk.height, epoch);
    let mut counts = Counts::default();
    for attempt in 0u32..(1 << 20) {
        let context: [&[u8]; 4] = [
            &master,
            &epoch.to_be_bytes(),
            message,
            &attempt.to_be_bytes(),
        ];
        let randomness = Randomness::sample(&mut Stream::new("lean-xmss/v1/randomness", &context));
        let Some(digits) = G::encode(&pk.parameter, msg_tweak, &randomness, message, &mut counts)
            .filter(|d| digit_sum(d) == target_digit_sum)
        else {
            continue;
        };
        let epoch_be = epoch.to_be_bytes();
        let chains: [Digest; DIMENSION] = from_fn(|i| {
            let chain = i as u8;
            let chain_ctx: [&[u8]; 3] = [&master, &epoch_be, &[chain]];
            let secret = Digest::sample(&mut Stream::new("lean-xmss/v1/chain", &chain_ctx));
            walk_chain(&pk.parameter, epoch, chain, secret, 0, digits[i])
        });
        let ends: [Digest; DIMENSION] = from_fn(|i| {
            let chain = i as u8;
            walk_chain(&pk.parameter, epoch, chain, chains[i], digits[i], BASE - 1)
        });
        let leaf = G::leaf(&pk.parameter, tweak::leaf(epoch), &ends, &mut counts);
        assert_eq!(climb_merkle(&pk.parameter, epoch, leaf, path), pk.root);
        let sig = Signature {
            epoch,
            randomness,
            chains,
            path: path.to_vec(),
        };
        assert_eq!(verify(pk, message, &sig), Err(VerifyError::TargetSum));
        return sig;
    }
    panic!("failed to sample wrong-target-sum randomness");
}

fn main() {
    // 1. Single-signature KATs (H = 32 lifetime window + H = 10 + wrong-target-sum ablations).
    let (pk32, mut sk32) = keygen_window::<G>(&[0x11; 32], 32, 0xa5a5_a5a0, 3).unwrap();
    let msg32 = [0x42u8; 32];
    let sig32 = sk32.sign(0xa5a5_a5a5, &msg32).unwrap();
    assert_eq!(
        verify_counted(&pk32, &msg32, &sig32),
        Ok(Counts {
            message: 1,
            chain: VERIFIER_STEPS,
            leaf: 48,
            tree: 32,
        })
    );

    let (pk10, mut sk10) = keygen_window::<G>(&[0x22; 32], 10, 0x02a0, 3).unwrap();
    let msg10 = [0x24u8; 32];
    let sig10 = sk10.sign(0x02a5, &msg10).unwrap();
    assert_eq!(
        verify_counted(&pk10, &msg10, &sig10),
        Ok(Counts {
            message: 1,
            chain: VERIFIER_STEPS,
            leaf: 48,
            tree: 10,
        })
    );

    let bad_seed = [0x33u8; 32];
    let (bad_pk10, mut bad_sk10) = keygen_window::<G>(&bad_seed, 10, 5, 0).unwrap();
    let template_sig10 = bad_sk10.sign(5, &[0u8; 32]).unwrap();
    let bad_msg10 = [0x99u8; 32];
    let sig10_199 = build_wrong_sum_signature(
        &bad_seed,
        &bad_pk10,
        5,
        &template_sig10.path,
        &bad_msg10,
        TARGET_SUM - 1,
    );
    let sig10_201 = build_wrong_sum_signature(
        &bad_seed,
        &bad_pk10,
        5,
        &template_sig10.path,
        &bad_msg10,
        TARGET_SUM + 1,
    );

    let mut kat_bin = Vec::with_capacity(8_248);
    kat_bin.extend_from_slice(&pk32.to_bytes());
    kat_bin.extend_from_slice(&msg32);
    kat_bin.extend_from_slice(&sig32.to_bytes());
    kat_bin.extend_from_slice(&pk10.to_bytes());
    kat_bin.extend_from_slice(&msg10);
    kat_bin.extend_from_slice(&sig10.to_bytes());
    kat_bin.extend_from_slice(&bad_pk10.to_bytes());
    kat_bin.extend_from_slice(&bad_msg10);
    kat_bin.extend_from_slice(&sig10_199.to_bytes());
    kat_bin.extend_from_slice(&sig10_201.to_bytes());
    assert_eq!(kat_bin.len(), 8_248);

    // 2. ERC-8569 quorum fixture: 3 distinct H = 32 keys, k = 1 and k = 2 (2-of-3 Glaux core).
    let (q_pk0, mut q_sk0) = keygen_window::<G>(&[0xa0; 32], 32, 0x0001_0000, 3).unwrap();
    let (q_pk1, _q_sk1) = keygen_window::<G>(&[0xb1; 32], 32, 0xa5a5_a5a0, 3).unwrap();
    let (q_pk2, mut q_sk2) = keygen_window::<G>(&[0xc2; 32], 32, 0xffff_fff0, 3).unwrap();
    let q_pks = [q_pk0.to_bytes(), q_pk1.to_bytes(), q_pk2.to_bytes()];
    assert_ne!(q_pks[0], q_pks[1]);
    assert_ne!(q_pks[0], q_pks[2]);
    assert_ne!(q_pks[1], q_pks[2]);

    let mut tree = [[0u8; 32]; 256];
    for (idx, pk_bytes) in q_pks.iter().enumerate() {
        let mut leaf_preimage = Vec::with_capacity(1 + PublicKey::<G>::LEN);
        leaf_preimage.push(0x00);
        leaf_preimage.extend_from_slice(pk_bytes);
        tree[128 + idx] = keccak256(&leaf_preimage);
    }
    for idx in (1..128).rev() {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&tree[2 * idx]);
        pair[32..].copy_from_slice(&tree[2 * idx + 1]);
        tree[idx] = keccak256(&pair);
    }
    let roster_root = tree[1];
    let action_tag = keccak256(ACTION_TAG_INPUT);
    let action_hash = keccak256(ACTION_HASH_INPUT);
    let digest_1 = action_digest(&action_tag, &roster_root, &policy_word(1), &action_hash);
    let digest_2 = action_digest(&action_tag, &roster_root, &policy_word(2), &action_hash);

    // Distinct one-time epochs across all signatures of key 0.
    let sig_k1_0 = q_sk0.sign(0x0001_0001, &digest_1).unwrap();
    let sig_k2_0 = q_sk0.sign(0x0001_0003, &digest_2).unwrap();
    let sig_k2_2 = q_sk2.sign(0xffff_fff6, &digest_2).unwrap();
    assert!(verify(&q_pk0, &digest_1, &sig_k1_0).is_ok());
    assert!(verify(&q_pk0, &digest_2, &sig_k2_0).is_ok());
    assert!(verify(&q_pk2, &digest_2, &sig_k2_2).is_ok());

    let mut quorum_bin = Vec::with_capacity(7_804);
    quorum_bin.extend_from_slice(&action_hash);
    quorum_bin.extend_from_slice(&roster_root);
    for pk_bytes in &q_pks {
        quorum_bin.extend_from_slice(pk_bytes);
    }
    quorum_bin.extend_from_slice(&sig_k1_0.to_bytes());
    quorum_bin.extend_from_slice(&sig_k2_0.to_bytes());
    quorum_bin.extend_from_slice(&sig_k2_2.to_bytes());
    assert_eq!(quorum_bin.len(), 7_804);

    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../quorum/examples/direct-lean-xmss/fixtures");
    fs::create_dir_all(&fixtures_dir).unwrap();
    let kat_path = fixtures_dir.join("kat.bin");
    let quorum_path = fixtures_dir.join("quorum-2of3.bin");
    fs::write(&kat_path, &kat_bin).unwrap();
    fs::write(&quorum_path, &quorum_bin).unwrap();

    println!("wrote {} ({} B)", kat_path.display(), kat_bin.len());
    println!("wrote {} ({} B)", quorum_path.display(), quorum_bin.len());
}
