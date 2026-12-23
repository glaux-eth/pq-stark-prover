use std::time::Instant;

use lean_sphincs_air::{DomainPad, LeanSphincsProof, PUBLIC_INPUTS_LEN, public_words};
use lean_sphincs_core::{
    LAYERS, MSG_LEN, N, PK_LEN, SIG_LEN, T, V, keccak, verify, verify_with_pad,
};
use lean_sphincs_quorum::*;
use lean_sphincs_recursion::{BatchStatement, L1a, Profile, bridge_gate, lean_sphincs_union_bits};
use pq_field::{Fp, P};
use pq_hash::keccak256;
use stark_core::Air;

const EF_RECORD: usize = PK_LEN + MSG_LEN + SIG_LEN;
const EF_KEY0_0: &[u8; EF_RECORD] =
    include_bytes!("../../lean-sphincs-core/tests/vectors/key0_0.bin");
const EF_KEY1_2: &[u8; EF_RECORD] =
    include_bytes!("../../lean-sphincs-core/tests/vectors/key1_2.bin");
const EF_TOP_FFFFF: &[u8; EF_RECORD] =
    include_bytes!("../../lean-sphincs-core/tests/vectors/top_leaf_fffff.bin");
const EF_TOP_80000: &[u8; EF_RECORD] =
    include_bytes!("../../lean-sphincs-core/tests/vectors/top_leaf_80000.bin");

fn split_ef(record: &[u8; EF_RECORD]) -> (&[u8; PK_LEN], &[u8; MSG_LEN], &[u8; SIG_LEN]) {
    let (pk, rest) = record.split_first_chunk().unwrap();
    let (msg, sig) = rest.split_first_chunk().unwrap();
    (pk, msg, sig.try_into().unwrap())
}

/// Test-only synthetic `leanSPHINCS-160` (`DomainPad::Shake256`) signer over an
/// arbitrary 40-byte message, following `lean-sphincs-air/tests/common/mod.rs`.
///
/// Uses zero FORS openings, zero lower-layer chain starts, and zero Merkle
/// siblings to construct a cryptographically valid 6,772-byte signature and its
/// matching 40-byte public key (`pk.seed || pk.root`) for multi-signer tests.
/// Never used outside tests.
fn synthetic_shake_sign(seed_tag: u8, msg: &[u8; MSG_LEN]) -> ([u8; PK_LEN], [u8; SIG_LEN]) {
    let pad = DomainPad::Shake256;
    let mut pk_seed = [0u8; N];
    for (i, b) in pk_seed.iter_mut().enumerate() {
        *b = seed_tag.wrapping_mul(17).wrapping_add(i as u8);
    }

    let th = |layer: u8,
              tree: u32,
              adrs_type: u8,
              leaf: u32,
              w2: u32,
              w3: u32,
              data: &[u8]|
     -> [u8; N] {
        let mut buf = Vec::with_capacity(N + 22 + data.len());
        buf.extend_from_slice(&pk_seed);
        let mut adrs = [0u8; 22];
        adrs[0] = layer;
        adrs[1..9].copy_from_slice(&u64::from(tree).to_be_bytes());
        adrs[9] = adrs_type;
        if adrs_type != 2 {
            adrs[10..14].copy_from_slice(&leaf.to_be_bytes());
        }
        adrs[14..18].copy_from_slice(&w2.to_be_bytes());
        adrs[18..22].copy_from_slice(&w3.to_be_bytes());
        buf.extend_from_slice(&adrs);
        buf.extend_from_slice(data);
        *keccak::hash256(&buf, pad).first_chunk().unwrap()
    };

    let find_counter = |layer: u8, tree: u32, leaf: u32, message: [u8; N]| -> (u32, [usize; V]) {
        let mut encoded = [0u8; N + 4];
        encoded[..N].copy_from_slice(&message);
        for counter in 0u32.. {
            encoded[N..].copy_from_slice(&counter.to_be_bytes());
            let hash = th(layer, tree, 7, leaf, 0, 0, &encoded);
            let digits: [usize; V] =
                core::array::from_fn(|i| usize::from((hash[i / 2] >> (4 * (1 - i % 2))) & 15));
            if digits.iter().sum::<usize>() == T {
                return (counter, digits);
            }
        }
        unreachable!("WOTS+C counter always exists")
    };

    // Derive a deterministic, distinct hypertree root by running the top WOTS+C
    // chain on layer 2, leaf 0 with all-zero chain starts (digits = 0..15) and
    // climbing 20 zero siblings; the actual message-dependent counters and top
    // WOTS+C starts are then solved against this fixed root.
    let top_leaf: u32 = 0x55aaa;
    let mut top_ends = [[0u8; N]; V];
    for (j, end) in top_ends.iter_mut().enumerate() {
        let mut v = [0u8; N];
        for step in 0..15u32 {
            v = th(2, 0, 0, top_leaf, j as u32, step, &v);
        }
        *end = v;
    }
    let mut pk_root = th(2, 0, 1, top_leaf, 0, 0, top_ends.as_flattened());
    let mut idx = top_leaf as usize;
    for level in 0..LAYERS[2] {
        let mut pair = [0u8; 2 * N];
        if idx & 1 == 0 {
            pair[..N].copy_from_slice(&pk_root);
        } else {
            pair[N..].copy_from_slice(&pk_root);
        }
        idx >>= 1;
        pk_root = th(2, 0, 2, 0, (level + 1) as u32, idx as u32, &pair);
    }

    let mut pk = [0u8; PK_LEN];
    pk[..N].copy_from_slice(&pk_seed);
    pk[N..].copy_from_slice(&pk_root);

    // Search for R (20 bytes) such that digest selects top_leaf on layer 2
    // (tree_layer0 >> 10 == top_leaf) so the top WOTS+C key matches pk_root.
    const MD: usize = (17 * 10usize).div_ceil(8);
    let mut r = [0u8; N];
    let mut digest = [0u8; 32];
    let mut full_index = 0u32;
    for attempt in 0u32.. {
        r[16..20].copy_from_slice(&attempt.to_be_bytes());
        let mut framed = [0u8; N + PK_LEN + 20 + MSG_LEN];
        framed[..N].copy_from_slice(&r);
        framed[N..N + PK_LEN].copy_from_slice(&pk);
        framed[N + PK_LEN..N + PK_LEN + 20].copy_from_slice(lean_sphincs_core::FRAME);
        framed[N + PK_LEN + 20..].copy_from_slice(msg);
        digest = keccak::hash256(&framed, pad);
        let tree = u32::from_be_bytes(*digest[MD..].first_chunk().unwrap()) & ((1 << 25) - 1);
        full_index = (tree << 5) | u32::from(digest[MD + 4] & 31);
        if (full_index >> 10) == top_leaf {
            break;
        }
    }

    let mut sig = [0u8; SIG_LEN];
    sig[..N].copy_from_slice(&r);

    // Compute FORS root from all-zero FORS openings.
    let mut fors_roots = [[0u8; N]; 17];
    let pos0_tree = full_index >> LAYERS[0];
    let pos0_leaf = full_index & ((1 << LAYERS[0]) - 1);
    for (c, root_out) in fors_roots.iter_mut().enumerate() {
        let s = (c * 10..(c + 1) * 10).fold(0usize, |v, i| {
            (v << 1) | usize::from((digest[i / 8] >> (7 - i % 8)) & 1)
        });
        let mut fidx = (c << 10) | s;
        let mut val = th(0, pos0_tree, 3, pos0_leaf, 0, fidx as u32, &[0u8; N]);
        for level in 0..10usize {
            let mut pair = [0u8; 2 * N];
            if fidx & 1 == 0 {
                pair[..N].copy_from_slice(&val);
            } else {
                pair[N..].copy_from_slice(&val);
            }
            fidx >>= 1;
            val = th(
                0,
                pos0_tree,
                3,
                pos0_leaf,
                (level + 1) as u32,
                fidx as u32,
                &pair,
            );
        }
        *root_out = val;
    }
    let mut value = th(0, pos0_tree, 4, pos0_leaf, 0, 0, fors_roots.as_flattened());

    let mut at = N + 17 * 11 * N;
    let mut cur_index = full_index;
    for (layer, height) in LAYERS.into_iter().enumerate() {
        let tree = cur_index >> height;
        let leaf = cur_index & ((1 << height) - 1);
        let (counter, digits) = find_counter(layer as u8, tree, leaf, value);
        sig[at..at + 4].copy_from_slice(&counter.to_be_bytes());
        let starts_at = at + 4;
        if layer < 2 {
            // Lower layers: zero starts, compute WOTS+C public key and climb zero siblings.
            let mut ends = [[0u8; N]; V];
            for (j, end) in ends.iter_mut().enumerate() {
                let mut v = [0u8; N];
                for step in digits[j]..15 {
                    v = th(layer as u8, tree, 0, leaf, j as u32, step as u32, &v);
                }
                *end = v;
            }
            let mut node = th(layer as u8, tree, 1, leaf, 0, 0, ends.as_flattened());
            let mut lidx = leaf as usize;
            for level in 0..height {
                let mut pair = [0u8; 2 * N];
                if lidx & 1 == 0 {
                    pair[..N].copy_from_slice(&node);
                } else {
                    pair[N..].copy_from_slice(&node);
                }
                lidx >>= 1;
                node = th(
                    layer as u8,
                    tree,
                    2,
                    0,
                    (level + 1) as u32,
                    lidx as u32,
                    &pair,
                );
            }
            value = node;
        } else {
            // Top layer: advance zero start by `digits[j]` steps so remaining `digits[j]..15`
            // steps land on `top_ends[j]` and reconstruct `pk_root`.
            for (j, &d) in digits.iter().enumerate() {
                let mut v = [0u8; N];
                for step in 0..d {
                    v = th(2, 0, 0, top_leaf, j as u32, step as u32, &v);
                }
                sig[starts_at + j * N..starts_at + (j + 1) * N].copy_from_slice(&v);
            }
        }
        at += 4 + V * N + height * N;
        cur_index = tree;
    }

    assert!(verify_with_pad(&pk, msg, &sig, pad));
    (pk, sig)
}

#[test]
fn roster_leaf_domain_separation_and_cross_scheme_rejection() {
    let mut pk40_a = [0u8; PK_LEN];
    for (i, b) in pk40_a.iter_mut().enumerate() {
        *b = (i as u8).wrapping_add(1);
    }
    let pk32: [u8; 32] = pk40_a[..32].try_into().unwrap();
    let mut pk40_zero_tail = [0u8; PK_LEN];
    pk40_zero_tail[..32].copy_from_slice(&pk32);

    // Explicit domain separation between SCHEME_ID = 0x02 (leanSPHINCS-160)
    // and SCHEME_ID = 0x01 (SLH-DSA) at every Merkle object level.
    assert_ne!(SCHEME_ID_LEAN_SPHINCS, SCHEME_ID_SLH_DSA);
    assert_ne!(LEAN_KEY_ID_TAG, SLH_KEY_ID_TAG);
    assert_ne!(LEAN_OCCUPIED_LEAF_TAG, SLH_OCCUPIED_LEAF_TAG);
    assert_ne!(LEAN_NODE_TAG, SLH_NODE_TAG);
    assert_ne!(LEAN_EMPTY_LEAF_TAG, SLH_EMPTY_LEAF_TAG);

    let lean_id = key_id(&pk40_zero_tail);
    let slh_id = slh_dsa_key_id_v1(&pk32);
    assert_ne!(
        lean_id, slh_id,
        "40B key with zero tail must not collide with 32B SLH key ID"
    );
    assert_ne!(
        occupied_leaf(lean_id, 1),
        slh_dsa_occupied_leaf_v1(lean_id, 1),
        "occupied leaves must be domain-separated even on identical key_id"
    );
    assert_ne!(
        empty_leaf(),
        slh_dsa_empty_leaf_v1(),
        "empty leaves must be domain-separated"
    );
    assert_ne!(
        node(lean_id, slh_id),
        slh_dsa_node_v1(lean_id, slh_id),
        "internal nodes must be domain-separated"
    );

    // Sensitivity to the final 8 bytes (pk[32..40]) guards against 32-byte truncation.
    let mut pk40_tail_diff = pk40_a;
    pk40_tail_diff[39] ^= 0x01;
    assert_ne!(key_id(&pk40_a), key_id(&pk40_tail_diff));

    // Checked key parser and cross-scheme key-length rejection.
    assert_eq!(
        key_id_checked(SCHEME_ID_LEAN_SPHINCS, &pk40_a),
        Ok(key_id(&pk40_a))
    );
    assert_eq!(
        key_id_checked(SCHEME_ID_SLH_DSA, &pk32),
        Err(KeyEncodingError::UnsupportedScheme(SCHEME_ID_SLH_DSA))
    );
    assert_eq!(
        key_id_checked(SCHEME_ID_SLH_DSA, &pk40_a),
        Err(KeyEncodingError::UnsupportedScheme(SCHEME_ID_SLH_DSA))
    );
    assert_eq!(
        key_id_checked(0x00, &pk40_a),
        Err(KeyEncodingError::UnsupportedScheme(0x00))
    );
    assert_eq!(
        key_id_checked(0x03, &pk40_a),
        Err(KeyEncodingError::UnsupportedScheme(0x03))
    );
    for bad_len in [0usize, 31, 32, 39, 41, 64] {
        let bad_key = vec![0xab; bad_len];
        assert_eq!(
            key_id_checked(SCHEME_ID_LEAN_SPHINCS, &bad_key),
            Err(KeyEncodingError::InvalidLength {
                expected: PK_LEN,
                actual: bad_len,
            })
        );
    }

    // QuorumApproval checked constructor rejects 32-byte SLH-DSA key and wrong scheme.
    let dummy_sig = [0u8; SIG_LEN];
    assert_eq!(
        QuorumApproval::from_scheme_and_raw(
            SCHEME_ID_SLH_DSA,
            0,
            &pk32,
            1,
            MembershipPath::default(),
            dummy_sig,
        )
        .unwrap_err(),
        QuorumError::KeyEncoding(KeyEncodingError::UnsupportedScheme(SCHEME_ID_SLH_DSA))
    );
    assert_eq!(
        QuorumApproval::from_scheme_and_raw(
            SCHEME_ID_LEAN_SPHINCS,
            0,
            &pk32,
            1,
            MembershipPath::default(),
            dummy_sig,
        )
        .unwrap_err(),
        QuorumError::KeyEncoding(KeyEncodingError::InvalidLength {
            expected: PK_LEN,
            actual: 32,
        })
    );
}

#[test]
fn sorted_roster_invariants_and_negative_cases() {
    let make_pk = |tag: u8| -> [u8; PK_LEN] {
        let mut pk = [tag; PK_LEN];
        pk[39] = tag.wrapping_mul(3).wrapping_add(1);
        pk
    };
    let members: Vec<LeanMember> = (1u8..=8)
        .map(|i| LeanMember {
            public_key: make_pk(i),
            weight: 1,
        })
        .collect();
    let roster_a = LeanRoster::new(&members).unwrap();
    let mut reversed = members.clone();
    reversed.reverse();
    let roster_b = LeanRoster::new(&reversed).unwrap();

    // Deterministic root invariant to input ordering.
    assert_eq!(roster_a.root(), roster_b.root());
    assert_eq!(roster_a.root_bytes(), roster_b.root_bytes());
    assert_eq!(
        roster_a.erc8569_root_commitment(),
        keccak256(&roster_a.root_bytes())
    );

    // Strictly ascending canonical key_id order and valid paths.
    for pair in roster_a.members().windows(2) {
        assert!(pair[0].0 < pair[1].0);
    }
    for (idx, (id_bytes, member)) in roster_a.members().iter().enumerate() {
        let path = roster_a.path(id_bytes).unwrap();
        assert_eq!(usize::from(path.index), idx);
        let id = key_id(&member.public_key);
        assert!(path.verify(roster_a.root(), id, member.weight));
        // Out-of-range aliased index (index | 0x80) rejected.
        let mut aliased = path;
        aliased.index |= 0x80;
        assert!(!aliased.verify(roster_a.root(), id, member.weight));
        // Wrong weight rejected.
        assert!(!path.verify(roster_a.root(), id, 0));
        assert!(!path.verify(roster_a.root(), id, 2));
        // Tampered sibling rejected.
        let mut bad_sibling = path;
        bad_sibling.siblings[0][0] += Fp::ONE;
        assert!(!bad_sibling.verify(roster_a.root(), id, member.weight));
    }

    // Error cases: TooManyMembers, DuplicateId, ZeroWeight, DummyKeyEnrolled.
    let too_many: Vec<LeanMember> = (0u8..=128)
        .map(|i| LeanMember {
            public_key: make_pk(i),
            weight: 1,
        })
        .collect();
    assert_eq!(
        LeanRoster::new(&too_many).unwrap_err(),
        RosterError::TooManyMembers
    );

    assert_eq!(
        LeanRoster::new(&[members[0], members[0]]).unwrap_err(),
        RosterError::DuplicateId
    );
    assert_eq!(
        LeanRoster::new(&[LeanMember {
            public_key: make_pk(1),
            weight: 0,
        }])
        .unwrap_err(),
        RosterError::ZeroWeight
    );
    assert_eq!(
        LeanRoster::new(&[LeanMember {
            public_key: DUMMY_PK_40,
            weight: 1,
        }])
        .unwrap_err(),
        RosterError::DummyKeyEnrolled
    );

    // Policy reachability checks.
    let p_unweighted_ok = Policy::new(Mode::Unweighted, 16, 8, 1).unwrap();
    let p_unweighted_high = Policy::new(Mode::Unweighted, 16, 9, 1).unwrap();
    assert!(roster_a.meets_policy(p_unweighted_ok));
    assert!(!roster_a.meets_policy(p_unweighted_high));
    assert!(
        !LeanRoster::new(&[])
            .unwrap()
            .meets_policy(Policy::new(Mode::Unweighted, 16, 1, 1).unwrap())
    );

    let weighted_members: Vec<LeanMember> = (1u8..=17)
        .map(|i| LeanMember {
            public_key: make_pk(i),
            weight: if i == 17 { 5 } else { 1 },
        })
        .collect();
    let weighted_roster = LeanRoster::new(&weighted_members).unwrap();
    assert!(!weighted_roster.meets_policy(Policy::new(Mode::Unweighted, 16, 1, 1).unwrap()));
    assert!(weighted_roster.meets_policy(Policy::new(Mode::Weighted, 16, 20, 1).unwrap()));
    assert!(!weighted_roster.meets_policy(Policy::new(Mode::Weighted, 16, 21, 1).unwrap()));
}

#[test]
fn multi_signer_quorum_bridge_and_all_negative_guards() {
    let action_digest = keccak256(b"glaux.quorum.test.action.v1");
    let msg = calshr01_message(&action_digest);

    // Generate 8 distinct genuine leanSPHINCS-160 (SHAKE256) signers over the
    // exact same canonical "CALSHR01" || action_digest message, plus 1 outsider.
    let mut keypairs = Vec::new();
    for tag in 1u8..=8 {
        keypairs.push(synthetic_shake_sign(tag, &msg));
    }
    let (outsider_pk, outsider_sig) = synthetic_shake_sign(99, &msg);

    let members: Vec<LeanMember> = keypairs
        .iter()
        .map(|(pk, _)| LeanMember {
            public_key: *pk,
            weight: 1,
        })
        .collect();
    let roster = LeanRoster::new(&members).unwrap();
    let policy = Policy::new(Mode::Unweighted, 16, 5, 1).unwrap();
    let statement = QuorumStatement::new(
        roster.root_bytes(),
        action_digest,
        policy.to_bytes(),
        DomainPad::Shake256,
    );

    // Build 5-of-8 approvals in non-canonical input order to verify deterministic
    // canonical sorting and multi-L1a-group (group 0: 4 slots, group 1: 1 slot) bridging.
    let mut approvals = Vec::new();
    for (pk, sig) in keypairs.iter().take(5).rev() {
        let path = roster.path_for_pk(pk).unwrap();
        approvals.push(QuorumApproval::from_raw(path.index, *pk, 1, path, *sig));
    }

    let cert = QuorumBridgeVerifier::build_and_verify(statement, &approvals).unwrap();
    assert_eq!(cert.total_approvals, 5);
    assert_eq!(cert.total_weight, 5);
    assert_eq!(cert.groups.len(), 4);
    assert_eq!(cert.groups[0].active_count, 4);
    assert_eq!(cert.groups[1].active_count, 1);
    assert_eq!(cert.groups[2].active_count, 0);
    assert_eq!(cert.groups[3].active_count, 0);
    assert!(
        encode_hash(cert.groups[0].max_key_id) < encode_hash(cert.groups[1].min_key_id),
        "strict cross-group key_id monotonicity must hold"
    );

    // Every signer binding matches lean_sphincs_air::public_words word-for-word.
    for binding in &cert.bindings {
        assert_eq!(binding.l0_public_words.len(), PUBLIC_INPUTS_LEN);
        assert_eq!(
            binding.l0_public_words,
            public_words(&binding.public_key, &msg)
        );
        binding.verify(&statement).unwrap();
    }

    // L1b padded public words match BatchStatement::padded_words::<4>() identically.
    let pairs: Vec<_> = cert.bindings.iter().map(SignerBinding::pair).collect();
    let batch = BatchStatement {
        pad: DomainPad::Shake256,
        pairs: &pairs,
    };
    assert_eq!(cert.batch_public_inputs_hash, batch.public_inputs_hash());
    assert_eq!(
        cert.padded_l1b_public_words().unwrap(),
        batch.padded_words::<4>().unwrap()
    );
    assert_eq!(
        cert.groups[0].l1a_public_words.len(),
        L1a::PUBLIC_INPUTS_LEN
    );

    // Negative 1: Duplicate signer rejection (same signer repeated).
    let mut dup_approvals = approvals.clone();
    dup_approvals[1] = approvals[0].clone();
    assert_eq!(
        QuorumBridgeVerifier::build_and_verify(statement, &dup_approvals).unwrap_err(),
        QuorumError::DuplicateSignerIndex(approvals[0].signer_index)
    );

    // Negative 2: Unenrolled 40-byte key rejection (valid signature by outsider).
    let mut unenrolled = approvals.clone();
    unenrolled[0].public_key = outsider_pk;
    unenrolled[0].claim = SignatureClaim::RawSignature(Box::new(outsider_sig));
    assert_eq!(
        QuorumBridgeVerifier::build_and_verify(statement, &unenrolled).unwrap_err(),
        QuorumError::UnenrolledSigner {
            signer_index: unenrolled[0].signer_index,
        }
    );

    // Negative 3: Wrong action_digest rejection.
    let mut wrong_digest_stmt = statement;
    wrong_digest_stmt.action_digest[0] ^= 0x01;
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(wrong_digest_stmt, &approvals),
        Err(QuorumError::InvalidSignature { .. })
    ));

    // Negative 4: Wrong message_prefix ("CALSHR01" -> "CALSHR02") rejection.
    let mut wrong_prefix_stmt = statement;
    wrong_prefix_stmt.message_prefix = *b"CALSHR02";
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(wrong_prefix_stmt, &approvals),
        Err(QuorumError::InvalidSignature { .. })
    ));

    // Negative 5: Wrong policy_word (threshold higher than approvals, malformed reserved byte,
    // zero epoch, invalid version, invalid capacity).
    let higher_policy = Policy::new(Mode::Unweighted, 16, 6, 1).unwrap();
    let higher_stmt = QuorumStatement::new(
        roster.root_bytes(),
        action_digest,
        higher_policy.to_bytes(),
        DomainPad::Shake256,
    );
    assert_eq!(
        QuorumBridgeVerifier::build_and_verify(higher_stmt, &approvals).unwrap_err(),
        QuorumError::ThresholdNotMet {
            achieved: 5,
            required: 6,
        }
    );
    let mut bad_policy_stmt = statement;
    bad_policy_stmt.policy_word[31] = 1;
    assert_eq!(
        QuorumBridgeVerifier::build_and_verify(bad_policy_stmt, &approvals).unwrap_err(),
        QuorumError::InvalidPolicy(PolicyError::Reserved)
    );

    // Negative 6: Wrong roster_root, zero roster_root, and noncanonical Goldilocks limb (>= P).
    let mut wrong_root_stmt = statement;
    wrong_root_stmt.roster_root[47] ^= 0x01;
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(wrong_root_stmt, &approvals),
        Err(QuorumError::UnenrolledSigner { .. } | QuorumError::NoncanonicalRosterRoot)
    ));
    let mut zero_root_stmt = statement;
    zero_root_stmt.roster_root = [0u8; 48];
    assert_eq!(
        QuorumBridgeVerifier::build_and_verify(zero_root_stmt, &approvals).unwrap_err(),
        QuorumError::ZeroRosterRoot
    );
    let mut noncanon_root_stmt = statement;
    noncanon_root_stmt.roster_root[0..8].copy_from_slice(&P.to_be_bytes());
    assert_eq!(
        QuorumBridgeVerifier::build_and_verify(noncanon_root_stmt, &approvals).unwrap_err(),
        QuorumError::NoncanonicalRosterRoot
    );

    // Negative 7: Wrong DomainPad (Keccak256 vs Shake256).
    let mut wrong_pad_stmt = statement;
    wrong_pad_stmt.pad = DomainPad::Keccak256;
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(wrong_pad_stmt, &approvals),
        Err(QuorumError::InvalidSignature { .. })
    ));

    // Negative 8: Certificate tampering checks (reordered bindings, tampered digest, tampered policy).
    let mut swapped_cert = cert.clone();
    swapped_cert.bindings.swap(0, 1);
    assert_eq!(
        QuorumBridgeVerifier::verify_certificate(&swapped_cert).unwrap_err(),
        QuorumError::NonMonotonicKeyOrder
    );
    let mut bad_digest_cert = cert.clone();
    bad_digest_cert.certificate_digest[0] ^= 0x80;
    assert_eq!(
        QuorumBridgeVerifier::verify_certificate(&bad_digest_cert).unwrap_err(),
        QuorumError::CertificateDigestMismatch
    );
    let mut bad_policy_cert = cert.clone();
    bad_policy_cert.statement.policy_word =
        Policy::new(Mode::Unweighted, 16, 5, 2).unwrap().to_bytes();
    assert_eq!(
        QuorumBridgeVerifier::verify_certificate(&bad_policy_cert).unwrap_err(),
        QuorumError::BridgeDigestMismatch
    );

    // BridgeAir 8-leaf alignment check using all 8 enrolled signers.
    let all_eight: Vec<QuorumApproval> = keypairs
        .iter()
        .map(|(pk, sig)| {
            let path = roster.path_for_pk(pk).unwrap();
            QuorumApproval::from_raw(path.index, *pk, 1, path, *sig)
        })
        .collect();
    let cert8 = QuorumBridgeVerifier::build_and_verify(statement, &all_eight).unwrap();
    let bindings8: [SignerBinding; bridge_gate::N] = cert8.bindings.try_into().unwrap();
    let leaves = to_bridge_gate_leaves(&bindings8);
    assert!(leaves.iter().all(|l| l.scheme_id == SCHEME_ID_LEAN_SPHINCS));
    assert_eq!(leaves[0].pk_hash, keccak256(&bindings8[0].public_key));
    assert_eq!(leaves[0].msg_hash, keccak256(&msg));
}

#[test]
fn weighted_quorum_threshold_and_weight_enforcement() {
    let action_digest = keccak256(b"glaux.quorum.weighted.test.v1");
    let msg = calshr01_message(&action_digest);
    let kps: Vec<_> = (10u8..=12).map(|t| synthetic_shake_sign(t, &msg)).collect();
    let weights = [3u32, 2, 1];
    let members: Vec<LeanMember> = kps
        .iter()
        .zip(weights)
        .map(|((pk, _), weight)| LeanMember {
            public_key: *pk,
            weight,
        })
        .collect();
    let roster = LeanRoster::new(&members).unwrap();
    let policy = Policy::new(Mode::Weighted, 16, 5, 7).unwrap();
    let statement = QuorumStatement::new(
        roster.root_bytes(),
        action_digest,
        policy.to_bytes(),
        DomainPad::Shake256,
    );

    let two_approvals: Vec<QuorumApproval> = kps
        .iter()
        .take(2)
        .zip([3u32, 2])
        .map(|((pk, sig), w)| {
            let path = roster.path_for_pk(pk).unwrap();
            QuorumApproval::from_raw(path.index, *pk, w, path, *sig)
        })
        .collect();
    let cert = QuorumBridgeVerifier::build_and_verify(statement, &two_approvals).unwrap();
    assert_eq!(cert.total_approvals, 2);
    assert_eq!(cert.total_weight, 5);

    // Same 2 signers fail a threshold-6 policy.
    let policy6 = Policy::new(Mode::Weighted, 16, 6, 7).unwrap();
    let stmt6 = QuorumStatement::new(
        roster.root_bytes(),
        action_digest,
        policy6.to_bytes(),
        DomainPad::Shake256,
    );
    assert_eq!(
        QuorumBridgeVerifier::build_and_verify(stmt6, &two_approvals).unwrap_err(),
        QuorumError::ThresholdNotMet {
            achieved: 5,
            required: 6,
        }
    );

    // Inflating a signer's claimed weight fails roster membership verification.
    let mut inflated = two_approvals;
    inflated[0].weight = 4;
    assert_eq!(
        QuorumBridgeVerifier::build_and_verify(stmt6, &inflated).unwrap_err(),
        QuorumError::UnenrolledSigner {
            signer_index: inflated[0].signer_index,
        }
    );
}

#[test]
fn live_ef_vector_end_to_end_l0_stark_quorum_binding() {
    let (pk0, msg0, sig0) = split_ef(EF_KEY0_0);
    let (pk1, _, _) = split_ef(EF_KEY1_2);
    let (pk2, _, _) = split_ef(EF_TOP_FFFFF);
    let (pk3, _, _) = split_ef(EF_TOP_80000);
    assert!(
        verify(pk0, msg0, sig0),
        "EF PR #90 key0_0 vector must verify untouched"
    );

    // Enroll four real EF 40-byte public keys in a canonical SCHEME_ID = 0x02 roster.
    let roster = LeanRoster::new(&[
        LeanMember {
            public_key: *pk0,
            weight: 1,
        },
        LeanMember {
            public_key: *pk1,
            weight: 1,
        },
        LeanMember {
            public_key: *pk2,
            weight: 1,
        },
        LeanMember {
            public_key: *pk3,
            weight: 1,
        },
    ])
    .unwrap();
    let policy = Policy::new(Mode::Unweighted, 16, 1, 1).unwrap();
    let statement = QuorumStatement::from_message_40(
        roster.root_bytes(),
        msg0,
        policy.to_bytes(),
        DomainPad::Keccak256,
    );
    let path0 = roster.path_for_pk(pk0).unwrap();

    // 1) Raw EF signature verification through QuorumBridgeVerifier.
    let raw_approval = QuorumApproval::from_raw(path0.index, *pk0, 1, path0, *sig0);
    let raw_cert = QuorumBridgeVerifier::build_and_verify(statement, &[raw_approval]).unwrap();
    let binding = raw_cert.bindings[0];
    assert_eq!(binding.l0_public_words, public_words(pk0, msg0));
    assert_eq!(binding.l0_statement.pk, *pk0);
    assert_eq!(binding.l0_statement.msg, *msg0);
    assert_eq!(binding.l0_statement.pad, DomainPad::Keccak256);

    // 2) Live L0 recursive STARK proof (84 queries) + QuorumBridgeVerifier L0->L1a binding!
    let start = Instant::now();
    let mut l0_proof = binding.prove_l0(sig0, Profile::Recursive).unwrap();
    let prove_elapsed = start.elapsed();
    assert_eq!(l0_proof.queries.len(), 84);

    let verify_start = Instant::now();
    let stark_approval = QuorumApproval::from_l0_proof(
        path0.index,
        *pk0,
        1,
        path0,
        Profile::Recursive,
        l0_proof.clone(),
    );
    let stark_cert = QuorumBridgeVerifier::build_and_verify(statement, &[stark_approval]).unwrap();
    let verify_elapsed = verify_start.elapsed();
    assert_eq!(stark_cert, raw_cert);
    eprintln!(
        "EF key0_0 L0->L1a quorum binding: prove_recursive={prove_elapsed:.3?} bridge_verify={verify_elapsed:.3?} l0_proof_bytes={}",
        l0_proof.to_bytes().len()
    );

    // 3) Negative checks on the live L0 STARK quorum binding.
    let mut wrong_action = statement;
    wrong_action.action_digest[31] ^= 0x01;
    let bad_action_approval = QuorumApproval::from_l0_proof(
        path0.index,
        *pk0,
        1,
        path0,
        Profile::Recursive,
        l0_proof.clone(),
    );
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(wrong_action, &[bad_action_approval]),
        Err(QuorumError::L0ProofFailed { .. })
    ));

    l0_proof.queries[0].main.row[0] += Fp::ONE;
    let tampered_approval =
        QuorumApproval::from_l0_proof(path0.index, *pk0, 1, path0, Profile::Recursive, l0_proof);
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(statement, &[tampered_approval]),
        Err(QuorumError::L0ProofFailed { .. })
    ));
}

#[test]
fn recursion_budgets_fp3_vs_fp4_and_direct_breakeven() {
    // Fp3 union bits match lean-sphincs-recursion exactly.
    for (cap, expected_bits, expected_slots) in [
        (
            QuorumCapacity::C16,
            lean_sphincs_union_bits::<4>(),
            198usize,
        ),
        (QuorumCapacity::C64, lean_sphincs_union_bits::<16>(), 226),
        (QuorumCapacity::C128, lean_sphincs_union_bits::<32>(), 234),
    ] {
        let b = recursion_budget(cap, SoundnessProfile::Fp3Cubic);
        assert!((b.union_johnson_bits - expected_bits).abs() < 1e-12);
        assert_eq!(b.l2_slots_per_query, expected_slots);
        assert!(b.l2_slots_per_query <= b.l2_slot_limit);
        assert!(b.fits_128kib_gossip);
        assert_eq!(b.signed_rlp_tx_bytes, 104_504);
        assert_eq!(b.worst_case_tx_gas, 4_915_856);
    }

    // Fp4 4-layer Johnson soundness exceeds 161 bits at all three capacities.
    for (cap, min_bits, expected_slots) in [
        (QuorumCapacity::C16, 162.39, 215usize),
        (QuorumCapacity::C64, 161.92, 244),
        (QuorumCapacity::C128, 161.47, 253),
    ] {
        let b = recursion_budget(cap, SoundnessProfile::Fp4Quartic);
        assert!(
            b.union_johnson_bits >= min_bits && b.union_johnson_bits < min_bits + 0.02,
            "{cap:?}: {:.6}",
            b.union_johnson_bits
        );
        assert_eq!(b.l2_slots_per_query, expected_slots);
        assert!(b.l2_slots_per_query <= b.l2_slot_limit);
        assert!(!b.fits_128kib_gossip);
        assert_eq!(b.signed_rlp_tx_bytes, 180_824);
        assert_eq!(b.verify_execution_gas, None);
        eprintln!(
            "Fp4 {cap:?}: union={:.6} bits, L1b_rows={}, L2_slots={}/256, wire={} B, rlp={} B",
            b.union_johnson_bits,
            b.l1b.rows,
            b.l2_slots_per_query,
            b.wire_proof_bytes,
            b.signed_rlp_tx_bytes
        );
    }

    // DirectLeanSphincsQuorumErc8569Verifier exact parity with quorum/examples/README.md.
    for (k, proof_b, cd_b, exec_g, tx_g) in [
        (1usize, 7_069usize, 7_236usize, 103_361u64, 310_440u64),
        (2, 14_106, 14_276, 204_431, 592_040),
        (4, 28_180, 28_356, 407_383, 1_155_240),
        (9, 63_365, 63_556, 920_029, 2_563_240),
    ] {
        let d = direct_leansphincs_tx(k);
        assert_eq!(d.proof_bytes, proof_b);
        assert_eq!(d.calldata_bytes, cd_b);
        assert_eq!(d.execution_gas, exec_g);
        assert_eq!(d.worst_case_tx_gas, tx_g);
        assert!(d.eip7623_floor_binds);
        assert!(d.within_contract_cap);
        assert!(d.fits_128kib_gossip);
        assert!(d.fits_eip7825);
    }

    // Break-even t* against DirectLeanSphincsQuorumErc8569Verifier.
    let fp3 = recursion_budget(QuorumCapacity::C16, SoundnessProfile::Fp3Cubic);
    let be_fp3 = break_even_vs_direct(fp3.controller_calldata_bytes, fp3.worst_case_tx_gas);
    assert_eq!(be_fp3.calldata_t_star, 15);
    assert_eq!(be_fp3.gas_t_star, 18);
    assert_eq!(be_fp3.direct_first_over_contract_cap, 13);
    assert_eq!(be_fp3.direct_first_over_128kib, 19);
    assert_eq!(be_fp3.direct_first_over_eip7825, 60);

    let fp4 = recursion_budget(QuorumCapacity::C16, SoundnessProfile::Fp4Quartic);
    let be_fp4 = break_even_vs_direct(fp4.controller_calldata_bytes, fp4.worst_case_tx_gas);
    assert_eq!(be_fp4.calldata_t_star, 26);
    assert_eq!(be_fp4.gas_t_star, 26);

    // EIP-8563 (KECCAKF1600 opcode) drops execution gas on direct leanSPHINCS-160
    // but leaves worst-case EIP-7623 tx gas completely unchanged!
    assert_eq!(DIRECT_KECCAK256_GAS_PER_SIGNER, 39_876);
    for (keccak_f_gas, execution_gas) in [
        (10u64, 644_665u64),
        (20, 728_185),
        (40, 895_225),
        // Dearer than KECCAK256, so the measured contract stays unchanged.
        (50, 920_029),
        (u64::MAX, 920_029),
    ] {
        let proj = eip8563_direct_projection(9, keccak_f_gas);
        assert_eq!(proj.keccak_f_permutations, 9 * (920 + 8));
        assert_eq!(proj.projected_execution_gas, execution_gas);
        assert!(proj.floor_still_binds);
        assert_eq!(
            proj.projected_worst_case_tx_gas,
            proj.prague_worst_case_tx_gas
        );
    }

    // The STARK side is not floor-bound, so a cheap opcode moves its gas t*.
    for (keccak_f_gas, tx_gas, t_star) in [
        (20u64, 4_809_232u64, 17usize),
        (21, 4_812_602, 17),
        (22, 4_815_972, 18),
        (u64::MAX, fp3.worst_case_tx_gas, 18),
    ] {
        let projected = eip8563_stark_fp3_tx_gas(keccak_f_gas);
        assert_eq!(projected, tx_gas);
        let be = break_even_vs_direct(fp3.controller_calldata_bytes, projected);
        assert_eq!(be.gas_t_star, t_star);
    }
}

/// Depth-7 path for a lone leaf at index 0, under the given scheme's node hash.
fn lone_leaf_path(
    leaf: Hash,
    empty: Hash,
    parent: fn(Hash, Hash) -> Hash,
) -> (Hash, MembershipPath) {
    let mut path = MembershipPath::default();
    let (mut digest, mut sibling) = (leaf, empty);
    for slot in &mut path.siblings {
        *slot = sibling;
        digest = parent(digest, sibling);
        sibling = parent(sibling, sibling);
    }
    (digest, path)
}

fn ef_statement(root: Hash, msg: &[u8; MSG_LEN]) -> QuorumStatement {
    QuorumStatement::from_message_40(
        encode_hash(root),
        msg,
        Policy::new(Mode::Unweighted, 16, 1, 1).unwrap().to_bytes(),
        DomainPad::Keccak256,
    )
}

#[test]
fn ef_raw_signature_binding_and_cross_scheme_root_rejection() {
    let (pk, msg, sig) = split_ef(EF_KEY0_0);
    let id = key_id(pk);

    let (root, path) = lone_leaf_path(occupied_leaf(id, 1), empty_leaf(), node);
    let statement = ef_statement(root, msg);
    let approval = QuorumApproval::from_raw(0, *pk, 1, path, *sig);
    let cert = QuorumBridgeVerifier::build_and_verify(statement, &[approval]).unwrap();
    assert_eq!(cert.bindings[0].l0_public_words, public_words(pk, msg));

    // The same key ID and shape under the SLH-DSA tags is not a 0x02 roster.
    let (slh_root, slh_path) = lone_leaf_path(
        slh_dsa_occupied_leaf_v1(id, 1),
        slh_dsa_empty_leaf_v1(),
        slh_dsa_node_v1,
    );
    let replayed = QuorumApproval::from_raw(0, *pk, 1, slh_path, *sig);
    assert_eq!(
        QuorumBridgeVerifier::build_and_verify(ef_statement(slh_root, msg), &[replayed])
            .unwrap_err(),
        QuorumError::UnenrolledSigner { signer_index: 0 }
    );

    assert_eq!(
        SignerBinding::bind(&statement, 0, DUMMY_PK_40, 1, path).unwrap_err(),
        QuorumError::DummyKeyRejected
    );
    let mut aliased = path;
    aliased.index = 128;
    assert_eq!(
        SignerBinding::bind(&statement, 128, *pk, 1, aliased).unwrap_err(),
        QuorumError::SignerIndexOutOfRange(128)
    );
}

#[test]
fn l0_claims_reject_initial_profile_and_malformed_proofs() {
    let (pk, msg, _) = split_ef(EF_KEY0_0);
    let (root, path) = lone_leaf_path(occupied_leaf(key_id(pk), 1), empty_leaf(), node);
    let statement = ef_statement(root, msg);
    let empty: LeanSphincsProof = stark_core::Proof {
        main: [Fp::ZERO; 6],
        aux: None,
        quotient: [Fp::ZERO; 6],
        ood: Vec::new(),
        fri: Vec::new(),
        final_poly: Vec::new(),
        nonce: 0,
        queries: Vec::new(),
    };
    let submit = |profile| {
        let approval = QuorumApproval::from_l0_proof(0, *pk, 1, path, profile, empty.clone());
        QuorumBridgeVerifier::build_and_verify(statement, &[approval]).unwrap_err()
    };

    // The submitter cannot select the weaker 72-query profile.
    assert_eq!(
        submit(Profile::Initial),
        QuorumError::UnsupportedL0Profile {
            signer_index: 0,
            profile: Profile::Initial,
        }
    );
    // A malformed recursive proof returns an error without panicking.
    assert_eq!(
        submit(Profile::Recursive),
        QuorumError::L0ProofFailed {
            signer_index: 0,
            error: stark_core::Error::Shape,
        }
    );
}
