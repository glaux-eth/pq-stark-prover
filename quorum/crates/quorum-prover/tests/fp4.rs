#![forbid(unsafe_code)]
use pq_field::{Fp, P};
use pq_hash::keccak256;
use quorum_air::{
    encoding::{Mode, Policy, encode_hash},
    fp4::{
        self as air,
        wrap::{CONTEXT_BYTES, HEADER_BYTES},
    },
    roster::{Member, Roster, key_id},
};
use quorum_prover::{
    ActionPreimage, Capacity, ParentStatement, ProveError, WireError, compact128 as compact, fp4,
    wire::{self, fp4::*},
};

fn sample(root: [u8; 48]) -> (ParentStatement, ActionPreimage) {
    sample_for(root, PROGRAM_ID)
}
fn sample_for(root: [u8; 48], id: [u8; 32]) -> (ParentStatement, ActionPreimage) {
    sample_capacity(root, id, Capacity::C16)
}
fn sample_capacity(
    root: [u8; 48],
    id: [u8; 32],
    capacity: Capacity,
) -> (ParentStatement, ActionPreimage) {
    let policy = Policy::new(Mode::Unweighted, capacity as u8, 1, 1)
        .unwrap()
        .to_bytes();
    let mut w = [[0; 32]; 14];
    w[0] = wire::ACTION_TAG;
    w[1][31] = 1;
    w[2][31] = 17;
    w[3] = id;
    w[4..6].as_flattened_mut()[..48].copy_from_slice(&root);
    w[6] = policy;
    w[8][31] = 34;
    w[13][31] = 2;
    let action = ActionPreimage::Execute(w);
    (
        ParentStatement {
            roster_root: root,
            policy_word: policy,
            action_digest: keccak256(action.as_bytes()),
        },
        action,
    )
}

#[test]
fn quartic_wire_domains_and_canonical_limbs() {
    assert_eq!(PROGRAM_ID, keccak256(b"glaux.quorum.stark.zk.v1.fp4"));
    let (stmt, action) = sample([7; 48]);
    let hash = statement_hash(&stmt.to_bytes());
    assert_ne!(hash, wire::statement_hash(&stmt.to_bytes()));
    let wire = encode_quorum_proof(
        &stmt.to_bytes(),
        &action,
        &[0; CONTEXT_BYTES + HEADER_BYTES],
    );
    assert_eq!(wire[112], PROFILE);
    let verify = |w: &[u8]| verify_quorum_proof(hash, stmt.policy_word, w);
    assert_eq!(verify(&wire[..wire.len() - 1]), Err(WireError::Shape));
    assert_eq!(
        wire::verify_quorum_proof(hash, stmt.policy_word, &wire),
        Err(WireError::Tag)
    );
    let mut bad = wire.clone();
    bad[112] = 0;
    assert_eq!(verify(&bad), Err(WireError::Tag));
    bad = wire.clone();
    bad[48] ^= 1;
    assert_eq!(verify(&bad), Err(WireError::Statement));
    assert_eq!(
        verify_quorum_proof([1; 32], stmt.policy_word, &wire),
        Err(WireError::Statement)
    );
    for word in [0, 3] {
        let mut bad = wire.clone();
        bad[113 + word * 32] ^= 1;
        let digest = keccak256(&bad[113..561]);
        bad[48..80].copy_from_slice(&digest);
        let fresh = statement_hash(bad.first_chunk().unwrap());
        assert_eq!(
            verify_quorum_proof(fresh, stmt.policy_word, &bad),
            Err(WireError::Preimage)
        );
    }
    let outer = 561 + CONTEXT_BYTES;
    for offset in [561, 561 + 42 * 8, outer - 40, outer + 96, wire.len() - 40] {
        for limb in 0..4 {
            let mut bad = wire.clone();
            let start = offset + 8 * limb;
            bad[start..start + 8].copy_from_slice(&P.to_be_bytes());
            assert_eq!(verify(&bad), Err(WireError::Canonical));
        }
    }
    let mut bad = wire.clone();
    bad[561 + 36 * 8 + 7] = 1;
    assert_eq!(verify(&bad), Err(WireError::UnusedRoot));
    assert!(verify(&wire).is_err());
}

// Every rejection below fires before padding, folding or wrapping.
#[test]
fn quartic_api_rejects_unenrolled_forged_and_cross_profile_inputs() {
    let public_key = [5; 32];
    let roster = || {
        Roster::new(&[Member {
            public_key,
            weight: 1,
        }])
        .unwrap()
    };
    let path = roster().path(&encode_hash(key_id(&public_key))).unwrap();
    let (stmt, action) = sample(encode_hash(roster().root()));
    // Canonical all-zero L0 bytes decode but must not authenticate.
    let zero = vec![0; 905_624];
    let approval = |public_key: [u8; 32]| fp4::Approval {
        public_key,
        weight: 1,
        index: path.index,
        path: path.siblings,
        l0: air::decode_l0(&zero).unwrap(),
    };
    let prove = |stmt: ParentStatement, approvals: Vec<fp4::Approval>| {
        fp4::prove(fp4::ProveRequest {
            stmt,
            roster: roster(),
            approvals,
        })
        .err()
    };
    assert_eq!(prove(stmt, vec![]), Some(ProveError::EmptyQuorum));
    assert_eq!(
        prove(stmt, vec![approval([6; 32])]),
        Some(ProveError::NotEnrolled)
    );
    let (foreign, _) = sample([7; 48]);
    assert_eq!(
        prove(foreign, vec![approval(public_key)]),
        Some(ProveError::NotEnrolled)
    );
    assert_eq!(
        prove(stmt, vec![approval(public_key)]),
        Some(ProveError::BadSignature)
    );

    let l1b = air::L1Proof {
        main: [Fp::ZERO; 6],
        aux: None,
        quotient: [Fp::ZERO; 6],
        ood: vec![],
        fri: vec![],
        final_poly: vec![],
        nonce: 0,
        queries: vec![],
    };
    let certificate = |capacity| fp4::QuorumCertificate {
        capacity,
        statement: stmt.to_bytes(),
        l1b: l1b.clone(),
    };
    assert_eq!(
        fp4::verify(&certificate(Capacity::C64)).err(),
        Some(ProveError::Capacity)
    );
    assert!(matches!(
        fp4::verify(&certificate(Capacity::C16)),
        Err(ProveError::Proof(_))
    ));

    // An action bound to the cubic program ID cannot be wrapped as quartic.
    let ActionPreimage::Execute(mut words) = action.clone() else {
        unreachable!()
    };
    words[3] = wire::PROGRAM_ID;
    let cubic = ActionPreimage::Execute(words);
    let cubic_stmt = ParentStatement {
        action_digest: keccak256(cubic.as_bytes()),
        ..stmt
    };
    let cubic_certificate = fp4::QuorumCertificate {
        capacity: Capacity::C16,
        statement: cubic_stmt.to_bytes(),
        l1b: l1b.clone(),
    };
    assert_eq!(
        fp4::wrap(&cubic_certificate, &cubic).err(),
        Some(WireError::Preimage)
    );
    assert_eq!(
        fp4::wrap(&certificate(Capacity::C16), &cubic).err(),
        Some(WireError::Preimage)
    );
    assert_eq!(
        fp4::wrap(&certificate(Capacity::C16), &action).err(),
        Some(WireError::Transcript)
    );
}

#[test]
fn type_two_envelope() {
    let (_, action) = sample([7; 48]);
    let wire = max_wire_size(&action);
    let controller = 504 + wire.next_multiple_of(32);
    let safe = 536 + (wire + 113).next_multiple_of(32);
    assert_eq!((CONTEXT_BYTES, HEADER_BYTES), (14296, 6136));
    assert_eq!((wire, controller, safe), (180305, 180824, 180984));
    assert!(controller > 131072 && safe > 131072);
    assert_eq!(wire_size(&action, &[0; 26]), Err(WireError::Shape));
    let draws = (0..26).collect::<Vec<_>>();
    let compact = wire_size(&action, &draws).unwrap();
    assert_eq!(compact, 110_945);
    assert_eq!(wire_size(&action, &[1 << 26; 26]), Err(WireError::Shape));
    let mut reversed = draws;
    reversed.reverse();
    assert_eq!(wire_size(&action, &reversed), Ok(compact));
    assert_eq!(
        max_wire_size(&ActionPreimage::Cancel([[0; 32]; 9])),
        wire - 160
    );
    println!("execute {wire} controller {controller} Safe {safe} sequential draws {compact}");
}

#[test]
#[ignore = "16 independent SLH proofs, four groups, one parent and a 2^26-point K384 wrap"]
fn production_c16_wire() {
    let (pk, sk) = slh_dsa::keygen_internal([11; 16], [12; 16], [13; 16]);
    let public_key = pk.to_bytes();
    let roster = Roster::new(&[Member {
        public_key,
        weight: 1,
    }])
    .unwrap();
    let path = roster.path(&encode_hash(key_id(&public_key))).unwrap();
    let (stmt, action) = sample(encode_hash(roster.root()));
    let sig = slh_dsa::sign_pure(&sk, &stmt.action_digest, None);
    let proof = air::prove_l0_slot(
        &air::preprocess_slh_l0().unwrap(),
        &public_key,
        &stmt.action_digest,
        &sig,
        0,
    )
    .unwrap();
    let l0 = air::decode_l0(&proof.to_bytes()).unwrap();
    let approval = fp4::Approval {
        public_key,
        weight: 1,
        index: path.index,
        path: path.siblings,
        l0,
    };
    let certificate = fp4::prove(fp4::ProveRequest {
        stmt,
        roster,
        approvals: vec![approval],
    })
    .unwrap();
    fp4::verify(&certificate).unwrap();
    let wire = fp4::wrap(&certificate, &action).unwrap();
    let hash = statement_hash(&stmt.to_bytes());
    verify_quorum_proof(hash, stmt.policy_word, &wire).unwrap();
    println!("production wire {}", wire.len());
    assert!(wire.len() <= max_wire_size(&action));
    for i in [
        561 + 42 * 8 + 31,
        561 + CONTEXT_BYTES + 96 + 31,
        561 + CONTEXT_BYTES + HEADER_BYTES,
        wire.len() - 1,
    ] {
        let mut bad = wire.clone();
        bad[i] ^= 1;
        assert!(verify_quorum_proof(hash, stmt.policy_word, &bad).is_err());
    }
    let mut trailing = wire;
    trailing.push(0);
    assert!(verify_quorum_proof(hash, stmt.policy_word, &trailing).is_err());
}

#[test]
fn child_codecs_preserve_high_limbs_and_reject_invalid_lengths() {
    // All-zero paths are syntactic fixtures. Authentication is a separate step.
    for (len, header, parent) in [(905_624, 17_304, false), (575_392, 14_392, true)] {
        let decode = if parent {
            air::decode_l1a
        } else {
            air::decode_l0
        };
        let cubic = if parent {
            quorum_air::l1a::decode_l1a
        } else {
            quorum_air::l0::decode_l0
        };
        let mut bytes = vec![0; len];
        bytes[144 + 31] = 7;
        let parsed = decode(&bytes).unwrap();
        assert_eq!(parsed.ood[0].0[3].as_u64(), 7);
        assert_eq!(parsed.to_bytes(), bytes);
        assert!(cubic(&bytes).is_err());
        assert!(decode(&bytes[1..]).is_err());
        bytes.push(0);
        assert!(decode(&bytes).is_err());
        bytes.pop();
        for offset in [144 + 24, header - 16, header + 24, header + 32, len - 8] {
            let mut bad = bytes.clone();
            bad[offset..offset + 8].copy_from_slice(&P.to_be_bytes());
            assert!(decode(&bad).is_err());
        }
    }
}

#[test]
fn committed_solidity_fixture_replays_l1b_but_requires_test_l2_key() {
    use air::wrap::{CONTEXT, L1Transcript};
    let wire = std::fs::read("../../vectors/quorum/fp4-c16-test.bin").unwrap();
    let stmt = ParentStatement::from_bytes(*wire.first_chunk().unwrap());
    let (expected, action) = sample(stmt.roster_root);
    let hash = statement_hash(&expected.to_bytes());
    let prefix = fp4::encode_quorum_proof(&expected.to_bytes(), &action, &[]);
    assert_eq!(&wire[..prefix.len()], prefix);
    let body = &wire[prefix.len()..];
    let (fields, nonce) = body[..CONTEXT_BYTES].split_at(8 * CONTEXT);
    let ctx = core::array::from_fn(|i| {
        Fp::from_be_bytes_checked(fields[i * 8..][..8].try_into().unwrap()).unwrap()
    });
    L1Transcript::<4>::replay(&ctx, u64::from_be_bytes(nonce.try_into().unwrap()), &stmt).unwrap();
    assert!(matches!(
        fp4::verify_quorum_proof(hash, stmt.policy_word, &wire),
        Err(WireError::Grinding | WireError::Multiproof)
    ));
}

#[cfg(feature = "fixtures")]
fn fixture_groups<const M: usize>(
    program: [u8; 32],
) -> (
    ParentStatement,
    ActionPreimage,
    [air::L1aProof; 2],
    [quorum_air::fold::GroupSummary; M],
) {
    use air::{
        QuorumFoldAir, decode_l0, decode_l1a, preprocess_slh_l0, prove_l0_slot, verify_slh_l0,
    };
    use quorum_air::fold::Slot;
    let (pk, sk) = slh_dsa::keygen_internal([11; 16], [12; 16], [13; 16]);
    let pk = pk.to_bytes();
    let roster = Roster::new(&[Member {
        public_key: pk,
        weight: 1,
    }])
    .unwrap();
    let (stmt, action) = sample_capacity(
        encode_hash(roster.root()),
        program,
        Capacity::from_m(M).unwrap(),
    );
    let msg = stmt.action_digest;
    let sig = slh_dsa::sign_pure(&sk, &msg, None);
    let p = prove_l0_slot(&preprocess_slh_l0().unwrap(), &pk, &msg, &sig, 0).unwrap();
    let p = decode_l0(&p.to_bytes()).unwrap();
    verify_slh_l0(&pk, &msg, &p).unwrap();
    println!("L0 verified");
    let air = QuorumFoldAir::new().unwrap();
    let cache = air.preprocess().unwrap();
    let mut slots = [Slot::default(); 4];
    slots[0] = Slot::active(1, roster.path(&encode_hash(key_id(&pk))).unwrap());
    let (group, a) = air
        .prove_group(&cache, &stmt, [&p; 4], &[(pk, msg); 4], &slots, 0)
        .unwrap();
    let a = decode_l1a(&a.to_bytes()).unwrap();
    println!("L1a active");
    let (empty, b) = air
        .prove_group(
            &cache,
            &stmt,
            [&p; 4],
            &[(pk, msg); 4],
            &[Slot::default(); 4],
            1,
        )
        .unwrap();
    drop(cache);
    println!("L1a empty");
    let mut groups = [empty; M];
    groups[0] = group;
    (stmt, action, [a, b], groups)
}

#[cfg(feature = "fixtures")]
fn fixture_inner<const M: usize>(
    program: [u8; 32],
) -> (ParentStatement, ActionPreimage, air::L1Proof) {
    use air::{QuorumL1bAir, verify_l1b};
    let (stmt, action, [a, b], summaries) = fixture_groups::<M>(program);
    let parent = QuorumL1bAir::<M>::new().unwrap();
    let proof = parent
        .prove(
            &parent.preprocess().unwrap(),
            &stmt,
            core::array::from_fn(|i| if i == 0 { &a } else { &b }),
            &summaries,
        )
        .unwrap();
    verify_l1b::<M>(&stmt, &proof).unwrap();
    println!("L1b verified");

    (stmt, action, proof)
}

#[cfg(feature = "fixtures")]
#[test]
#[ignore = "generates a fresh reduced L2 test vector with repeated inactive witnesses"]
fn solidity_c16_fixture() {
    let (stmt, action, proof) = fixture_inner::<4>(PROGRAM_ID);
    let hash = statement_hash(&stmt.to_bytes());
    let (body, prefix) = air::wrap::fixture_wrap(&stmt, hash, &proof).unwrap();
    let wire = fp4::encode_quorum_proof(&stmt.to_bytes(), &action, &body);
    assert!(fp4::verify_quorum_proof(hash, stmt.policy_word, &wire).is_err());
    println!("test prefix {prefix:02x?} wire {}", wire.len());
    std::fs::write("../../vectors/quorum/fp4-c16-test.bin", wire).unwrap();
}

#[test]
fn compact128_profile() {
    use air::wrap::{QuorumWrapAir, compact_key};
    let key = compact_key();
    let prefix = key
        .prefix_ext::<QuorumWrapAir<4>, pq_field::Fp4>()
        .unwrap()
        .state();
    let contract = include_str!("../../../contracts/src/QuorumCompact128TranscriptAndFri.sol");
    assert!(contract.contains(&prefix.map(|v| format!("{v:02x}")).concat()));
    let mut switched = key;
    switched.params = air::wrap::l2_key().params;
    assert!(
        switched
            .prefix_ext::<QuorumWrapAir<4>, pq_field::Fp4>()
            .is_err()
    );
    assert_eq!(
        compact::PROGRAM_ID,
        keccak256(b"glaux.quorum.stark.zk.v1.fp4.compact128")
    );
    let (_, action) = sample_for([7; 48], compact::PROGRAM_ID);
    let wire = compact::max_wire_size(&action);
    println!(
        "wire {wire} safe {}",
        536 + (wire + 113).next_multiple_of(32)
    );
    assert_eq!(wire, 128225);
    assert_eq!(compact::wire_size(&action, &[0; 22]), Err(WireError::Shape));
    // Later rounds may project distinct draws to the same leaf.
    let draws: Vec<usize> = (0usize..22).map(|i| (i << 17) | (i % 3)).collect();
    assert!(compact::wire_size(&action, &draws).unwrap() < wire);
    assert!(536 + (wire + 113).next_multiple_of(32) < 131072);
}

#[cfg(feature = "fixtures")]
#[test]
#[ignore = "generates a deterministic compact C16 wire with repeated inactive witnesses"]
fn compact128_fixture() {
    quorum_zk::ProofRng::with_fixture_seed([70; 32], || {
        let (stmt, action, l1b) = fixture_inner::<4>(compact::PROGRAM_ID);
        let cert = fp4::QuorumCertificate {
            capacity: Capacity::C16,
            statement: stmt.to_bytes(),
            l1b,
        };
        compact::verify(&cert).unwrap();
        println!("L1b verified");
        let wire = compact::wrap(&cert, &action).unwrap();
        println!("wire {} hash {:02x?}", wire.len(), keccak256(&wire));
        assert!(wire.len() <= compact::max_wire_size(&action));
        std::fs::write("../../vectors/quorum/fp4-compact128-c16-test.bin", wire).unwrap();
    });
}

#[test]
fn compact128_c16_production_key_and_tampering() {
    use air::wrap::{CONTEXT, L1Transcript, compact_key};
    use quorum_zk::stark::Proof;
    let wire = std::fs::read("../../vectors/quorum/fp4-compact128-c16-test.bin").unwrap();
    let stmt = ParentStatement::from_bytes(*wire.first_chunk().unwrap());
    let hash = compact::statement_hash(&stmt.to_bytes());
    let verify = |w: &[u8]| compact::verify_quorum_proof(hash, stmt.policy_word, w);
    verify(&wire).unwrap();
    let (_, action) = sample_for(stmt.roster_root, compact::PROGRAM_ID);
    assert!(wire.len() <= compact::max_wire_size(&action));
    assert_eq!(
        fp4::verify_quorum_proof(hash, stmt.policy_word, &wire),
        Err(WireError::Tag)
    );
    assert_eq!(
        wire::verify_quorum_proof(hash, stmt.policy_word, &wire),
        Err(WireError::Tag)
    );
    let legacy = std::fs::read("../../vectors/quorum/fp4-c16-test.bin").unwrap();
    assert_eq!(verify(&legacy), Err(WireError::Tag));
    let mut bad = wire.clone();
    bad[112] = PROFILE;
    assert_eq!(
        fp4::verify_quorum_proof(hash, stmt.policy_word, &bad),
        Err(WireError::Statement)
    );
    assert_eq!(
        fp4::verify_quorum_proof(statement_hash(&stmt.to_bytes()), stmt.policy_word, &bad),
        Err(WireError::Preimage)
    );
    let start = 561 + CONTEXT_BYTES;
    let leaves = start + compact::HEADER_BYTES;
    for offset in [start + 80, start + 3968] {
        let mut bad = wire.clone();
        bad[offset + 24..offset + 32].copy_from_slice(&P.to_be_bytes());
        assert_eq!(verify(&bad), Err(WireError::Canonical));
    }
    let mut bad = wire.clone();
    bad[leaves - 1] ^= 1;
    assert_eq!(verify(&bad), Err(WireError::Grinding));
    let ctx = core::array::from_fn(|i| {
        Fp::from_be_bytes_checked(wire[561 + 8 * i..][..8].try_into().unwrap()).unwrap()
    });
    let nonce = u64::from_be_bytes(wire[561 + 8 * CONTEXT..start].try_into().unwrap());
    let inner = L1Transcript::<4>::replay(&ctx, nonce, &stmt).unwrap();
    let air = inner.outer_air(hash).unwrap();
    let key = compact_key();
    let proof = Proof::from_multiproof_bytes(&air, &key, inner.public(), &wire[start..]).unwrap();
    assert_eq!(
        proof
            .to_multiproof_bytes(&air, &key, inner.public())
            .unwrap(),
        wire[start..]
    );
    let query = &proof.queries[0];
    assert!(query.main.salt.is_none() && query.quotient.salt.is_none());
    assert_eq!(query.fri.len(), 2);
    // Flip the last byte of a K320 sibling, beyond the first Keccak branch.
    let mut offsets = vec![leaves + 22 * 680 + 39, wire.len() - 1];
    for opening in &query.fri {
        assert!(opening.salt.is_none());
        let row = opening
            .row
            .iter()
            .flat_map(|x| x.to_be_bytes())
            .collect::<Vec<_>>();
        assert_eq!(row.len(), 16 * 32);
        let at = wire.windows(row.len()).position(|v| v == row).unwrap();
        offsets.push(at + row.len() - 1);
    }
    for i in offsets {
        let mut bad = wire.clone();
        bad[i] ^= 1;
        assert_eq!(verify(&bad), Err(WireError::Multiproof));
    }
    assert!(verify(&wire[..wire.len() - 1]).is_err());
    let mut bad = wire;
    bad.push(0);
    assert!(verify(&bad).is_err());
}

use air::single::{SingleStatementL2, key};
use quorum_prover::single_l2 as single;

#[cfg(feature = "fixtures")]
#[test]
#[ignore = "generates a deterministic single-statement vector with repeated inactive witnesses"]
fn single_fixture() {
    generate_single::<4>();
}

#[cfg(feature = "fixtures")]
#[test]
#[ignore = "generates production-key single-statement vectors with repeated inactive witnesses"]
fn single_fixture_large() {
    generate_single::<16>();
    generate_single::<32>();
}

#[cfg(feature = "fixtures")]
fn generate_single<const M: usize>() {
    let cap = Capacity::from_m(M).unwrap();
    println!("Generating {cap:?}");
    quorum_zk::ProofRng::with_fixture_seed([80; 32], || {
        let (stmt, action, [a, b], summaries) = fixture_groups::<M>(single::PROGRAM_ID);
        let parent = air::QuorumL1bAir::<M>::new().unwrap();
        let child = parent
            .prove_single_child(
                &stmt,
                core::array::from_fn(|i| if i == 0 { &a } else { &b }),
                &summaries,
            )
            .unwrap();
        println!("{cap:?} child proved");
        let air =
            air::single::SingleStatementL2For::<M>::new(single::statement_hash(&stmt.to_bytes()))
                .unwrap();
        air.check_witness(&stmt, &child).unwrap();
        let bytes = child.to_bytes();
        for i in 0..5 {
            let mut bad = air::single::decode_child_for::<M>(&bytes).unwrap();
            match i {
                0 => bad.queries[0].main.row[0] += Fp::ONE,
                1 => bad.ood[0].0[3] += Fp::ONE,
                2 => bad.queries[0].fri[2].row[9] += Fp::ONE,
                3 => bad.queries[0].main.path.siblings[1][3] += Fp::ONE,
                _ => bad.nonce ^= 1,
            }
            assert!(single::verify_child(&stmt, &bad).is_err());
            assert!(air.check_witness(&stmt, &bad).is_err());
        }
        println!("{cap:?} witness checked");
        let wire = single::wrap(&stmt, &action, &child).unwrap();
        println!("{cap:?} wire {} hash {:02x?}", wire.len(), keccak256(&wire));
        std::fs::write(
            format!("../../vectors/quorum/fp4-single-l2-c{}-test.bin", cap as u8),
            wire,
        )
        .unwrap();
    });
}

#[test]
fn single_profile() {
    assert_eq!(
        single::PROGRAM_ID,
        keccak256(b"glaux.quorum.stark.zk.v1.fp4.single-l2")
    );
    let prefix = key()
        .prefix_ext::<SingleStatementL2, pq_field::Fp4>()
        .unwrap()
        .state();
    let contract = include_str!("../../../contracts/src/QuorumSingleL2RecursiveVerifier.sol");
    assert!(contract.contains(&prefix.map(|v| format!("{v:02x}")).concat()));
    let (_, action) = sample_for([7; 48], single::PROGRAM_ID);
    assert_eq!(single::HEADER_BYTES, 12112);
    assert_eq!(single::max_wire_size(&action), 175585);
}

#[test]
fn single_statement_and_openings() {
    use quorum_zk::stark::Proof;
    let wire = std::fs::read("../../vectors/quorum/fp4-single-l2-c16-test.bin").unwrap();
    let stmt = ParentStatement::from_bytes(*wire.first_chunk().unwrap());
    let hash = single::statement_hash(&stmt.to_bytes());
    let verify = |w: &[u8]| single::verify_quorum_proof(hash, stmt.policy_word, w);
    verify(&wire).unwrap();
    let (_, action) = sample_for(stmt.roster_root, single::PROGRAM_ID);
    assert!(wire.len() <= single::max_wire_size(&action));
    let start = 561;
    let air = SingleStatementL2::new(hash).unwrap();
    let key = key();
    let proof = Proof::from_multiproof_bytes(&air, &key, &stmt.words(), &wire[start..]).unwrap();
    assert_eq!(
        proof
            .to_multiproof_bytes(&air, &key, &stmt.words())
            .unwrap(),
        wire[start..]
    );
    assert!(
        SingleStatementL2::new([1; 32])
            .unwrap()
            .verify(&stmt, &wire[start..])
            .is_err()
    );
    let mut other = stmt;
    other.action_digest[0] ^= 1;
    assert!(air.verify(&other, &wire[start..]).is_err());
    for tag in [0, PROFILE, compact::PROFILE] {
        let mut bad = wire.clone();
        bad[112] = tag;
        assert_eq!(verify(&bad), Err(WireError::Tag));
    }
    assert_eq!(
        compact::verify_quorum_proof(hash, stmt.policy_word, &wire),
        Err(WireError::Tag)
    );
    let leaves = start + single::HEADER_BYTES;
    for offset in [start + 120, start + 10024, leaves] {
        for limb in 0..4 {
            let at = offset + 8 * limb;
            let mut bad = wire.clone();
            bad[at..at + 8].copy_from_slice(&P.to_be_bytes());
            assert!(verify(&bad).is_err());
        }
    }
    let mut offsets = vec![
        48,
        start + 151,
        start + 9944,
        start + 10055,
        leaves - 1,
        leaves + 21 * 1544 + 39,
        wire.len() - 1,
    ];
    let q = &proof.queries[0];
    for o in [
        &q.main,
        q.fixed.as_ref().unwrap(),
        q.aux.as_ref().unwrap(),
        &q.quotient,
        &q.fri[0],
        &q.fri[1],
    ] {
        let row = o
            .row
            .iter()
            .flat_map(|x| x.to_be_bytes())
            .collect::<Vec<_>>();
        let at = wire.windows(row.len()).position(|v| v == row).unwrap();
        offsets.push(at + row.len() - 1);
    }
    for i in offsets {
        let mut bad = wire.clone();
        bad[i] ^= 1;
        assert!(verify(&bad).is_err(), "offset {i}");
    }
    assert!(verify(&wire[..wire.len() - 1]).is_err());
    let mut bad = wire;
    bad.push(0);
    assert!(verify(&bad).is_err());
}

#[test]
fn single_capacity_binding() {
    const OUTER: usize = 561;
    let wires = Capacity::ALL.map(|cap| {
        let wire = std::fs::read(format!(
            "../../vectors/quorum/fp4-single-l2-c{}-test.bin",
            cap as u8
        ))
        .unwrap();
        let stmt = ParentStatement::from_bytes(*wire.first_chunk().unwrap());
        let (expected, action) = sample_capacity(stmt.roster_root, single::PROGRAM_ID, cap);
        assert_eq!(stmt.to_bytes(), expected.to_bytes());
        assert!(wire.len() <= single::max_wire_size(&action));
        let hash = single::statement_hash(&stmt.to_bytes());
        single::verify_quorum_proof(hash, stmt.policy_word, &wire).unwrap();
        (cap, stmt, hash, wire)
    });
    for (from, _, _, proof) in &wires {
        for (to, stmt, hash, prefix) in &wires {
            if from == to {
                continue;
            }
            // Keep a valid destination statement, policy, digest and signed preimage.
            let mut swapped = proof.clone();
            swapped[..OUTER].copy_from_slice(&prefix[..OUTER]);
            assert!(
                matches!(
                    single::verify_quorum_proof(*hash, stmt.policy_word, &swapped),
                    Err(WireError::Grinding
                        | WireError::Multiproof
                        | WireError::OodL2
                        | WireError::Fri)
                ),
                "{from:?} as {to:?}"
            );
        }
    }
}

#[test]
fn single_solidity_pins() {
    fn check<const M: usize>() {
        let key = air::single::key_for(Capacity::from_m(M).unwrap());
        let prefix = key
            .prefix_ext::<air::single::SingleStatementL2For<M>, pq_field::Fp4>()
            .unwrap()
            .state();
        let contract = include_str!("../../../contracts/src/QuorumSingleL2RecursiveVerifier.sol");
        let fri = include_str!("../../../contracts/src/QuorumSingleL2Fri.sol");
        assert!(contract.contains(&prefix.map(|v| format!("{v:02x}")).concat()));
        let root = key.root.unwrap().map(|v| format!("{v:02x}")).concat();
        assert!(fri.contains(&root[..64]) && fri.contains(&root[64..]));
    }
    for cap in Capacity::ALL {
        quorum_air::by_capacity!(cap, check());
    }
}

#[path = "fp4/compact_v2.rs"]
mod compact_v2;
