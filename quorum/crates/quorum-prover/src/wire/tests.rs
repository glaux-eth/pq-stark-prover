use super::*;
use pq_field::P;
use pq_hash::{GenericMerkleProof, Transcript};
use quorum_air::{
    QuorumL1bAir,
    encoding::Mode,
    l1b::{L1_PARAMS, l1b_key},
    roster::Member,
};
use quorum_zk::stark::{Opening, Query, ood_len};

fn action(tag: u8, root: quorum_air::DigestBytes, policy: Word) -> ActionPreimage {
    let mut execute = [[0; 32]; EXECUTE_WORDS];
    execute[1][31] = 1;
    execute[2][31] = 0x11;
    execute[3] = PROGRAM_ID;
    execute[4..6].as_flattened_mut()[..48].copy_from_slice(&root);
    execute[6] = policy;
    execute[7][31] = 1;
    if tag == EXECUTE {
        execute[0] = ACTION_TAG;
        execute[8][31] = 0x22;
        execute[10][31] = 1;
        execute[13][31] = 2;
        ActionPreimage::Execute(execute)
    } else if tag == ROTATE {
        let mut rotate: [Word; ROTATE_WORDS] = execute[..ROTATE_WORDS].try_into().unwrap();
        rotate[0] = ROTATE_TAG;
        rotate[8][31] = 5;
        rotate[10] = Policy::new(Mode::Weighted, 64, 3, 2).unwrap().to_bytes();
        rotate[11][31] = 1;
        rotate[12][24..].fill(0xff);
        ActionPreimage::Rotate(RotatePreimage(rotate))
    } else {
        let mut cancel: [Word; CANCEL_WORDS] = execute[..CANCEL_WORDS].try_into().unwrap();
        cancel[0] = CANCEL_TAG;
        cancel[8][31] = 2;
        ActionPreimage::Cancel(cancel)
    }
}

fn sample(tag: u8) -> (ParentStatement, ActionPreimage, Vec<u8>) {
    let roster_root = [7; 48];
    let policy_word = Policy::new(Mode::Unweighted, 16, 1, 1).unwrap().to_bytes();
    let preimage = action(tag, roster_root, policy_word);
    let statement = ParentStatement {
        roster_root,
        action_digest: keccak256(preimage.as_bytes()),
        policy_word,
    };
    let wire = encode_quorum_proof(
        &statement.to_bytes(),
        &preimage,
        &[0; CONTEXT_BYTES + L2_HEADER_BYTES],
    );
    (statement, preimage, wire)
}

fn verify_sample(wire: &[u8]) -> Result<()> {
    let statement = wire[..STATEMENT_BYTES].try_into().unwrap();
    verify_quorum_proof(
        statement_hash(&statement),
        wire[80..112].try_into().unwrap(),
        wire,
    )
}

#[test]
fn exact_wire_round_trip() {
    assert_eq!(PROGRAM_ID, keccak256(b"glaux.quorum.stark.zk.v1"));
    assert_eq!(ACTION_TAG, keccak256(b"glaux.quorum.action.v1"));
    assert_eq!(CANCEL_TAG, keccak256(b"glaux.quorum.cancel.v1"));
    assert_eq!(ROTATE_TAG, keccak256(b"glaux.quorum.rotate.v1"));
    for (tag, len) in [(EXECUTE, 448), (CANCEL, 288), (ROTATE, 416)] {
        let (statement, preimage, mut wire) = sample(tag);
        let start = PREFIX_BYTES + len;
        assert_eq!(wire.len(), start + 9032 + 4760);
        assert_eq!(&wire[..112], &statement.to_bytes());
        assert_eq!(wire[112], tag);
        assert_eq!(&wire[113..start], preimage.as_bytes());
        // The codec preserves the raw nonce and unrestricted K384 bytes.
        wire[start + 9024..start + 9032 + 96].fill(0xff);
        let body = Body::parse(
            statement_hash(&statement.to_bytes()),
            statement.policy_word,
            &wire,
        )
        .unwrap();
        assert_eq!(body.capacity, Capacity::C16);
        let words = wire[113..start].as_chunks::<32>().0;
        let action = match tag {
            EXECUTE => ActionPreimage::Execute(words.try_into().unwrap()),
            ROTATE => ActionPreimage::Rotate(RotatePreimage(words.try_into().unwrap())),
            _ => ActionPreimage::Cancel(words.try_into().unwrap()),
        };
        assert_eq!(
            encode_quorum_proof(&body.statement.to_bytes(), &action, &wire[start..]),
            wire
        );
    }
}

#[test]
fn shape_statement_and_policy_precedence() {
    let (st, _, mut wire) = sample(EXECUTE);
    assert_eq!(
        verify_quorum_proof([0; 32], [0; 32], &wire[..112]),
        Err(WireError::Shape)
    );
    wire[112] = 3;
    assert_eq!(
        verify_quorum_proof([0; 32], [0; 32], &wire[..113]),
        Err(WireError::Tag)
    );
    wire[112] = EXECUTE;
    assert_eq!(
        verify_quorum_proof([0; 32], [0; 32], &wire[..wire.len() - 1]),
        Err(WireError::Shape),
    );
    assert_eq!(
        verify_quorum_proof([0; 32], [0; 32], &wire),
        Err(WireError::Statement)
    );
    let hash = statement_hash(&st.to_bytes());
    wire[113..145].copy_from_slice(&ROTATE_TAG);
    assert_eq!(
        verify_quorum_proof(hash, [0; 32], &wire),
        Err(WireError::Policy)
    );

    for (index, value) in [
        (0, 2),
        (1, 2),
        (2, 8),
        (4, 1),
        (7, 1),
        (11, 0),
        (11, 17),
        (19, 0),
        (20, 1),
        (31, 1),
    ] {
        wire[80 + index] = value;
        assert_eq!(
            verify_sample(&wire),
            Err(WireError::Policy),
            "policy byte {index}"
        );
        wire[80 + index] = st.policy_word[index];
    }
    wire[83] = 32;
    assert_eq!(verify_sample(&wire), Err(WireError::Capacity));
    wire[84] = 1;
    assert_eq!(verify_sample(&wire), Err(WireError::Capacity));
    wire[80] = 2;
    assert_eq!(verify_sample(&wire), Err(WireError::Policy));
}

fn rehash_preimage(wire: &mut [u8], words: usize) {
    let digest = keccak256(&wire[PREFIX_BYTES..PREFIX_BYTES + 32 * words]);
    wire[48..80].copy_from_slice(&digest);
}

#[test]
fn typed_preimages() {
    for (tag, words, invalid) in [
        (
            EXECUTE,
            EXECUTE_WORDS,
            &[0, 2, 3, 4, 5, 6, 7, 8, 10, 12, 13][..],
        ),
        (CANCEL, CANCEL_WORDS, &[0, 2, 3, 4, 5, 6, 7, 8][..]),
        (ROTATE, ROTATE_WORDS, &[0, 2, 3, 4, 5, 6, 7, 10, 11, 12][..]),
    ] {
        let (_, _, wire) = sample(tag);
        for &word in invalid {
            let mut bad = wire.clone();
            bad[PREFIX_BYTES + word * 32] ^= 1;
            rehash_preimage(&mut bad, words);
            assert_eq!(verify_sample(&bad), Err(WireError::Preimage), "word {word}");
        }
        let mut bad = wire.clone();
        bad[48] ^= 1;
        assert_eq!(verify_sample(&bad), Err(WireError::Preimage));
        for other in [ACTION_TAG, CANCEL_TAG, ROTATE_TAG] {
            if other != wire[113..145] {
                bad[113..145].copy_from_slice(&other);
                rehash_preimage(&mut bad, words);
                assert_eq!(verify_sample(&bad), Err(WireError::Preimage));
            }
        }
    }
    let (_, _, mut wire) = sample(EXECUTE);
    wire[PREFIX_BYTES + 8 * 32 + 31] = 5;
    assert_eq!(verify_sample(&wire), Err(WireError::ModexpTarget));
}

#[test]
fn field_ranges_unused_root_and_grinding() {
    let (_, _, wire) = sample(EXECUTE);
    let ctx = PREFIX_BYTES + 448;
    let outer = ctx + CONTEXT_BYTES;
    for offset in [
        ctx,
        ctx + 288,
        ctx + 9016,
        outer + 96,
        outer + 3040,
        outer + 3192,
        outer + 4744,
    ] {
        let mut bad = wire.clone();
        bad[offset..offset + 8].copy_from_slice(&P.to_be_bytes());
        assert_eq!(
            verify_sample(&bad),
            Err(WireError::Canonical),
            "byte {offset}"
        );
    }
    let mut bad = wire.clone();
    bad[ctx + 335] = 1;
    assert_eq!(verify_sample(&bad), Err(WireError::UnusedRoot));
    assert_eq!(verify_sample(&wire), Err(WireError::Grinding));
}

fn parse_sample(wire: &[u8]) -> Result<Body<'_>> {
    let statement = wire[..STATEMENT_BYTES].try_into().unwrap();
    Body::parse(
        statement_hash(&statement),
        wire[80..112].try_into().unwrap(),
        wire,
    )
}

#[test]
fn canonical_roots_and_abi_padding() {
    for (tag, words) in [
        (EXECUTE, EXECUTE_WORDS),
        (CANCEL, CANCEL_WORDS),
        (ROTATE, ROTATE_WORDS),
    ] {
        let (_, _, wire) = sample(tag);
        for limb in 0..6 {
            let mut bad = wire.clone();
            for offset in [0, PREFIX_BYTES + 4 * 32] {
                let at = offset + limb * 8;
                bad[at..at + 8].copy_from_slice(&P.to_be_bytes());
            }
            rehash_preimage(&mut bad, words);
            assert_eq!(verify_sample(&bad), Err(WireError::Preimage));
        }
        for word in if tag == ROTATE { &[5, 9][..] } else { &[5][..] } {
            let mut bad = wire.clone();
            bad[PREFIX_BYTES + word * 32 + 16] = 1;
            rehash_preimage(&mut bad, words);
            assert_eq!(verify_sample(&bad), Err(WireError::Preimage));
        }
    }
}

#[test]
fn typed_preimage_width_boundaries() {
    // Each pair is a word and the first byte of its address or uint64 value.
    for (tag, words, fields) in [
        (
            EXECUTE,
            EXECUTE_WORDS,
            &[(2, 12), (7, 24), (8, 12), (10, 24), (12, 24), (13, 24)][..],
        ),
        (CANCEL, CANCEL_WORDS, &[(2, 12), (7, 24), (8, 24)][..]),
        (
            ROTATE,
            ROTATE_WORDS,
            &[(2, 12), (7, 24), (11, 24), (12, 24)][..],
        ),
    ] {
        let (_, _, wire) = sample(tag);
        for &(word, start) in fields {
            let at = PREFIX_BYTES + word * 32 + start;
            let mut bad = wire.clone();
            bad[at - 1] = 1;
            rehash_preimage(&mut bad, words);
            assert_eq!(verify_sample(&bad), Err(WireError::Preimage), "word {word}");
            let mut wide = wire.clone();
            wide[at] = 0xff;
            rehash_preimage(&mut wide, words);
            assert!(parse_sample(&wide).is_ok(), "word {word}");
        }
    }
}

#[test]
fn rotate_checks_successor_and_inclusive_window() {
    let (statement, _, wire) = sample(ROTATE);
    // Shared with testRotationWireVector in QuorumRotationE2E.t.sol.
    assert_eq!(
        statement.action_digest,
        [
            88, 188, 202, 11, 105, 48, 84, 175, 113, 248, 20, 99, 173, 35, 192, 207, 116, 253, 180,
            4, 9, 231, 111, 139, 17, 182, 44, 48, 109, 122, 201, 86
        ]
    );
    let replace = |index: usize, value: Word| {
        let mut bad = wire.clone();
        let at = PREFIX_BYTES + index * 32;
        bad[at..at + 32].copy_from_slice(&value);
        rehash_preimage(&mut bad, ROTATE_WORDS);
        bad
    };
    assert_eq!(
        verify_sample(&replace(8, [0; 32])),
        Err(WireError::Preimage)
    );
    for limb in 0..6 {
        let mut root = [0; 32];
        let start = (limb % 4) * 8;
        let range = start..start + 8;
        root[range.clone()].copy_from_slice(&(P - 1).to_be_bytes());
        assert!(parse_sample(&replace(8 + limb / 4, root)).is_ok());
        root[range].copy_from_slice(&P.to_be_bytes());
        assert_eq!(
            verify_sample(&replace(8 + limb / 4, root)),
            Err(WireError::Preimage)
        );
    }
    let policy = Policy::new(Mode::Weighted, 64, 3, 1).unwrap();
    assert_eq!(
        verify_sample(&replace(10, policy.to_bytes())),
        Err(WireError::Preimage)
    );
    let mut invalid = Policy::new(Mode::Weighted, 64, 3, 2).unwrap().to_bytes();
    invalid[31] = 1;
    assert_eq!(
        verify_sample(&replace(10, invalid)),
        Err(WireError::Preimage)
    );
    assert_eq!(
        verify_sample(&replace(12, [0; 32])),
        Err(WireError::Preimage)
    );
    let mut same = [0; 32];
    same[31] = 1;
    assert!(parse_sample(&replace(12, same)).is_ok());
}

#[test]
fn rotate_builder_binds_successor_and_rejects_lockout() {
    let context = RotationContext {
        chain_id: [0xab; 32],
        controller: [0xcd; 20],
        old_root: [7; 48],
        old_policy: Policy::new(Mode::Unweighted, 16, 1, 3).unwrap(),
        rotation_nonce: 0x0102030405060708,
        valid_after: 12,
        valid_until: 34,
    };
    let roster = Roster::new(&[Member {
        public_key: [1; 32],
        weight: 3,
    }])
    .unwrap();
    let policy = Policy::new(Mode::Weighted, 64, 3, 4).unwrap();
    let preimage = build_rotate_preimage(context, &roster, policy).unwrap();
    let ActionPreimage::Rotate(words) = &preimage else {
        panic!()
    };
    let words = words.words();
    assert_eq!(words[1], context.chain_id);
    assert_eq!(words[2][12..], context.controller);
    assert_eq!(words[7][24..], context.rotation_nonce.to_be_bytes());
    assert_eq!(
        words[8..10].as_flattened()[..48],
        encode_hash(roster.root())
    );
    assert_eq!(words[10], policy.to_bytes());
    assert_eq!(words[11][24..], 12u64.to_be_bytes());
    assert_eq!(words[12][24..], 34u64.to_be_bytes());
    let st = ParentStatement {
        roster_root: context.old_root,
        action_digest: keccak256(preimage.as_bytes()),
        policy_word: context.old_policy.to_bytes(),
    };
    let wire = encode_quorum_proof(
        &st.to_bytes(),
        &preimage,
        &[0; CONTEXT_BYTES + L2_HEADER_BYTES],
    );
    assert_eq!(parse_sample(&wire).unwrap().capacity, Capacity::C16);
    for invalid in [
        Policy::new(Mode::Weighted, 64, 4, 4).unwrap(),
        Policy::new(Mode::Unweighted, 16, 1, 4).unwrap(),
    ] {
        assert_eq!(
            build_rotate_preimage(context, &roster, invalid),
            Err(WireError::UnreachableThreshold)
        );
    }
    for epoch in [2, 3] {
        let stale = Policy::new(Mode::Weighted, 64, 3, epoch).unwrap();
        assert_eq!(
            build_rotate_preimage(context, &roster, stale),
            Err(WireError::Preimage)
        );
    }
    let reversed = RotationContext {
        valid_after: 35,
        ..context
    };
    assert_eq!(
        build_rotate_preimage(reversed, &roster, policy),
        Err(WireError::Preimage)
    );
}

#[test]
fn modexp_refusal_is_exact_and_execute_only() {
    let target = PREFIX_BYTES + 8 * 32;
    let (_, _, wire) = sample(EXECUTE);
    for low in [[0, 4], [0, 6], [1, 5]] {
        let mut near = wire.clone();
        near[target + 30..target + 32].copy_from_slice(&low);
        rehash_preimage(&mut near, EXECUTE_WORDS);
        assert!(parse_sample(&near).is_ok(), "target {low:?}");
    }
    // A matching digest does not admit the refused target.
    let mut refused = wire.clone();
    refused[target + 31] = 5;
    rehash_preimage(&mut refused, EXECUTE_WORDS);
    assert_eq!(verify_sample(&refused), Err(WireError::ModexpTarget));
    // Word eight of a cancel preimage is its expiry.
    let (_, _, mut cancel) = sample(CANCEL);
    cancel[target + 31] = 5;
    rehash_preimage(&mut cancel, CANCEL_WORDS);
    assert!(parse_sample(&cancel).is_ok());
}

#[test]
fn outer_header_layout_and_query_parameters() {
    let outer = l2_key().params;
    assert_eq!(L2_OOD.start, 2 * 48);
    assert_eq!(L2_OOD.len(), 24 * ood_len::<QuorumWrapAir<4>>());
    assert_eq!(L2_FINAL.start, L2_OOD.end + 3 * 48);
    assert_eq!(L2_FINAL.len(), 24 * outer.final_len);
    assert_eq!(L2_HEADER_BYTES, L2_FINAL.end + 8);
    assert_eq!(
        (outer.grinding, outer.queries, outer.dedup_queries),
        (29, 17, true)
    );
    let inner = quorum_air::l1b::L1_PARAMS;
    assert_eq!(
        (inner.grinding, inner.queries, inner.dedup_queries),
        (24, 28, false)
    );
}

fn inner_context() -> ([Fp; CONTEXT], ParentStatement) {
    let mut context = [Fp::ZERO; CONTEXT];
    context[42 + 3 * 251] = Fp::ONE;
    let statement = ParentStatement {
        roster_root: [0; 48],
        action_digest: [0; 32],
        policy_word: Policy::new(Mode::Weighted, 16, 1, 1).unwrap().to_bytes(),
    };
    (context, statement)
}

fn grind_inner_context(context: &[Fp; CONTEXT], statement: &ParentStatement) -> u64 {
    let key = l1b_key::<4>().unwrap();
    let mut t = key.prefix::<QuorumL1bAir<4>>().unwrap();
    let digest = |i: usize| context[i..i + 6].try_into().unwrap();
    let cubic = |s: &[Fp]| -> Vec<Fp3> { s.as_chunks::<3>().0.iter().copied().map(Fp3).collect() };
    t.absorb_fp_slice(&statement.words());
    t.absorb_digest(digest(0));
    let _ = (t.squeeze_fp3(), t.squeeze_fp3());
    t.absorb_digest(digest(6));
    let _ = t.squeeze_fp3();
    t.absorb_digest(digest(12));
    loop {
        if t.squeeze_fp3().0[2] != Fp::ZERO {
            break;
        }
    }
    t.absorb_fp3_slice(&cubic(&context[42..933]));
    let _ = (t.squeeze_fp3(), t.squeeze_fp3());
    t.squeeze_fp3();
    for j in 0..3 {
        t.absorb_digest(digest(18 + 6 * j));
        let _ = t.squeeze_fp3();
    }
    t.absorb_fp3_slice(&cubic(&context[933..]));
    t.grind(L1_PARAMS.grinding)
}

#[test]
fn transcript_multiproof_and_ood_errors() {
    let (context, statement) = inner_context();
    let witness = grind_inner_context(&context, &statement);
    let inner = L1Transcript::<4>::replay(&context, witness, &statement).unwrap();
    assert_eq!(check_l1b_identity(&inner), Err(WireError::OodL1b));
    let air = inner.outer_air([0; 32]).unwrap();
    let mut key = l2_key();
    let bytes = [0; L2_HEADER_BYTES];
    let header = L2Header::parse(&bytes).unwrap();
    assert!(matches!(
        header.replay::<4>(&key, [0; 32], inner.public()),
        Err(WireError::Grinding),
    ));
    key.period = 3;
    assert!(matches!(
        header.replay::<4>(&key, [0; 32], inner.public()),
        Err(WireError::Transcript),
    ));
    let key = l2_key();
    assert!(matches!(
        decode_multiproof(&air, &key, inner.public(), &[]),
        Err(WireError::Multiproof),
    ));
    let mut ood = vec![Fp3::ZERO; ood_len::<QuorumWrapAir<4>>()];
    ood[77] = Fp3::ONE;
    assert_eq!(
        fixture_transcript().check_identity(&air, &key, inner.public(), &ood),
        Err(WireError::OodL2),
    );
}

fn fixture_transcript() -> L2Transcript {
    L2Transcript {
        alpha: Fp3::ONE,
        z: Fp3([Fp::ZERO, Fp::ZERO, Fp::ONE]),
        rho: Fp3::ONE,
        linear: Fp3::ONE,
        eta: quorum_zk::Eta::new(Fp3::ONE).unwrap(),
        beta: [Fp3::ONE; 3],
        draws: vec![1],
    }
}

#[test]
fn fri_rejects_bad_fold_and_final_value() {
    let opening = |width| Opening {
        salt: Some([0; 32]),
        row: vec![Fp::ZERO; width],
        path: GenericMerkleProof { siblings: vec![] },
    };
    let mut proof = Proof {
        main: [0; 48],
        aux: None,
        quotient: [0; 48],
        ood: vec![Fp3::ZERO; 123],
        fri: vec![[0; 48]; 3],
        final_poly: vec![Fp3::ZERO; 65],
        nonce: 0,
        queries: vec![Query {
            main: opening(70),
            fixed: None,
            aux: None,
            quotient: opening(27),
            fri: vec![opening(24); 3],
        }],
    };
    let transcript = fixture_transcript();
    let key = l2_key();
    assert_eq!(transcript.check_fri::<4>(&key, &proof), Ok(()));
    proof.queries[0].fri[0].row[0] = Fp::ONE;
    assert_eq!(transcript.check_fri::<4>(&key, &proof), Err(WireError::Fri));
    proof.queries[0].fri[0].row[0] = Fp::ZERO;
    for limb in [21, 24] {
        proof.queries[0].quotient.row[limb] = Fp::ONE;
        assert_eq!(transcript.check_fri::<4>(&key, &proof), Err(WireError::Fri));
        proof.queries[0].quotient.row[limb] = Fp::ZERO;
    }
    proof.final_poly[64] = Fp3::ONE;
    assert_eq!(transcript.check_fri::<4>(&key, &proof), Err(WireError::Fri));
}
