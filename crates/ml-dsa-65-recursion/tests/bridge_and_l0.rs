//! Unit and integration tests for the `ML-DSA-65` (`SCHEME_ID = 0x04`) statement-independent
//! L0 AIR (`MlDsa65RecL0Air`), domain separation, sorted `MlDsaRoster`, and `QuorumBridgeVerifier`.

#![forbid(unsafe_code)]

use core::ops::{Add, Mul, Sub};
use ml_dsa_65::{BETA, CHALLENGE_LEN, GAMMA1, SIG_LEN, keygen, sign, verify};
use ml_dsa_65_recursion::{
    l0_air::{
        AUX_COLS, FIXED_COLS, MAIN_COLS, MAX_DEGREE, MlDsa65RecL0Air, NUM_CONSTRAINTS, ROWS,
        build_trace, fixed_columns, public_words,
    },
    *,
};
use pq_field::{Fp, Fp3};
use pq_hash::keccak256;
use stark_core::{Air, Columns, Frame, root};

const DOMAIN_A: Word32 = [0x5a; 32];
const ACTION_A: Word32 = [0xa5; 32];

fn sample_keypair(seed_byte: u8) -> ([u8; MLDSA_PK_LEN], [u8; MLDSA_SIG_LEN]) {
    let (pk, sk) = keygen(&[seed_byte; 32]);
    let msg = signing_message(&DOMAIN_A, &ACTION_A);
    let sig = sign(&sk, &msg, b"").unwrap();
    assert!(verify(&pk, &msg, b"", &sig));
    (pk, sig)
}

fn eval_l0_residuals(
    main: &Columns<Fp>,
    public: &[Fp; L0_PUBLIC_INPUTS_LEN],
    rows: impl IntoIterator<Item = usize>,
) -> Vec<(usize, usize)> {
    let air = MlDsa65RecL0Air;
    let fixed = fixed_columns();
    let challenges = [
        Fp3([Fp::from(11), Fp::from(3), Fp::ONE]),
        Fp3([Fp::from(19), Fp::from(5), Fp::from(2)]),
    ];
    let aux = air.auxiliary(main, public, challenges).unwrap();
    let pub_eval = air.public_eval(public, challenges);
    let g = root(ROWS);
    let mut failures = Vec::new();
    for row in rows {
        let read = |col: usize, r: usize| -> Fp3 {
            if col < MAIN_COLS {
                Fp3::from_base(main[col][r])
            } else if col < MAIN_COLS + FIXED_COLS {
                Fp3::from_base(fixed[col - MAIN_COLS][r])
            } else {
                aux[col - MAIN_COLS - FIXED_COLS][r]
            }
        };
        let current: Vec<Fp3> = (0..MAIN_COLS + FIXED_COLS + AUX_COLS)
            .map(|c| read(c, row))
            .collect();
        let next: Vec<Fp3> = MlDsa65RecL0Air::NEXT_COLS
            .iter()
            .map(|&c| read(c, (row + 1) % ROWS))
            .collect();
        let mut count = 0;
        air.eval_constraints(
            Frame {
                x: Fp3::from_base(g.pow(row as u64)),
                current: &current,
                next: &next,
                public,
                challenges,
                public_eval: pub_eval,
            },
            |v| {
                if v != Fp3::ZERO {
                    failures.push((row, count));
                }
                count += 1;
            },
        );
        assert_eq!(count, NUM_CONSTRAINTS);
    }
    failures
}

#[test]
fn scheme_ids_and_domain_tags_are_disjoint() {
    assert_eq!(SCHEME_ID_SLH_DSA, 0x01);
    assert_eq!(SCHEME_ID_LEAN_SPHINCS, 0x02);
    assert_eq!(SCHEME_ID_FALCON_512, 0x03);
    assert_eq!(SCHEME_ID_ML_DSA_65, 0x04);
    assert_eq!(SCHEME_ID_CALENDAR_SHRINCS, 0x05);
    assert_eq!(SCHEME_ID_LEAN_XMSS, 0x06);

    let tags = [
        MLDSA_KEY_ID_TAG,
        MLDSA_OCCUPIED_LEAF_TAG,
        MLDSA_NODE_TAG,
        MLDSA_EMPTY_LEAF_TAG,
        MLDSA_BRIDGE_CLAIM_TAG,
        MLDSA_GROUP_SUMMARY_TAG,
        SLH_KEY_ID_TAG,
        SLH_OCCUPIED_LEAF_TAG,
        SLH_NODE_TAG,
        SLH_EMPTY_LEAF_TAG,
        LEAN_KEY_ID_TAG,
        LEAN_OCCUPIED_LEAF_TAG,
        LEAN_NODE_TAG,
        LEAN_EMPTY_LEAF_TAG,
    ];
    for (i, &a) in tags.iter().enumerate() {
        for &b in &tags[i + 1..] {
            assert_ne!(a, b);
        }
    }

    let (pk, _) = sample_keypair(0x21);
    let ml_id = key_id(&pk);
    let mut prefix32 = [0u8; 32];
    prefix32.copy_from_slice(&pk[..32]);
    let mut prefix40 = [0u8; 40];
    prefix40.copy_from_slice(&pk[..40]);
    assert_ne!(ml_id, slh_dsa_key_id_v1(&prefix32));
    assert_ne!(ml_id, lean_sphincs_key_id_v1(&prefix40));

    // Reject wrong scheme IDs and wrong public-key byte lengths.
    for bad_scheme in [0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0xff] {
        assert_eq!(
            key_id_checked(bad_scheme, &pk),
            Err(KeyEncodingError::UnsupportedScheme(bad_scheme))
        );
    }
    for bad_len in [0usize, 32, 40, 897, 1951, 1953] {
        let buf = vec![0x42u8; bad_len];
        assert_eq!(
            key_id_checked(SCHEME_ID_ML_DSA_65, &buf),
            Err(KeyEncodingError::InvalidLength {
                expected: MLDSA_PK_LEN,
                actual: bad_len,
            })
        );
    }
}

#[test]
fn l0_symbolic_degree_and_constraint_count() {
    #[derive(Copy, Clone, Default)]
    struct Deg(usize);
    impl air::Field for Deg {
        fn lift(_: Fp) -> Self {
            Self(0)
        }
    }
    impl Add for Deg {
        type Output = Self;
        fn add(self, rhs: Self) -> Self {
            Self(self.0.max(rhs.0))
        }
    }
    impl Sub for Deg {
        type Output = Self;
        fn sub(self, rhs: Self) -> Self {
            Self(self.0.max(rhs.0))
        }
    }
    impl Mul for Deg {
        type Output = Self;
        fn mul(self, rhs: Self) -> Self {
            Self(self.0.checked_add(rhs.0).unwrap())
        }
    }

    let current = vec![Deg(1); MAIN_COLS + FIXED_COLS + AUX_COLS];
    let next = vec![Deg(1); MlDsa65RecL0Air::NEXT_COLS.len()];
    let mut max_deg = 0usize;
    let mut count = 0usize;
    MlDsa65RecL0Air.eval_constraints(
        Frame {
            x: Deg(1),
            current: &current,
            next: &next,
            public: &[],
            challenges: [Deg(0), Deg(0)],
            public_eval: Deg(0),
        },
        |d| {
            max_deg = max_deg.max(d.0);
            count += 1;
        },
    );
    assert_eq!(count, NUM_CONSTRAINTS);
    assert_eq!(max_deg, MAX_DEGREE);
}

#[test]
fn l0_all_rows_and_negative_ablations_across_distinct_keys() {
    let (pk1, sig1) = sample_keypair(0x11);
    let (pk2, sig2) = sample_keypair(0x22);
    assert_ne!(pk1, pk2);
    assert_ne!(sig1, sig2);

    let (id1, main1) = build_trace(&pk1, &DOMAIN_A, &ACTION_A, &sig1).unwrap();
    let (id2, main2) = build_trace(&pk2, &DOMAIN_A, &ACTION_A, &sig2).unwrap();
    assert_ne!(id1, id2);

    let pub1 = public_words(id1, &DOMAIN_A, &ACTION_A);
    let pub2 = public_words(id2, &DOMAIN_A, &ACTION_A);
    assert_eq!(eval_l0_residuals(&main1, &pub1, 0..ROWS), []);
    assert_eq!(eval_l0_residuals(&main2, &pub2, 0..ROWS), []);

    // 1. Public input mismatches (key_id, domainHash, actionHash, schemeId, sentinel).
    for idx in [0, 6, 12, 18, 19] {
        let mut wrong_pub = pub1;
        wrong_pub[idx] += Fp::ONE;
        assert!(
            !eval_l0_residuals(&main1, &wrong_pub, [0]).is_empty(),
            "accepted public mutation at {idx}"
        );
    }

    // 2. Cross-key witness swap under same Fixed key must fail key_id / public binding.
    assert!(!eval_l0_residuals(&main1, &pub2, [0]).is_empty());

    // 3. Corrupted challenge in signature rejected by trace builder.
    let mut bad_chal = sig1;
    bad_chal[0] ^= 0x01;
    assert!(build_trace(&pk1, &DOMAIN_A, &ACTION_A, &bad_chal).is_err());

    // 4. Out-of-range z response (+/- (GAMMA1 - BETA)) rejected by trace builder.
    for sign_dir in [-1i32, 1i32] {
        let mut bad_z = sig1;
        let z = sign_dir * (GAMMA1 - BETA);
        let enc = (GAMMA1 - z).to_le_bytes();
        let start = CHALLENGE_LEN + 5 * 640 - 3;
        bad_z[start] = (bad_z[start] & 15) | (enc[0] << 4);
        bad_z[start + 1] = (enc[0] >> 4) | (enc[1] << 4);
        bad_z[start + 2] = (enc[1] >> 4) | (enc[2] << 4);
        assert!(build_trace(&pk1, &DOMAIN_A, &ACTION_A, &bad_z).is_err());
    }

    // 5. Malformed hint count (> OMEGA = 55) rejected.
    let mut bad_hint = sig1;
    bad_hint[SIG_LEN - 1] = 56;
    assert!(build_trace(&pk1, &DOMAIN_A, &ACTION_A, &bad_hint).is_err());

    // 6. Direct trace tampering: flip a t1 bit on row 0 without changing TR sponge -> fails stream check at row 2047 and Poseidon2 key_id!
    let mut tampered_t1 = main1.clone();
    tampered_t1[3797][0] = Fp::ONE - tampered_t1[3797][0];
    assert!(!eval_l0_residuals(&tampered_t1, &pub1, [0, 1538, ROWS - 1]).is_empty());

    // 7. Direct trace tampering: perturb W_COL[0] -> fails negacyclic degree-511 product identity on row 0!
    let mut tampered_w = main1.clone();
    tampered_w[3820][17] += Fp::ONE;
    assert!(!eval_l0_residuals(&tampered_w, &pub1, [0, 17]).is_empty());

    // 8. Direct trace tampering: perturb final SampleInBall BALL_C[210] at FY_CHECK_ROW (2000) -> fails SampleInBall check!
    let mut tampered_ball = main1;
    tampered_ball[1678 + 210][2000] += Fp::ONE;
    assert!(!eval_l0_residuals(&tampered_ball, &pub1, [1999, 2000]).is_empty());
}

#[test]
fn quorum_bridge_distinct_keys_and_negatives() {
    let mut keypairs = Vec::new();
    let mut members = Vec::new();
    for i in 1..=5u8 {
        let (pk, sk) = keygen(&[i * 13; 32]);
        members.push(MlDsaMember::new(pk, u32::from(i)));
        keypairs.push((pk, sk));
    }

    // Reject dummy key enrollment.
    let mut with_dummy = members.clone();
    with_dummy.push(MlDsaMember::new(DUMMY_PK_1952, 1));
    assert_eq!(
        MlDsaRoster::new(&with_dummy).unwrap_err(),
        RosterError::DummyKeyEnrolled
    );

    // Weighted 3-of-5 roster (weights 1..=5, threshold = 8).
    let roster = MlDsaRoster::new(&members).unwrap();
    let policy = Policy::new(Mode::Weighted, 16, 8, 1).unwrap();
    assert!(roster.meets_policy(policy));
    let stmt = QuorumStatement::new(
        roster.poseidon_root_bytes(),
        roster.erc8569_root(),
        DOMAIN_A,
        ACTION_A,
        policy.to_bytes(),
    );
    assert_eq!(
        stmt.erc8569_action_digest(),
        action_digest_for(
            &roster.erc8569_root(),
            &policy.to_bytes(),
            &DOMAIN_A,
            &ACTION_A
        )
    );

    let msg = stmt.signing_message();
    let make_approval = |r_idx: u8| -> QuorumApproval {
        let (id_bytes, m) = roster.member_at(r_idx).unwrap();
        let (_, sk) = keypairs
            .iter()
            .find(|(pk, _)| pk == &*m.public_key)
            .unwrap();
        let sig = sign(sk, &msg, b"").unwrap();
        QuorumApproval::from_raw(
            r_idx,
            *m.public_key,
            m.weight,
            roster.poseidon_path(id_bytes).unwrap(),
            roster.keccak_path(id_bytes).unwrap(),
            sig,
        )
    };

    // Pass approvals out of order; bridge sorts canonically by key_id and verifies threshold.
    let mut approvals = Vec::new();
    let mut weight_sum = 0u32;
    for r_idx in (0..5u8).rev() {
        let app = make_approval(r_idx);
        weight_sum += app.weight;
        approvals.push(app);
        if weight_sum >= 8 && approvals.len() >= 3 {
            break;
        }
    }
    let cert = QuorumBridgeVerifier::build_and_verify(stmt, &approvals).unwrap();
    assert_eq!(cert.total_approvals, approvals.len() as u32);
    assert!(cert.total_weight >= 8);
    assert_eq!(cert.padded_l1b_public_words().unwrap().len(), 16 * 20);

    // Negative: duplicate signer index rejected.
    let dup = vec![approvals[0].clone(), approvals[0].clone()];
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(stmt, &dup),
        Err(QuorumError::DuplicateSignerIndex(_))
    ));

    // Negative: threshold not met.
    let high_policy = Policy::new(Mode::Weighted, 16, 100, 1).unwrap();
    let high_stmt = QuorumStatement {
        policy_word: high_policy.to_bytes(),
        ..stmt
    };
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(high_stmt, &approvals),
        Err(QuorumError::ThresholdNotMet { .. })
    ));

    // Negative: wrong actionHash or wrong domainHash invalidates signatures.
    let wrong_action = QuorumStatement {
        action_hash: keccak256(b"wrong-action"),
        ..stmt
    };
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(wrong_action, &approvals),
        Err(QuorumError::InvalidSignature { .. })
    ));
    let wrong_domain = QuorumStatement {
        domain_hash: keccak256(b"wrong-domain"),
        ..stmt
    };
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(wrong_domain, &approvals),
        Err(QuorumError::InvalidSignature { .. })
    ));

    // Negative: wrong rosterRoot rejected.
    let wrong_roster = QuorumStatement {
        erc8569_roster_root: [0x99; 32],
        ..stmt
    };
    assert!(matches!(
        QuorumBridgeVerifier::build_and_verify(wrong_roster, &approvals),
        Err(QuorumError::UnenrolledSigner { .. })
    ));
}
