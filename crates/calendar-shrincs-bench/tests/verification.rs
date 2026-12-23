// SPDX-License-Identifier: MIT
//! Comprehensive positive, adversarial/negative, boundary, instrumentation, and cost-model
//! tests for the EXPERIMENTAL / PROTOTYPE / NON-NIST Calendar-SHRINCS benchmark crate.

#![forbid(unsafe_code)]

use calendar_shrincs_bench::{
    DISABLED_CALENDAR_ROOT, FALLBACK_ENVELOPE_SIG_LEN, FAST_ENVELOPE_SIG_LEN, INNER_TAG_FALLBACK,
    INNER_TAG_FAST, LEAVES_PER_EPOCH, MAX_EPOCHS, MAX_REPLICAS, OUTER_MODE_FALLBACK,
    OUTER_MODE_FAST, SparseCalendar, VerifiedEnvelope, VerifiedFast, VerifyError,
    disabled_calendar_root,
    fallback::{FallbackSigner, verify_proof, verify_proof_counted},
    keccak::keccak256,
    master_commitment,
    stark_cost::{
        CALENDAR_FALLBACK_GEOM, CALENDAR_FAST_GEOM, DIRECT_CALENDAR_FALLBACK_STEADY_PK_SIG,
        DIRECT_CALENDAR_FAST_FLOOR_PK_SIG, DIRECT_CALENDAR_FAST_STEADY_PK_SIG,
        DIRECT_FALCON_512_KECCAK_PK_SIG, DIRECT_FALCON_512_SHAKE_PK_SIG, DIRECT_LEAN_PK_SIG,
        DIRECT_ML_DSA_65_FLOOR, DIRECT_SLH_PK_SIG, ENTRYPOINT_V07_FALLBACK_CALLDATA,
        ENTRYPOINT_V07_FAST_CALLDATA, FALCON_512_GEOM, LEAN_GEOM, ML_DSA_65_GEOM, SLH_GEOM,
        VerifyMode, entrypoint_v07_erc20_calldata,
    },
    tree::hash20,
    verify_envelope, verify_envelope_counted,
};

#[test]
fn disabled_calendar_root_matches_keccak256_constant() {
    assert_eq!(DISABLED_CALENDAR_ROOT, disabled_calendar_root());
    assert_ne!(DISABLED_CALENDAR_ROOT, [0u8; 20]);
}

#[test]
fn valid_fast_envelope_roundtrip_and_boundary_coordinates() {
    let cal = SparseCalendar::sparse([0x42u8; 32], &[(0, 0), (1, 3), (MAX_EPOCHS - 1, 7)]);
    let pk = cal.public_key();
    let cases = [
        (0u16, 0u8, 0u16, [0x01u8; 32]),
        (1, 3, 1_024, [0x22u8; 32]),
        (
            MAX_EPOCHS - 1,
            MAX_REPLICAS - 1,
            LEAVES_PER_EPOCH - 1,
            [0xffu8; 32],
        ),
    ];
    for (epoch, replica, leaf, digest) in cases {
        let sig = cal
            .sign_fast_envelope(epoch, replica, leaf, &digest)
            .unwrap();
        assert_eq!(sig.len(), FAST_ENVELOPE_SIG_LEN);
        assert_eq!(sig[0], OUTER_MODE_FAST);
        assert_eq!(sig[1], INNER_TAG_FAST);
        assert_eq!(&sig[7..13], &[0u8; 6]);

        let expected = VerifiedEnvelope::Fast(VerifiedFast {
            epoch,
            replica,
            leaf,
        });
        assert_eq!(verify_envelope(&pk, &digest, &sig), Ok(expected));
        let (verdict, ops) = verify_envelope_counted(&pk, &digest, &sig).unwrap();
        assert_eq!(verdict, expected);
        assert_eq!(ops.mode, VerifyMode::FastPath);
        assert_eq!(ops.counter.keccak256_calls, 486);
        assert_eq!(ops.counter.keccak256_perms, 498);
        assert_eq!(ops.counter.shake256_calls, 0);
        assert_eq!(ops.counter.shake256_perms, 0);
        assert_eq!(ops.total_keccak_f_perms(), 498);
        assert_eq!(ops.bottom_wots_perms, 233);
        assert_eq!(ops.bottom_merkle_perms, 10);
        assert_eq!(ops.top_wots_perms, 233);
        assert_eq!(ops.top_merkle_perms, 5);
        assert_eq!(ops.calendar_merkle_perms, 16);
        assert_eq!(ops.commitment_perms, 1);
        assert_eq!(ops.breakdown_sum(), ops.total_keccak_f_perms());
    }
}

#[test]
fn valid_fallback_envelope_roundtrip_active_and_fallback_only() {
    let digest = [0x99u8; 32];
    for cal in [
        SparseCalendar::sparse([0x42u8; 32], &[(1, 0)]),
        SparseCalendar::fallback_only([0x42u8; 32]),
    ] {
        let pk = cal.public_key();
        let sig = cal.sign_fallback_envelope(&digest).unwrap();
        assert_eq!(sig.len(), FALLBACK_ENVELOPE_SIG_LEN);
        assert_eq!(sig[0], OUTER_MODE_FALLBACK);
        assert_eq!(sig[1], INNER_TAG_FALLBACK);

        assert_eq!(
            verify_envelope(&pk, &digest, &sig),
            Ok(VerifiedEnvelope::Fallback)
        );
        let (verdict, ops) = verify_envelope_counted(&pk, &digest, &sig).unwrap();
        assert_eq!(verdict, VerifiedEnvelope::Fallback);
        assert_eq!(ops.mode, VerifyMode::FallbackPath);
        assert_eq!(ops.counter.keccak256_calls, 902);
        assert_eq!(ops.counter.keccak256_perms, 922);
        assert_eq!(ops.counter.shake256_calls, 0);
        assert_eq!(ops.counter.shake256_perms, 0);
        assert_eq!(ops.commitment_perms, 2);
        assert_eq!(ops.fallback_h_msg_perms, 1);
        assert_eq!(ops.fallback_fors_tree_perms, 187);
        assert_eq!(ops.fallback_fors_roots_perms, 3);
        assert_eq!(ops.fallback_hypertree_wots_perms, 699);
        assert_eq!(ops.fallback_hypertree_merkle_perms, 30);
        assert_eq!(ops.breakdown_sum(), ops.total_keccak_f_perms());
    }
}

#[test]
fn upstream_leansphincs_b8baf1b_kat_parity() {
    // Verified against ethereum/lean-sphincs@b8baf1b standard profile reference.
    let signer = FallbackSigner::new([0x5au8; 32]);
    let expected_pk: [u8; 40] = [
        0x51, 0xae, 0xd5, 0x03, 0xd5, 0x44, 0xf3, 0x5d, 0x59, 0xff, 0xc7, 0xb7, 0x35, 0xba, 0x7c,
        0x20, 0xe6, 0xfe, 0xbc, 0xc5, 0xd7, 0xde, 0x7c, 0xf3, 0x26, 0xc3, 0xd7, 0xa3, 0x34, 0xaa,
        0xe8, 0x84, 0x84, 0x4b, 0x7a, 0xcb, 0x24, 0x04, 0x80, 0xd6,
    ];
    assert_eq!(signer.pk(), expected_pk);

    let digest = [0xc3u8; 32];
    let mut sig = Vec::new();
    signer.sign(&digest, &mut sig).unwrap();
    assert_eq!(sig.len(), 6_772);
    assert!(verify_proof(&expected_pk, &digest, &sig));

    let counts = verify_proof_counted(&expected_pk, &digest, &sig).unwrap();
    assert_eq!(counts.counter.keccak256_calls, 900);
    assert_eq!(counts.counter.keccak256_perms, 920);
    assert_eq!(counts.counter.shake256_calls, 0);
    assert_eq!(counts.h_msg_perms, 1);
    assert_eq!(counts.fors_leaf_and_merkle_perms, 187);
    assert_eq!(counts.fors_roots_perms, 3);
    assert_eq!(counts.hypertree_wots_perms, 699);
    assert_eq!(counts.hypertree_merkle_perms, 30);

    // Tamper final byte -> rejected.
    let mut bad = sig.clone();
    bad[6_771] ^= 1;
    assert!(!verify_proof(&expected_pk, &digest, &bad));
    assert!(verify_proof_counted(&expected_pk, &digest, &bad).is_none());

    // Deterministic signature Keccak-256 fingerprint matches ethereum/lean-sphincs@b8baf1b KAT.
    let expected_sig_keccak: [u8; 32] = [
        0x65, 0x3a, 0x89, 0x6f, 0xcb, 0xce, 0x08, 0x5c, 0xbe, 0x59, 0x1b, 0x71, 0x99, 0x0f, 0x97,
        0x89, 0xce, 0xfe, 0xf4, 0x0c, 0xbb, 0x9f, 0x2f, 0xcc, 0xed, 0xec, 0x44, 0xea, 0x43, 0x90,
        0xb4, 0xaf,
    ];
    assert_eq!(keccak256(&sig), expected_sig_keccak);
}

#[test]
fn fallback_only_calendar_closes_fast_path_with_disabled_root() {
    let cal = SparseCalendar::fallback_only([0x42u8; 32]);
    assert_eq!(cal.calendar_root(), DISABLED_CALENDAR_ROOT);
    assert!(cal.sign_fast_envelope(0, 0, 0, &[0x11u8; 32]).is_err());

    // Distinct shape binding separates fallback_only keys from sparse calendar keys.
    let sparse = SparseCalendar::sparse([0x42u8; 32], &[(0, 0)]);
    assert_ne!(cal.p(), sparse.p());
    assert_ne!(cal.fallback_pk(), sparse.fallback_pk());
    assert_ne!(cal.public_key(), sparse.public_key());
}

#[test]
fn fast_tampered_wots_merkle_and_commitment_rejected() {
    let cal = SparseCalendar::sparse([0x33u8; 32], &[(2, 5)]);
    let pk = cal.public_key();
    let digest = [0x55u8; 32];
    let sig = cal.sign_fast_envelope(2, 5, 19, &digest).unwrap();

    // Wrong digest rejected (either WOTS+C sum fails or master commitment fails).
    let mut bad_digest = digest;
    bad_digest[0] ^= 1;
    assert!(verify_envelope(&pk, &bad_digest, &sig).is_err());

    // Tampered bottom WOTS+C chain node (outer offset 13 + 4 = 17..817).
    let mut bad_bottom_wots = sig;
    bad_bottom_wots[25] ^= 0x80;
    assert_eq!(
        verify_envelope(&pk, &digest, &bad_bottom_wots),
        Err(VerifyError::TopWotsFailed)
    );

    // Tampered bottom Merkle auth path (outer offset 817..1017).
    let mut bad_bottom_merkle = sig;
    bad_bottom_merkle[820] ^= 0x01;
    assert!(matches!(
        verify_envelope(&pk, &digest, &bad_bottom_merkle),
        Err(VerifyError::TopWotsFailed | VerifyError::MasterCommitmentMismatch)
    ));

    // Tampered top WOTS+C chain node (outer offset 1017 + 4 = 1021..1821).
    let mut bad_top_wots = sig;
    bad_top_wots[1_040] ^= 0x40;
    assert_eq!(
        verify_envelope(&pk, &digest, &bad_top_wots),
        Err(VerifyError::MasterCommitmentMismatch)
    );

    // Tampered top Merkle auth path (outer offset 1821..1921).
    let mut bad_top_merkle = sig;
    bad_top_merkle[1_850] ^= 0x02;
    assert_eq!(
        verify_envelope(&pk, &digest, &bad_top_merkle),
        Err(VerifyError::MasterCommitmentMismatch)
    );

    // Tampered calendar Merkle auth path (outer offset 1921..2241).
    let mut bad_cal_merkle = sig;
    bad_cal_merkle[2_100] ^= 0x10;
    assert_eq!(
        verify_envelope(&pk, &digest, &bad_cal_merkle),
        Err(VerifyError::MasterCommitmentMismatch)
    );

    // Tampered fallback hash (outer offset 2241..2261).
    let mut bad_fb_hash = sig;
    bad_fb_hash[2_260] ^= 0x01;
    assert_eq!(
        verify_envelope(&pk, &digest, &bad_fb_hash),
        Err(VerifyError::MasterCommitmentMismatch)
    );

    // Full 20-byte master root comparison: flipping byte 0 or byte 19 of R_master fails.
    for offset in [20usize, 39usize] {
        let mut mutated_pk = pk;
        mutated_pk[offset] ^= 1;
        assert_eq!(
            verify_envelope(&mutated_pk, &digest, &sig),
            Err(VerifyError::MasterCommitmentMismatch)
        );
    }
}

#[test]
fn fast_genuine_chain_wrong_wots_digit_sum_rejected() {
    let cal = SparseCalendar::sparse([0x42u8; 32], &[(1, 0)]);
    let pk = cal.public_key();
    let digest = [0x01u8; 32];

    let (c_low, sum_low) = cal
        .find_bottom_counter(1, 0, 0, &digest, 0, |s| s < 375)
        .unwrap();
    let (c_high, sum_high) = cal
        .find_bottom_counter(1, 0, 0, &digest, 0, |s| s > 375)
        .unwrap();
    assert!(sum_low < 375 && sum_high > 375);

    let (sig_low, _) = cal
        .sign_fast_envelope_with_bottom_counter(1, 0, 0, &digest, c_low)
        .unwrap();
    let (sig_high, _) = cal
        .sign_fast_envelope_with_bottom_counter(1, 0, 0, &digest, c_high)
        .unwrap();

    assert_eq!(
        verify_envelope(&pk, &digest, &sig_low),
        Err(VerifyError::BottomWotsFailed)
    );
    assert_eq!(
        verify_envelope(&pk, &digest, &sig_high),
        Err(VerifyError::BottomWotsFailed)
    );
}

#[test]
fn fast_invalid_coordinates_and_nonzero_padding_rejected() {
    let cal = SparseCalendar::sparse([0x19u8; 32], &[(1, 2)]);
    let pk = cal.public_key();
    let digest = [0x7au8; 32];
    let sig = cal.sign_fast_envelope(1, 2, 5, &digest).unwrap();

    // Non-zero padding at every single byte in outer offsets 7..13 (inner 6..12) rejected.
    for pad_idx in 7..13usize {
        let mut bad = sig;
        bad[pad_idx] = 0x01;
        assert_eq!(
            verify_envelope(&pk, &digest, &bad),
            Err(VerifyError::NonZeroPadding)
        );
        assert_eq!(
            verify_envelope_counted(&pk, &digest, &bad),
            Err(VerifyError::NonZeroPadding)
        );
    }

    // Epoch >= 8192 rejected.
    for bad_epoch in [MAX_EPOCHS, u16::MAX] {
        let mut bad = sig;
        bad[2..4].copy_from_slice(&bad_epoch.to_be_bytes());
        assert_eq!(
            verify_envelope(&pk, &digest, &bad),
            Err(VerifyError::EpochOutOfRange(bad_epoch))
        );
    }

    // Replica >= 8 rejected.
    for bad_replica in [MAX_REPLICAS, u8::MAX] {
        let mut bad = sig;
        bad[4] = bad_replica;
        assert_eq!(
            verify_envelope(&pk, &digest, &bad),
            Err(VerifyError::ReplicaOutOfRange(bad_replica))
        );
    }

    // Leaf >= 32768 rejected.
    for bad_leaf in [LEAVES_PER_EPOCH, u16::MAX] {
        let mut bad = sig;
        bad[5..7].copy_from_slice(&bad_leaf.to_be_bytes());
        assert_eq!(
            verify_envelope(&pk, &digest, &bad),
            Err(VerifyError::LeafOutOfRange(bad_leaf))
        );
    }
}

#[test]
fn envelope_framing_lengths_zero_keys_and_disabled_root_rejected() {
    let cal = SparseCalendar::sparse([0x21u8; 32], &[(0, 1)]);
    let pk = cal.public_key();
    let digest = [0x0cu8; 32];
    let fast_sig = cal.sign_fast_envelope(0, 1, 0, &digest).unwrap();
    let fb_sig = cal.sign_fallback_envelope(&digest).unwrap();

    // Empty and unknown outer mode bytes.
    assert_eq!(
        verify_envelope(&pk, &digest, &[]),
        Err(VerifyError::EmptySignature)
    );
    for bad_mode in [0x00u8, 0x03, 0xff] {
        let mut bad = fast_sig;
        bad[0] = bad_mode;
        assert_eq!(
            verify_envelope(&pk, &digest, &bad),
            Err(VerifyError::UnknownOuterMode(bad_mode))
        );
    }

    // Truncated / extended envelope lengths rejected.
    assert_eq!(
        verify_envelope(&pk, &digest, &fast_sig[..FAST_ENVELOPE_SIG_LEN - 1]),
        Err(VerifyError::InvalidLength {
            expected: FAST_ENVELOPE_SIG_LEN,
            actual: FAST_ENVELOPE_SIG_LEN - 1,
        })
    );
    let mut fast_ext = fast_sig.to_vec();
    fast_ext.push(0);
    assert_eq!(
        verify_envelope(&pk, &digest, &fast_ext),
        Err(VerifyError::InvalidLength {
            expected: FAST_ENVELOPE_SIG_LEN,
            actual: FAST_ENVELOPE_SIG_LEN + 1,
        })
    );
    assert_eq!(
        verify_envelope(&pk, &digest, &fb_sig[..FALLBACK_ENVELOPE_SIG_LEN - 1]),
        Err(VerifyError::InvalidLength {
            expected: FALLBACK_ENVELOPE_SIG_LEN,
            actual: FALLBACK_ENVELOPE_SIG_LEN - 1,
        })
    );
    let mut fb_ext = fb_sig.clone();
    fb_ext.push(0);
    assert_eq!(
        verify_envelope(&pk, &digest, &fb_ext),
        Err(VerifyError::InvalidLength {
            expected: FALLBACK_ENVELOPE_SIG_LEN,
            actual: FALLBACK_ENVELOPE_SIG_LEN + 1,
        })
    );

    // Wrong inner tags rejected.
    let mut bad_fast_inner = fast_sig;
    bad_fast_inner[1] = 0x01;
    assert_eq!(
        verify_envelope(&pk, &digest, &bad_fast_inner),
        Err(VerifyError::InvalidInnerTag {
            expected: INNER_TAG_FAST,
            actual: 0x01,
        })
    );
    let mut bad_fb_inner = fb_sig.clone();
    bad_fb_inner[1] = 0x00;
    assert_eq!(
        verify_envelope(&pk, &digest, &bad_fb_inner),
        Err(VerifyError::InvalidInnerTag {
            expected: INNER_TAG_FALLBACK,
            actual: 0x00,
        })
    );

    // Zero p or zero R_master rejected.
    let mut zero_p = pk;
    zero_p[..20].fill(0);
    assert_eq!(
        verify_envelope(&zero_p, &digest, &fast_sig),
        Err(VerifyError::ZeroPublicKey)
    );
    let mut zero_master = pk;
    zero_master[20..].fill(0);
    assert_eq!(
        verify_envelope(&zero_master, &digest, &fast_sig),
        Err(VerifyError::ZeroPublicKey)
    );

    // Zero cal_root in fallback rejected even if R_master is forged to commit to it.
    let mut zero_cal_fb = fb_sig.clone();
    zero_cal_fb[42..62].fill(0);
    let forged_master = master_commitment(&[0u8; 20], &hash20(&zero_cal_fb[2..42]));
    let mut forged_pk = pk;
    forged_pk[20..40].copy_from_slice(&forged_master);
    assert_eq!(
        verify_envelope(&forged_pk, &digest, &zero_cal_fb),
        Err(VerifyError::ZeroCalendarRoot)
    );

    // Tampered fallback bytes rejected.
    for offset in [2usize, 42, 62, 100, 3_900, FALLBACK_ENVELOPE_SIG_LEN - 1] {
        let mut tampered = fb_sig.clone();
        tampered[offset] ^= 1;
        assert!(verify_envelope(&pk, &digest, &tampered).is_err());
    }
}

#[test]
fn cost_model_geometry_calldata_and_5scheme_breakeven_consistency() {
    // EntryPoint v0.7 ERC-20 handleOps calldata matches measured contract suite.
    assert_eq!(ENTRYPOINT_V07_FAST_CALLDATA, 3_268);
    assert_eq!(ENTRYPOINT_V07_FALLBACK_CALLDATA, 7_844);
    assert_eq!(entrypoint_v07_erc20_calldata(FAST_ENVELOPE_SIG_LEN), 3_268);
    assert_eq!(
        entrypoint_v07_erc20_calldata(FALLBACK_ENVELOPE_SIG_LEN),
        7_844
    );

    // Observed instrumentation feeds directly into projected L0 geometry.
    let cal = SparseCalendar::sparse([0x11u8; 32], &[(1, 0)]);
    let pk = cal.public_key();
    let digest = [0x42u8; 32];

    let (_, fast_ops) = verify_envelope_counted(
        &pk,
        &digest,
        &cal.sign_fast_envelope(1, 0, 0, &digest).unwrap(),
    )
    .unwrap();
    let fast_l0 = fast_ops.estimate_l0();
    assert_eq!(fast_l0.round_rows, 498 * 24);
    assert_eq!(fast_l0.semantic_rows, 1_316);
    assert_eq!(fast_l0.active_rows, 13_268);
    assert_eq!(fast_l0.geometry, CALENDAR_FAST_GEOM);
    assert_eq!(fast_l0.geometry.rows, 16_384);
    assert_eq!(fast_l0.geometry.witness_words(), 59_719_680);
    assert_eq!(fast_l0.geometry.constraint_slots(), 93_863_936);

    let (_, fb_ops) =
        verify_envelope_counted(&pk, &digest, &cal.sign_fallback_envelope(&digest).unwrap())
            .unwrap();
    let fb_l0 = fb_ops.estimate_l0();
    assert_eq!(fb_l0.round_rows, 922 * 24);
    assert_eq!(fb_l0.semantic_rows, 2_147);
    assert_eq!(fb_l0.active_rows, 24_275);
    assert_eq!(fb_l0.geometry, CALENDAR_FALLBACK_GEOM);
    assert_eq!(fb_l0.geometry.rows, 32_768);
    assert_eq!(fb_l0.geometry.witness_words(), 119_439_360);
    assert_eq!(fb_l0.geometry.constraint_slots(), 187_727_872);

    // Cross-check all 5 scheme geometries against published benchmarks in this repo.
    assert_eq!(SLH_GEOM.witness_words(), 66_060_288);
    assert_eq!(SLH_GEOM.constraint_slots(), 73_924_608);
    assert_eq!(LEAN_GEOM.witness_words(), 119_439_360);
    assert_eq!(LEAN_GEOM.constraint_slots(), 187_727_872);
    assert_eq!(ML_DSA_65_GEOM.witness_words(), 63_602_688);
    assert_eq!(ML_DSA_65_GEOM.constraint_slots(), 107_544_576);
    assert_eq!(FALCON_512_GEOM.witness_words(), 15_867_904);
    assert_eq!(FALCON_512_GEOM.constraint_slots(), 23_740_416);

    // Cross-check Prague/Osaka EIP-7623 direct tx gas and STARK break-even t*.
    assert_eq!(DIRECT_SLH_PK_SIG.transaction_gas(1), 1_004_029);
    assert_eq!(DIRECT_SLH_PK_SIG.gas_break_even(), 5);
    assert_eq!(DIRECT_SLH_PK_SIG.bytes_break_even(), 14);
    assert!(!DIRECT_SLH_PK_SIG.floor_binds());

    assert_eq!(DIRECT_LEAN_PK_SIG.transaction_gas(1), 293_480);
    assert_eq!(DIRECT_LEAN_PK_SIG.gas_break_even(), 18);
    assert_eq!(DIRECT_LEAN_PK_SIG.bytes_break_even(), 16);
    assert!(DIRECT_LEAN_PK_SIG.floor_binds());

    assert_eq!(DIRECT_ML_DSA_65_FLOOR.transaction_gas(1), 231_440);
    assert_eq!(DIRECT_ML_DSA_65_FLOOR.gas_break_even(), 24);
    assert_eq!(DIRECT_ML_DSA_65_FLOOR.bytes_break_even(), 20);
    assert!(DIRECT_ML_DSA_65_FLOOR.floor_binds());

    assert_eq!(DIRECT_FALCON_512_SHAKE_PK_SIG.gas_break_even(), 4);
    assert_eq!(DIRECT_FALCON_512_SHAKE_PK_SIG.bytes_break_even(), 67);
    assert_eq!(DIRECT_FALCON_512_KECCAK_PK_SIG.gas_break_even(), 9);

    assert_eq!(
        DIRECT_CALENDAR_FAST_STEADY_PK_SIG.transaction_gas(1),
        142_742
    );
    assert_eq!(DIRECT_CALENDAR_FAST_STEADY_PK_SIG.gas_break_even(), 41);
    assert_eq!(DIRECT_CALENDAR_FAST_STEADY_PK_SIG.bytes_break_even(), 46);
    assert!(!DIRECT_CALENDAR_FAST_STEADY_PK_SIG.floor_binds());

    assert_eq!(
        DIRECT_CALENDAR_FAST_FLOOR_PK_SIG.transaction_gas(1),
        113_040
    );
    assert_eq!(DIRECT_CALENDAR_FAST_FLOOR_PK_SIG.gas_break_even(), 54);
    assert!(DIRECT_CALENDAR_FAST_FLOOR_PK_SIG.floor_binds());

    assert_eq!(
        DIRECT_CALENDAR_FALLBACK_STEADY_PK_SIG.transaction_gas(1),
        295_960
    );
    assert_eq!(DIRECT_CALENDAR_FALLBACK_STEADY_PK_SIG.gas_break_even(), 18);
    assert_eq!(
        DIRECT_CALENDAR_FALLBACK_STEADY_PK_SIG.bytes_break_even(),
        16
    );
    assert!(DIRECT_CALENDAR_FALLBACK_STEADY_PK_SIG.floor_binds());
}
