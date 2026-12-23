#![forbid(unsafe_code)]
use ml_dsa_65::{keygen, sign, stark_cost::*, verify_counted};

#[test]
fn live_verification_counts_and_layout() {
    let (pk, sk) = keygen(&[0x11; 32]);
    let msg = [0x42; 32];
    let sig = sign(&sk, &msg, b"").unwrap();
    let ops = verify_counted(&pk, &msg, b"", &sig).unwrap();
    assert_eq!(
        ops,
        Counts {
            expand_a: 150,
            tr: 15,
            mu: 1,
            sample_in_ball: 1,
            c_tilde: 7,
            matrix_candidates: 7688,
            ball_candidates: 57,
            forward_ntts: 12,
            inverse_ntts: 6,
            butterflies: 18 * 8 * 128,
            inverse_scales: 6 * 256,
            t1_scales: 6 * 256,
            pointwise_products: (30 + 6) * 256,
            accumulations: 6 * 4 * 256,
            subtractions: 6 * 256,
            range_checks: 5 * 256,
            use_hint: 6 * 256,
            hint_weight: 33,
        }
    );
    assert_eq!((ops.shake128(), ops.shake256()), (150, 24));
    assert_eq!(ops.lifted_products(), 29_184);
    assert_eq!(ops.hint_weight, sig[3308] as usize);
    let cost = ops.estimate();
    assert_eq!(
        cost,
        Estimate {
            keccak: 4176,
            sampling: 1018,
            transforms: 2496,
            linear: 2304,
            checks: 413,
            active: 10407,
            geometry: Geometry {
                rows: 16384,
                main: 3690,
                fixed: 128,
                auxiliary: 64,
                constraints: 6564
            },
        }
    );
    assert_eq!(cost.geometry.witness_words(), 63_602_688);
    assert_eq!(cost.geometry.constraint_slots(), 107_544_576);
}

#[test]
fn witness_words_expand_cubic_auxiliary_columns() {
    // The provers commit three base limbs for every Fp3 auxiliary value.
    assert_eq!(SLH.witness_words(), 262_144 * (216 + 3 * 12));
    assert_eq!(SLH.witness_words(), 66_060_288);
    assert_eq!(LEAN.witness_words(), 32_768 * (3618 + 3 * 9));
    assert_eq!(LEAN.witness_words(), 119_439_360);
}

#[test]
fn mu_counts_absorption_and_padding() {
    let (pk, sk) = keygen(&[7; 32]);
    for (len, ctx_len, blocks) in [
        (69, 0, 1),
        (70, 0, 2),
        (69, 1, 2),
        (0, 255, 3),
        (1000, 255, 10),
    ] {
        let msg = vec![3; len];
        let ctx = vec![4; ctx_len];
        let sig = sign(&sk, &msg, &ctx).unwrap();
        let ops = verify_counted(&pk, &msg, &ctx, &sig).unwrap();
        assert_eq!(ops.mu, blocks);
        assert_eq!(
            ops.estimate().keccak,
            24 * (ops.shake128() + ops.shake256())
        );
    }
}

#[test]
fn strict_crossovers_include_keys_and_floor() {
    for (raw, gas, bytes) in [
        (RAW_SLH, 5, 14),
        (RAW_LEAN, 18, 16),
        (raw_ml(0), 24, 20),
        (raw_ml(250_000), 15, 20),
        (raw_ml(1_000_000), 5, 20),
    ] {
        assert_eq!(raw.gas_break_even(), gas);
        assert!(raw.transaction(gas - 1) <= QUORUM_GAS);
        assert!(raw.transaction(gas) > QUORUM_GAS);
        assert_eq!(raw.bytes_break_even(), bytes);
        assert!(raw.bytes * (bytes - 1) <= QUORUM_CALLDATA);
        assert!(raw.bytes * bytes > QUORUM_CALLDATA);
    }
}
