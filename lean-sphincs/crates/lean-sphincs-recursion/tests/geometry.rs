use lean_sphincs_recursion::*;
use stark_core::{Air, ood_len};

#[test]
fn compiled_geometry() {
    for pad in [DomainPad::Keccak256, DomainPad::Shake256] {
        let initial = InitialL1a::geometry(pad).unwrap();
        assert_eq!(initial.lane_rows, [106691, 106585]);
        assert_eq!(initial.schedule_rows, 57902);
        let a = L1a::geometry(pad).unwrap();
        assert_eq!(a.period, 131072);
        assert_eq!(a.rows, 524288);
        assert_eq!(a.query_bits, 18);
        assert_eq!(a.rows_per_query, 762);
        assert_eq!(a.schedule_rows, 67094);
        assert_eq!(a.lane_rows, [118343, 118237]);
        assert_eq!(
            a.openings,
            [
                (3618, 18),
                (90, 18),
                (27, 18),
                (21, 18),
                (24, 15),
                (24, 12),
                (24, 9),
                (12, 7)
            ]
        );
        assert_eq!(initial.openings, a.openings);
        assert_eq!(ood_len::<lean_sphincs_air::LeanSphincsAir>(), 5362);
        assert_eq!(L1a::PUBLIC_INPUTS_LEN, 56);
        assert_eq!(ood_len::<L1a>(), 277);
        for b in [
            L1b::<4>::geometry(pad),
            L1b::<16>::geometry(pad),
            L1b::<32>::geometry(pad),
        ] {
            let b = b.unwrap();
            assert_eq!(b.period, 8192);
            assert_eq!(b.query_bits, 25);
            assert_eq!(b.rows_per_query, 250);
            assert_eq!(b.schedule_rows, 7870);
            assert_eq!(b.lane_rows, [7090, 7152]);
            assert_eq!(
                b.openings,
                [
                    (177, 25),
                    (56, 23),
                    (21, 25),
                    (21, 25),
                    (24, 22),
                    (24, 19),
                    (24, 16),
                    (24, 13),
                    (6, 12)
                ]
            );
            for plan in [&initial, &a, &b] {
                assert!(plan.lane_rows.iter().all(|&n| n < plan.period));
                assert!(plan.schedule_rows <= plan.period);
            }
        }
        assert!(L1b::<8>::geometry(pad).is_err());
    }
}

#[test]
fn outer_capacity_and_johnson() {
    fn check<const M: usize>(slots: usize, expected: f64) {
        assert_eq!(L1b::<M>::PUBLIC_INPUTS_LEN, 56 * M);
        assert_eq!(ood_len::<L1b<M>>(), 276);
        assert_eq!(l2_slots::<M>().unwrap(), slots);
        assert!(slots <= 256);
        let bits = lean_sphincs_union_bits::<M>();
        assert!(bits >= 101.0);
        assert!((bits - expected).abs() < 1e-6, "{bits}");
        assert!(union_bits_for::<M>(Profile::Initial) < 96.0);
    }
    check::<4>(198, 101.810764);
    check::<16>(226, 101.603147);
    check::<32>(234, 101.365774);
    assert!(l2_slots::<8>().is_err());
}
