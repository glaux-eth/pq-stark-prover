use lean_sphincs_recursion::*;

#[test]
fn draw_ranges_and_boundaries() {
    for (b, widths) in [
        (18, vec![13, 5, 13, 1]),
        (22, vec![13, 9, 10]),
        (25, vec![13, 12, 7]),
        (26, vec![13, 13, 6]),
    ] {
        assert_eq!(query_bits(1 << (b - 3), 8).unwrap(), b);
        assert_eq!(limb_widths(b).unwrap(), widths);
        for word in [0, 1, (1 << b) - 1, 1 << b, 0xdead_beef, u32::MAX] {
            let draw = Draw::from_word(word, b).unwrap();
            assert_eq!(draw.reconstruct(b).unwrap(), word);
            assert_eq!(draw.index, word % (1 << b));
            assert_eq!(draw.remainder, word >> b);
            for (i, &w) in widths.iter().enumerate() {
                let mut bad = draw.clone();
                bad.limbs[i] = 1 << w;
                assert!(bad.reconstruct(b).is_err());
            }
            let mut bad = draw.clone();
            bad.index = 1 << b;
            assert!(bad.reconstruct(b).is_err());
            bad = draw.clone();
            bad.remainder = 1 << (32 - b);
            assert!(bad.reconstruct(b).is_err());
            bad = draw;
            bad.limbs[0] ^= 1;
            assert!(bad.reconstruct(b).is_err());
        }
    }
    for b in 1..32 {
        assert_eq!(
            Draw::from_word(u32::MAX, b)
                .unwrap()
                .reconstruct(b)
                .unwrap(),
            u32::MAX
        );
    }
    for b in [0, 32, 33] {
        assert!(Draw::from_word(0, b).is_err());
    }
    for (rows, blowup) in [(0, 8), (3, 8), (8, 3), (1 << 31, 2), (usize::MAX, 8)] {
        assert!(query_bits(rows, blowup).is_err());
    }
}

#[test]
fn fri_folds() {
    for (rows, p, arities, depths) in [
        (32768, L1B_PARAMS, vec![8, 8, 8], vec![18, 15, 12]),
        (
            32768,
            lean_sphincs_air::PARAMS,
            vec![8, 8, 8, 4],
            vec![15, 12, 9, 7],
        ),
        (
            L1A_ROWS,
            L1A_PARAMS,
            vec![8, 8, 8, 8, 2],
            vec![22, 19, 16, 13, 12],
        ),
        (
            L1A_ROWS,
            stark_core::Params {
                final_len: 128,
                ..L1A_PARAMS
            },
            vec![8; 4],
            vec![22, 19, 16, 13],
        ),
    ] {
        let folds = rounds(rows, p).unwrap();
        assert!(folds.iter().map(|f| f.arity).eq(arities));
        assert!(folds.iter().map(|f| f.depth).eq(depths));
    }
    for (arity, final_len) in [(1, 64), (3, 64), (8, 0), (8, 61), (8, 32768)] {
        assert!(
            rounds(
                32768,
                stark_core::Params {
                    arity,
                    final_len,
                    ..L1A_PARAMS
                }
            )
            .is_err()
        );
    }
}
