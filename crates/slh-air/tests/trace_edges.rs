use pq_field::{Fp, Fp3};
use slh_air::{columns::*, *};
use stark_core::{Air, Frame};
#[test]
fn signed_trace() {
    let (pk, sk) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let pk = pk.to_bytes();
    let msg = [0xab; 32];
    let mut sig = slh_dsa::sign_pure(&sk, &msg, Some([4; 16]));
    for i in [0, 16, 32, 2928, 3488, slh_dsa::SIG_LEN - 1] {
        sig.0[i] ^= 1;
        assert!(matches!(
            build_slh_trace(&pk, &msg, &sig),
            Err(stark_core::Error::Witness)
        ));
        sig.0[i] ^= 1;
    }
    let main = build_slh_trace(&pk, &msg, &sig).unwrap();
    let public = slh_public_words(&pk, &msg);
    let challenges = [
        Fp3([Fp::from(42), Fp::ONE, Fp::from(13)]),
        Fp3([Fp::from(21), Fp::from(5), Fp::ONE]),
    ];
    let aux = SlhAir.auxiliary(&main, &public, challenges).unwrap();
    let mut c = [Fp3::ZERO; 294];
    let mut n = [Fp3::ZERO; 99];
    for i in 0..SLH_L0_ROWS {
        for (x, col) in c.iter_mut().zip(&main) {
            *x = Fp3::from_base(col[i])
        }
        c[MAIN_COLS..AUX].copy_from_slice(&schedule::row(i).map(Fp3::from_base));
        for (x, col) in c[AUX..].iter_mut().zip(&aux) {
            *x = col[i]
        }
        let j = (i + 1) % SLH_L0_ROWS;
        for (x, &col) in n.iter_mut().zip(NEXT_COLS) {
            *x = if col == ACC {
                aux[11][j]
            } else {
                Fp3::from_base(main[col][j])
            }
        }
        let mut count = 0;
        SlhAir.eval_constraints(
            Frame {
                x: Fp3::ONE,
                current: &c,
                next: &n,
                public: &public,
                challenges,
                public_eval: Fp3::ZERO,
            },
            |x| {
                assert_eq!(
                    x,
                    Fp3::ZERO,
                    "slot {} round {} constraint {}",
                    i / 64,
                    i % 64,
                    count
                );
                count += 1;
            },
        );
        assert_eq!(count, 282)
    }
}

/// Upper bound on total trace degree. Fixed columns also have degree one.
#[derive(Copy, Clone, Default)]
struct Degree(u8);
impl std::ops::Add for Degree {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}
impl std::ops::Sub for Degree {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}
impl std::ops::Mul for Degree {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0.checked_add(rhs.0).unwrap())
    }
}
impl air::Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}
#[test]
fn constraint_count_and_shape() {
    assert_eq!(
        (SlhAir::MAIN_COLS, SlhAir::PREP_COLS, SlhAir::AUX_COLS),
        (216, 66, 12)
    );
    assert_eq!(NEXT_COLS.len(), 99);
    assert!(NEXT_COLS.windows(2).all(|p| p[0] < p[1] && p[1] < 294));
    assert_eq!(stark_core::ood_len::<SlhAir>(), 400);
    let mut degrees = vec![];
    SlhAir.eval_constraints(
        Frame {
            x: Degree(1),
            current: &[Degree(1); 294],
            next: &[Degree(1); 99],
            public: &[Fp::ZERO; 12],
            challenges: [Degree(0); 2],
            public_eval: Degree(0),
        },
        |d| degrees.push(d.0),
    );
    assert_eq!(degrees.len(), 282);
    assert_eq!(degrees.into_iter().max(), Some(8));
    assert_eq!(table::ACTIVE_ROWS, 178173);
    for i in 0..SLH_L0_ROWS {
        let [tag, x, y, pad] = table::entry(i);
        if i < table::ACTIVE_ROWS {
            assert_eq!(pad, 0);
            assert_eq!(table::index(tag as usize, x as usize), Some(i));
            let expected = if tag < 32 {
                (0..16).map(|j| ((x >> j) & 1) << (2 * j)).sum()
            } else {
                0
            };
            assert_eq!(y, expected);
        } else {
            assert_eq!([tag, x, y, pad], [0, 0, 0, 1])
        }
    }
    for (i, x) in slh_public_words(&[255; 32], &[255; 32]).iter().enumerate() {
        assert_eq!(x.as_u64(), if i % 6 == 5 { 65535 } else { (1 << 48) - 1 })
    }
}
#[test]
fn four_layer_budget() {
    use stark_core::{
        Params,
        security::{ChallengeField::Cubic, SoundnessReport as Report},
    };
    let l0 = Report::calculate(SLH_L0_PARAMS, SLH_L0_ROWS, 8, Cubic, 400, 282);
    println!("L0 {}", l0.proven_johnson_bits);
    assert_eq!((l0.proven_johnson_bits * 100.0).round(), 11184.0);
    // Project the recursive layers with the specified profiles and an
    // allowance of 400 batched terms for the planned L1a verifier.
    let inner = Params {
        blowup: 64,
        queries: 30,
        final_len: 64,
        ..SLH_L0_PARAMS
    };
    let l1a = Report::calculate(inner, 4 * 16384, 8, Cubic, 400, 400);
    let outer = Params {
        blowup: 512,
        queries: 17,
        grinding: 29,
        dedup_queries: true,
        ..inner
    };
    let l2 = Report::calculate(outer, 32768, 8, Cubic, 120, 114);
    for m in [4, 16, 32] {
        let l1b = Report::calculate(
            Params {
                queries: 28,
                ..inner
            },
            m * 8192,
            8,
            Cubic,
            276, // 177 main + 55 fixed + 7 aux + 7 quotient + 30 shifted
            247,
        );
        let bits = Report::union_bound_4layer(m, &l0, &l1a, &l1b, &l2);
        println!("m={m} bound {bits}");
        assert!(bits >= 101.42, "{m} bundles yield {bits} bits")
    }
}

#[test]
fn pinned_preprocessing_and_vk() {
    let key = preprocess_slh_l0().unwrap().key();
    assert_eq!(key.root.unwrap().map(Fp::as_u64), SLH_PREP_ROOT);
    assert_eq!(key.prefix::<SlhAir>().unwrap().state(), VK_DIGEST_SLH_L0);
    assert_eq!(vk_digest_slh_l0(), VK_DIGEST_SLH_L0);
}
