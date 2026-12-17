use lean_sphincs_air::{columns::*, *};
use pq_field::Fp;
use stark_core::{Air, Frame};

/// Compute a symbolic upper bound with main, fixed and shifted columns all
/// counted as indeterminates. Public words and field constants have degree zero.
#[derive(Clone, Copy, Default)]
struct Degree(usize);

impl air::Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}
impl std::ops::Add for Degree {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        Self(self.0.max(other.0))
    }
}
impl std::ops::Sub for Degree {
    type Output = Self;
    fn sub(self, other: Self) -> Self {
        Self(self.0.max(other.0))
    }
}
impl std::ops::Mul for Degree {
    type Output = Self;
    fn mul(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

#[test]
fn constraint_degree_and_shape() {
    let mut max = 0;
    let mut count = 0;
    LeanSphincsAir::default().eval_constraints(
        Frame {
            current: &[Degree(1); MAIN_COLS + PREP_COLS + AUX_COLS],
            next: &[Degree(1); NEXT_COLS.len()],
            public: &[Fp::ZERO; PUBLIC_INPUTS_LEN],
            x: Degree(1),
            challenges: [Degree(0); 2],
            public_eval: Degree(0),
        },
        |v| {
            max = max.max(v.0);
            count += 1;
        },
    );
    assert_eq!(count, LeanSphincsAir::NUM_CONSTRAINTS);
    assert_eq!(max, LeanSphincsAir::MAX_DEGREE);
    assert_eq!(max, 8);
    assert_eq!(
        (MAIN_COLS, PREP_COLS, AUX_COLS, PUBLIC_INPUTS_LEN),
        (3618, 90, 9, 14)
    );
    let expected: Vec<_> = (0..1600)
        .chain(3584..3618)
        .chain([3618, 3619, 3621, 3716])
        .collect();
    assert_eq!(LeanSphincsAir::NEXT_COLS, expected);
    assert_eq!(stark_core::ood_len::<LeanSphincsAir>(), 5362);
}

#[test]
fn profile_commitments() {
    for pad in [DomainPad::Keccak256, DomainPad::Shake256] {
        let key = preprocess_lean_sphincs_l0(pad).unwrap().key();
        assert_eq!(key.root, lean_sphincs_l0_key(pad).root);
        assert_eq!(
            key.prefix::<LeanSphincsAir>().unwrap().state(),
            vk_digest_lean_sphincs_l0(pad)
        );
    }
}
