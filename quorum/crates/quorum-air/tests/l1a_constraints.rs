mod support;

use air::Field;
use pq_field::{Fp, Fp3};
use quorum_air::{
    QuorumFoldAir,
    encoding::{Mode, Policy, encode_hash},
    fold::{GroupSummary, Slot, Statement},
    l1a::{PARAMS, PERIOD, QUORUM_START, ROWS},
    roster::{Member, Roster, key_id},
};
use stark_core::{Air, Frame, ood_len};
use support::{Evaluation, real_child};

#[derive(Clone, Copy, Default)]
struct Degree(usize);

impl Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}

impl core::ops::Add for Degree {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}

impl core::ops::Sub for Degree {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}

impl core::ops::Mul for Degree {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }
}

#[test]
fn geometry_and_symbolic_degree() {
    type A = QuorumFoldAir;
    let air = A::new().unwrap();
    assert_eq!((A::MAIN_COLS, A::PREP_COLS, A::AUX_COLS), (185, 62, 7));
    assert_eq!(
        (A::NEXT_COLS.len(), ood_len::<A>(), A::PUBLIC_INPUTS_LEN),
        (38, 299, 36)
    );
    assert_eq!(
        &A::NEXT_COLS[27..],
        &[177, 178, 179, 180, 181, 182, 183, 184, 247, 252, 253]
    );
    assert_eq!((ROWS, PERIOD), (65_536, 16_384));
    assert_eq!(
        (
            PARAMS.blowup,
            PARAMS.queries,
            PARAMS.grinding,
            PARAMS.arity,
            PARAMS.final_len,
            PARAMS.dedup_queries
        ),
        (64, 30, 24, 8, 64, false)
    );
    let g = air.geometry();
    assert_eq!(g.verifier_end, 11_316);
    assert!(g.verifier_end <= QUORUM_START && g.quorum_end < PERIOD);
    assert!(g.alu_lanes.into_iter().all(|len| len < PERIOD));
    let fixed = air.fixed_columns();
    for r in 0..PERIOD {
        assert_eq!(fixed[13][r].as_u64(), r as u64);
        assert_eq!(fixed[55][r].as_u64(), (r % 8192) as u64);
    }
    for (col, count) in [(56, 6), (57, 2), (58, 2), (60, 9), (61, 9)] {
        assert_eq!(fixed[col].iter().filter(|&&x| x == Fp::ONE).count(), count);
    }
    assert_eq!(
        fixed[15].iter().position(|&x| x == Fp::ONE),
        Some(PERIOD - 1)
    );

    let mut hash_rows = 0;
    for (job, row) in (0..PERIOD).filter(|&r| fixed[60][r] == Fp::ONE).enumerate() {
        let permutations = if job < 2 { 2 } else { 3 };
        assert_eq!(fixed[61][row + permutations], Fp::ONE);
        for i in 1..permutations {
            assert_eq!(fixed[19][row + i], Fp::ONE);
        }
        hash_rows += 1 + permutations;
    }
    assert_eq!(hash_rows, 34);

    let mut degrees = Vec::new();
    air.eval_constraints(
        Frame {
            x: Degree(1),
            current: &[Degree(1); 254],
            next: &[Degree(1); 38],
            public: &[Fp::ZERO; 36],
            challenges: [Degree(0); 2],
            public_eval: Degree(0),
        },
        |d| degrees.push(d.0),
    );
    assert_eq!(degrees.len(), 308);
    assert_eq!(degrees.len(), A::NUM_CONSTRAINTS);
    assert_eq!(degrees.into_iter().max(), Some(A::MAX_DEGREE));
    assert_eq!(A::MAX_DEGREE, 8);
}

#[test]
fn pinned_l0_proof_and_padding_wrap_to_row_zero() {
    let (pair, child) = real_child();
    let member = Member {
        public_key: pair.0,
        weight: 1,
    };
    let roster = Roster::new(&[member]).unwrap();
    let id = key_id(&member.public_key);
    let path = roster.path(&encode_hash(id)).unwrap();
    let statement = Statement {
        roster_root: encode_hash(roster.root()),
        action_digest: pair.1,
        policy_word: Policy::new(Mode::Unweighted, 16, 1, 1).unwrap().to_bytes(),
    };
    let air = QuorumFoldAir::new().unwrap();
    let fixed = air.fixed_columns();
    for active in [true, false] {
        let mut slots = [Slot::default(); 4];
        if active {
            slots[0] = Slot::active(1, path);
        }
        let (summary, main) = air
            .witness(&statement, [&child; 4], &[pair; 4], &slots)
            .unwrap();
        let expected = if active {
            GroupSummary {
                count: 1,
                weight: 1,
                min: id,
                max: id,
            }
        } else {
            GroupSummary::default()
        };
        assert_eq!(summary, expected);
        let public = summary.public_words(&statement).unwrap();
        let mut evaluation = Evaluation::new(&air, &public, &main);
        evaluation.assert_trace(&main, &fixed);

        // A bad row-zero opening is visible from the last row, which consumes
        // the final END tuple and returns both the carry and outer accumulator to zero.
        let mut main = main;
        main[177][0] = Fp::ONE;
        assert_ne!(evaluation.row(&main, &fixed, ROWS - 1)[249], Fp3::ZERO);
        main[177][0] = Fp::ZERO;
        for i in 0..2 {
            main[183 + i][PERIOD - 1] += Fp::ONE;
            assert_ne!(
                evaluation.row(&main, &fixed, PERIOD - 2)[261 + 2 * i],
                Fp3::ZERO
            );
            main[183 + i][PERIOD - 1] -= Fp::ONE;
        }
        for slot in 1..=4 {
            let end = slot * PERIOD - 1;
            evaluation.aux[6][end] += Fp3::ONE;
            assert_ne!(evaluation.row(&main, &fixed, end)[247], Fp3::ZERO);
            evaluation.aux[6][end] -= Fp3::ONE;
        }
        evaluation.aux[6][0] = Fp3::ONE;
        assert!(
            evaluation
                .row(&main, &fixed, ROWS - 1)
                .iter()
                .any(|&v| v != Fp3::ZERO)
        );
    }
    let mut bad = child.clone();
    bad.queries[0].main.row[0] += Fp::ONE;
    assert!(
        air.witness(
            &statement,
            [&child, &child, &child, &bad],
            &[pair; 4],
            &[Slot::default(); 4]
        )
        .is_err()
    );
}

#[test]
fn l1a_johnson_profile_estimate() {
    use stark_core::security::{ChallengeField::Cubic, SoundnessReport};

    type A = QuorumFoldAir;
    let report = SoundnessReport::calculate(
        PARAMS,
        ROWS,
        A::MAX_DEGREE,
        Cubic,
        ood_len::<A>().max(A::NUM_CONSTRAINTS),
        A::NUM_CONSTRAINTS,
    );
    assert!(report.proven_johnson_bits >= 100.0);
    assert!((report.proven_johnson_bits - 108.897418).abs() < 0.000001);
}
