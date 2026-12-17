use air::Field;
use lean_sphincs_recursion::*;
use pq_field::{Fp, Fp3};
use pq_hash::{GenericMerkleProof, Poseidon2W12};
use stark_core::{Air, Error, Frame, Key, Opening, Proof, Query, ood_len};

// Upper bound in units of one trace column. Fixed columns and x count
// as variables, while challenges and public inputs are constants.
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

fn check_degree<A: Air>(air: &A) {
    let mut degrees = Vec::new();
    air.eval_constraints(
        Frame {
            x: Degree(1),
            current: &vec![Degree(1); A::MAIN_COLS + A::PREP_COLS + A::AUX_COLS],
            next: &vec![Degree(1); A::NEXT_COLS.len()],
            public: &vec![Fp::ZERO; A::PUBLIC_INPUTS_LEN],
            public_eval: Degree(0),
            challenges: [Degree(0); 2],
        },
        |v| degrees.push(v.0),
    );
    assert_eq!(degrees.len(), A::NUM_CONSTRAINTS);
    assert_eq!(degrees.into_iter().max(), Some(8));
}

fn fixture_air() -> L1b<4> {
    // Only the shape and the fixed program are exercised by this fixture.
    let key = Key {
        n: L1A_ROWS,
        period: L1A_PERIOD,
        params: L1A_PARAMS,
        root: Some([Fp::ZERO; 6]),
    };
    L1b::<4>::new(DomainPad::Keccak256, &key).unwrap()
}

#[test]
fn constraint_degrees() {
    check_degree(&L1a::new(DomainPad::Shake256).unwrap());
    check_degree(&fixture_air());
}

#[test]
fn fifth_root_and_opening_required() {
    let air = fixture_air();
    let shapes = &air.budget().openings;
    let digest = [Fp::ZERO; 6];
    let opening = |(width, depth)| Opening::<Poseidon2W12> {
        row: vec![Fp::ZERO; width],
        path: GenericMerkleProof {
            siblings: vec![digest; depth],
        },
    };
    let q = Query {
        main: opening(shapes[0]),
        fixed: Some(opening(shapes[1])),
        aux: Some(opening(shapes[2])),
        quotient: opening(shapes[3]),
        fri: shapes[4..].iter().copied().map(opening).collect(),
    };
    let proof = Proof {
        main: digest,
        aux: Some(digest),
        quotient: digest,
        ood: vec![Fp3::ZERO; ood_len::<L1a>()],
        fri: vec![digest; 5],
        final_poly: vec![Fp3::ZERO; L1A_PARAMS.final_len],
        nonce: 0,
        queries: vec![q; L1A_PARAMS.queries],
    };
    let mut proofs = core::array::from_fn(|_| proof.clone());
    let public = [Fp::ZERO; L1b::<4>::PUBLIC_INPUTS_LEN];
    // This builds a witness for an arbitrary well-shaped input. It does
    // not assert that the synthetic proof satisfies the AIR.
    let main = air.witness_words(&proofs, &public).unwrap();
    assert_eq!(main.len(), L1b::<4>::MAIN_COLS);
    assert_eq!(main[0].len(), L1b::<4>::ROWS);
    drop(main);
    proofs[0].fri.pop();
    assert_eq!(
        air.witness_words(&proofs, &public).unwrap_err(),
        Error::Shape
    );
    proofs[0].fri.push(digest);
    proofs[0].queries.last_mut().unwrap().fri.pop();
    assert_eq!(
        air.witness_words(&proofs, &public).unwrap_err(),
        Error::Shape
    );
}
