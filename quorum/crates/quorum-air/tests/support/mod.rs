use pq_field::{Fp, Fp3};
use stark_core::{Air, Columns, Frame, root};

#[path = "../../../../../vectors/slh/fixture.rs"]
mod pinned_fixture;

pub fn real_child() -> (([u8; 32], [u8; 32]), slh_air::SlhProof) {
    // The pinned n16 fixture uses the single approval from seeds [1], [2], [3].
    let (pk, _) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let pk = pk.to_bytes();
    let mut offset = [0; 32];
    offset[31] = 32;
    let mut count = [0; 32];
    count[31] = 1;
    let set = pq_hash::keccak256([offset, count, pq_hash::keccak256(&pk)].as_flattened());
    let tag = [
        0x5c, 0x4a, 0x29, 0xbd, 0xe8, 0xa8, 0x77, 0x3b, 0x7f, 0xc2, 0x8e, 0xc2, 0x30, 0x16, 0xa7,
        0x22, 0x8d, 0x45, 0x6a, 0xe6, 0x87, 0x4d, 0x62, 0x58, 0xa3, 0xf6, 0x62, 0x5b, 0x23, 0xcb,
        0xbc, 0xd1,
    ];
    let digest = pq_hash::keccak256([tag, [0; 32], set].as_flattened());
    let proof = pinned_fixture::read::<slh_air::SlhAir, _>(
        include_bytes!("../../../../../vectors/slh/n16.l0"),
        slh_air::SLH_L0_PARAMS,
        &slh_air::OPENINGS_SLH_L0,
    );
    ((pk, digest), proof)
}

pub struct Evaluation<'a, A> {
    air: &'a A,
    public: &'a [Fp],
    pub aux: Columns<Fp3>,
    challenges: [Fp3; 2],
    public_eval: Fp3,
    points: Vec<Fp3>,
}

impl<'a, A: Air> Evaluation<'a, A> {
    pub fn new(air: &'a A, public: &'a [Fp], main: &Columns<Fp>) -> Self {
        let gamma = Fp3([Fp::from(177u32), Fp::from(191u32), Fp::from(23u32)]);
        let beta = Fp3([Fp::from(17u32), Fp::from(43u32), Fp::from(61u32)]);
        let challenges = [gamma, beta];
        let rows = main[0].len();
        let g = root(rows);
        let points = core::iter::successors(Some(Fp3::ONE), |point| Some(point.mul_base(g)))
            .take(rows)
            .collect();
        Self {
            air,
            public,
            aux: air.auxiliary(main, public, challenges).unwrap(),
            challenges,
            public_eval: air.public_eval(public, challenges),
            points,
        }
    }

    pub fn row(&self, main: &Columns<Fp>, fixed: &Columns<Fp>, r: usize) -> Vec<Fp3> {
        let width = A::MAIN_COLS + A::PREP_COLS + A::AUX_COLS;
        let current: Vec<_> = (0..width)
            .map(|i| {
                if i < A::MAIN_COLS {
                    Fp3::from_base(main[i][r])
                } else if i < A::MAIN_COLS + A::PREP_COLS {
                    let col = &fixed[i - A::MAIN_COLS];
                    Fp3::from_base(col[r % col.len()])
                } else {
                    self.aux[i - A::MAIN_COLS - A::PREP_COLS][r]
                }
            })
            .collect();
        let nr = (r + 1) % self.points.len();
        let next: Vec<_> = A::NEXT_COLS
            .iter()
            .map(|&i| {
                if i < A::MAIN_COLS {
                    Fp3::from_base(main[i][nr])
                } else {
                    self.aux[i - A::MAIN_COLS - A::PREP_COLS][nr]
                }
            })
            .collect();
        let mut residuals = Vec::with_capacity(A::NUM_CONSTRAINTS);
        self.air.eval_constraints(
            Frame {
                x: self.points[r],
                current: &current,
                next: &next,
                public: self.public,
                challenges: self.challenges,
                public_eval: self.public_eval,
            },
            |residual| residuals.push(residual),
        );
        assert_eq!(A::NUM_CONSTRAINTS, residuals.len());
        residuals
    }

    pub fn assert_trace(&self, main: &Columns<Fp>, fixed: &Columns<Fp>) {
        for r in 0..self.points.len() {
            let residuals = self.row(main, fixed, r);
            if let Some(i) = residuals.iter().position(|&x| x != Fp3::ZERO) {
                panic!("row {r}, residual {i}: {:?}", residuals[i]);
            }
        }
    }
}
