use keccak_air::{columns::*, *};
use lean_sphincs_core::{
    DomainPad,
    keccak::{RATE, ROUNDS},
};
use pq_field::{Fp, Fp3};
use stark_core::{Air, Columns, Frame};

struct Row {
    current: Vec<Fp>,
    next: Vec<Fp>,
    public: [Fp; LIMBS],
}

impl Row {
    fn new(trace: &Columns<Fp>, i: usize, public: [Fp; LIMBS]) -> Self {
        let j = (i + 1) % trace[0].len();
        Self {
            current: trace.iter().map(|col| col[i]).collect(),
            next: NEXT_COLS.iter().map(|&col| trace[col][j]).collect(),
            public,
        }
    }

    fn satisfied(&self) -> bool {
        let mut count = 0;
        let mut ok = true;
        KeccakAir.eval_constraints(
            Frame {
                current: &self.current,
                next: &self.next,
                public: &self.public,
                x: Fp::ONE,
                challenges: [Fp::ZERO; 2],
                public_eval: Fp::ZERO,
            },
            |v| {
                ok &= v == Fp::ZERO;
                count += 1;
            },
        );
        assert_eq!(count, KeccakAir::NUM_CONSTRAINTS);
        ok
    }
}

fn example() -> (Columns<Fp>, [Fp; LIMBS]) {
    let batch = sponge_permutations(&[0x5a; RATE + 1], DomainPad::Shake256);
    let mut trace = build_keccak_trace(&batch);
    trace.extend(fixed_columns(&batch));
    (trace, public_words(&batch[1].output))
}

#[test]
fn round_and_padding_identities() {
    let (trace, public) = example();
    assert_eq!(trace.len(), MAIN_COLS + PREP_COLS);
    assert!(trace.iter().all(|c| c.len() == 64));
    for i in 0..64 {
        let row = Row::new(&trace, i, public);
        assert!(row.satisfied(), "row {i}");
        // The verifier evaluates the same identities in the cubic extension.
        KeccakAir.eval_constraints(
            Frame {
                current: &row
                    .current
                    .into_iter()
                    .map(Fp3::from_base)
                    .collect::<Vec<_>>(),
                next: &row.next.into_iter().map(Fp3::from_base).collect::<Vec<_>>(),
                public: &public,
                x: Fp3::ONE,
                challenges: [Fp3::ZERO; 2],
                public_eval: Fp3::ZERO,
            },
            |v| assert_eq!(v, Fp3::ZERO),
        );
    }
}

#[test]
fn every_witness_bit_and_round_constant_is_constrained() {
    let (trace, public) = example();
    // Includes all input, parity, theta/rho/pi and materialized chi bits.
    let mut row = Row::new(&trace, 0, public);
    for col in 0..MAIN_COLS {
        let saved = row.current[col];
        row.current[col] = Fp::ONE - saved;
        assert!(!row.satisfied(), "bit {col}");
        row.current[col] = saved;
    }
    for col in [INPUT, PARITY, THETA_RHO_PI, CHI_0] {
        let saved = row.current[col];
        row.current[col] = Fp::from(2);
        assert!(!row.satisfied(), "non-boolean {col}");
        row.current[col] = saved;
    }
    for i in 0..ROUNDS {
        let mut row = Row::new(&trace, i, public);
        for z in 0..64 {
            let col = MAIN_COLS + RC_BITS + z;
            row.current[col] = Fp::ONE - row.current[col];
            assert!(!row.satisfied(), "round {i}, RC bit {z}");
            row.current[col] = Fp::ONE - row.current[col];
        }
    }
}

#[test]
fn absorb_and_output_are_bound_bit_for_bit() {
    let (trace, public) = example();
    let mut first = Row::new(&trace, 63, public);
    let mut chained = Row::new(&trace, ROUNDS - 1, public);
    let mut last = Row::new(&trace, 2 * ROUNDS - 1, public);
    for z in 0..BITS {
        for row in [&mut first, &mut chained] {
            row.next[z] = Fp::ONE - row.next[z];
            assert!(!row.satisfied(), "absorb bit {z}");
            row.next[z] = Fp::ONE - row.next[z];
        }
        let j = z / 32;
        let mask = 1u32 << (z % 32);
        let old = public[j].as_u64() as u32;
        last.public[j] = Fp::from(old ^ mask);
        assert!(!last.satisfied(), "output bit {z}");
        last.public[j] = public[j];
    }
    chained.next[NEXT_CHAINED] = Fp::ZERO;
    assert!(!chained.satisfied());
}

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
fn declared_degree_covers_every_constraint() {
    let mut max = 0;
    KeccakAir.eval_constraints(
        Frame {
            current: &[Degree(1); MAIN_COLS + PREP_COLS],
            next: &[Degree(1); NEXT_COLS.len()],
            public: &[Fp::ZERO; LIMBS],
            x: Degree(1),
            challenges: [Degree(0); 2],
            public_eval: Degree(0),
        },
        |v| max = max.max(v.0),
    );
    assert_eq!(max, KeccakAir::MAX_DEGREE);
    assert!(max <= 8);
}
