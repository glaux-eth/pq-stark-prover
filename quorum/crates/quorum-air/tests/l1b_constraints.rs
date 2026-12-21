#![forbid(unsafe_code)]

use air::Field;
use pq_field::{Fp, Fp3};
use quorum_air::{
    QuorumFoldAir, QuorumL1bAir,
    l1b::{self, Capacity, L1B_AUX_START, L1B_BASE_RESIDUALS, L1B_NEXT, L1B_PERIOD},
};
use quorum_zk::stark::ood_len;
use stark_core::{Air, Error, Frame, root};

type Parent = QuorumL1bAir<4>;

#[test]
fn geometry() {
    assert_eq!(
        (Parent::MAIN_COLS, Parent::PREP_COLS, Parent::AUX_COLS),
        (185, 59, 7)
    );
    assert_eq!(
        (Parent::NUM_CONSTRAINTS, Parent::PUBLIC_INPUTS_LEN),
        (292, 18)
    );
    assert_eq!(Parent::NEXT_COLS.len(), 38);
    assert_eq!(Parent::NEXT_COLS, L1B_NEXT);
    assert_eq!((L1B_AUX_START, ood_len::<Parent>()), (244, 297));
    assert!(matches!(QuorumL1bAir::<2>::new(), Err(Error::Parameters)));
    assert_eq!(
        Capacity::ALL.map(|c| (c.m(), c.query_bits())),
        [(4, 21), (16, 23), (32, 24)]
    );
    for (m, bits) in [(4, 21), (16, 23), (32, 24)] {
        assert_eq!((m * L1B_PERIOD * l1b::L1_PARAMS.blowup).ilog2(), bits);
    }
}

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

fn check_fit<const M: usize>() {
    let air = QuorumL1bAir::<M>::new().unwrap();
    let geometry = air.geometry();
    assert_eq!(geometry.verifier_end, 7_002);
    assert!(geometry.verifier_end <= l1b::L1B_QUORUM_ROWS.start);
    assert!(geometry.quorum_end < L1B_PERIOD);
    assert!(geometry.alu_lanes.into_iter().all(|n| n < L1B_PERIOD));
    let fixed = air.fixed_columns();
    for (column, n) in [(55, 3), (56, 2), (57, 2), (58, 183)] {
        let rows: Vec<_> = (0..L1B_PERIOD)
            .filter(|&r| fixed[column][r] == Fp::ONE)
            .collect();
        assert_eq!(rows.len(), n);
        assert!(rows.into_iter().all(|r| l1b::L1B_QUORUM_ROWS.contains(&r)));
    }
    let mut degrees = Vec::new();
    air.eval_constraints(
        Frame {
            x: Degree(1),
            current: &[Degree(1); 251],
            next: &[Degree(1); 38],
            public: &[Fp::ZERO; 18],
            challenges: [Degree(0); 2],
            public_eval: Degree(0),
        },
        |d| degrees.push(d.0),
    );
    assert_eq!(degrees.len(), Parent::NUM_CONSTRAINTS);
    assert_eq!(degrees.into_iter().max(), Some(8));
    assert_eq!(Parent::MAX_DEGREE, 8);
}

#[test]
fn degree_and_fit() {
    check_fit::<4>();
    check_fit::<16>();
    check_fit::<32>();
}

#[test]
fn fixed_commitment_pins() {
    fn check<const M: usize>() {
        let air = QuorumL1bAir::<M>::new().unwrap();
        let mut key = air.preprocess().unwrap().key();
        l1b::check_l1b_key::<M>(&key).unwrap();
        key.root.as_mut().unwrap()[0] += Fp::ONE;
        assert_eq!(l1b::check_l1b_key::<M>(&key), Err(Error::Parameters));
    }

    check::<4>();
    check::<16>();
    check::<32>();
}

/// The child root trusted by every L1b slot is the commitment to the fixed
/// table of the production L1a AIR.
#[test]
fn child_commitment_pin() {
    let actual = QuorumFoldAir::new().unwrap().preprocess().unwrap().key();
    let pinned = l1b::l1a_key();
    assert!(actual.n == pinned.n && actual.period == pinned.period);
    assert!(actual.params == pinned.params);
    assert!(actual.root == pinned.root);
}

fn field(x: u32) -> Fp3 {
    Fp3::from_base(Fp::from(x))
}

#[test]
fn quorum_residual_order() {
    let air = Parent::new().unwrap();
    let mut c = [Fp3::ZERO; 251];
    let mut next = [Fp3::ZERO; 38];
    let carry: [Fp3; 6] = core::array::from_fn(|i| field(23 + i as u32));
    let port: [Fp3; 6] = core::array::from_fn(|i| field(37 + i as u32));
    let shifted: [Fp3; 6] = core::array::from_fn(|i| field(53 + i as u32));
    c[130..136].copy_from_slice(&port);
    c[177..183].copy_from_slice(&carry);
    next[27..33].copy_from_slice(&shifted);
    c[250] = field(41);
    c[174] = field(47);
    c[185 + 15] = field(3);
    c[185 + 56] = field(5);
    c[185 + 57] = field(7);
    c[185 + 58] = field(11);
    let bits: [Fp3; 8] = core::array::from_fn(|i| field(2 + i as u32));
    c[..8].copy_from_slice(&bits);
    let mut residuals = Vec::new();
    air.eval_constraints(
        Frame {
            x: Fp3::ONE,
            current: &c,
            next: &next,
            public: &[Fp::ZERO; 18],
            challenges: [field(13), field(17)],
            public_eval: field(43),
        },
        |v| residuals.push(v),
    );
    let mut expected = vec![field(3) * (field(41) - field(43))];
    for i in 0..6 {
        expected.extend([
            carry[i],
            shifted[i] - carry[i] - field(3) * (port[i] - carry[i]) + port[i],
        ]);
    }
    expected.extend([Fp3::ZERO; 4]);
    expected.extend((0..6).map(|i| field(5) * (port[i] - carry[i])));
    expected
        .extend((0..6).map(|i| field(7) * (port[i] - if i == 0 { field(47) } else { Fp3::ZERO })));
    expected.extend(bits.map(|b| field(11) * b * (b - Fp3::ONE)));
    let byte = bits
        .iter()
        .enumerate()
        .fold(Fp3::ZERO, |a, (i, &b)| a + field(1 << i) * b);
    expected.push(field(11) * (port[0] - byte));
    expected.extend(port[1..].iter().map(|&v| field(11) * v));
    assert_eq!(&residuals[L1B_BASE_RESIDUALS..], expected);
}

#[test]
fn mutations() {
    let air = Parent::new().unwrap();
    let fixed = air.fixed_columns();
    let n = 4 * L1B_PERIOD;
    let g = root(n);
    let last = g.inv().unwrap();
    let public = [Fp::from(9u32); 18];
    let challenges = [field(13), field(17)];
    let public_eval = air.public_eval(&public, challenges);
    let check = |x, current: &[Fp3], next: &[Fp3]| {
        let mut residuals = Vec::new();
        air.eval_constraints(
            Frame {
                x,
                current,
                next,
                public: &public,
                challenges,
                public_eval,
            },
            |v| residuals.push(v),
        );
        residuals
    };
    let row = |r: usize| {
        let mut c = [Fp3::ZERO; 251];
        let x = g.pow(r as u64);
        c[174] = field((r / L1B_PERIOD) as u32);
        c[175] = Fp3::from_base((x - Fp::ONE).inv().unwrap_or_default());
        c[176] = Fp3::from_base((x - last).inv().unwrap_or_default());
        for (i, col) in fixed.iter().enumerate() {
            c[185 + i] = Fp3::from_base(col[r % L1B_PERIOD]);
        }
        (Fp3::from_base(x), c)
    };

    for i in 0..2 {
        let (x, mut c) = row(L1B_PERIOD - 2);
        let mut next = [Fp3::ZERO; 38];
        c[130 + i] = field(97);
        assert_ne!(check(x, &c, &next)[263 + 2 * i], Fp3::ZERO);
        next[33 + i] = field(97);
        assert_eq!(check(x, &c, &next)[263 + 2 * i], Fp3::ZERO);
        let high = (0..L1B_PERIOD)
            .find(|&r| fixed[56][r] == Fp::ONE && fixed[8][r] == Fp::ONE)
            .unwrap();
        let (x, mut c) = row(L1B_PERIOD + high);
        c[183 + i] = field(97);
        assert_ne!(check(x, &c, &next)[266 + i], Fp3::ZERO);
        c[130 + i] = field(97);
        assert_eq!(check(x, &c, &next)[266 + i], Fp3::ZERO);
    }
    for end in [L1B_PERIOD - 1, 2 * L1B_PERIOD - 1, n - 1] {
        let (x, mut c) = row(end);
        let mut next = [Fp3::ZERO; 38];
        c[250] = public_eval;
        c[130] = field(258);
        c[131] = field(77);
        if end != n - 1 {
            next[27] = c[130];
            next[28] = c[131];
        }
        assert!(check(x, &c, &next)[249..].iter().all(|&x| x == Fp3::ZERO));
        for (col, residual, change) in [(27, 251, field(256)), (28, 253, Fp3::ONE)] {
            next[col] += change;
            assert_ne!(check(x, &c, &next)[residual], Fp3::ZERO, "row {end}");
            next[col] -= change;
        }
        c[250] += Fp3::ONE;
        assert_ne!(check(x, &c, &next)[249], Fp3::ZERO, "row {end}");
    }
    let (x, mut c) = row(L1B_PERIOD);
    let mut next = [Fp3::ZERO; 38];
    c[177] = field(258);
    next[27] = c[177];
    assert_eq!(check(x, &c, &next)[251], Fp3::ZERO);
    next[27] -= field(256);
    assert_ne!(check(x, &c, &next)[251], Fp3::ZERO);
    for (column, residual) in [(56, 266), (57, 272), (58, 286)] {
        let r = fixed[column].iter().position(|&x| x == Fp::ONE).unwrap() + L1B_PERIOD;
        let (x, mut c) = row(r);
        let mut next = [Fp3::ZERO; 38];
        let good = match column {
            56 => {
                c[177] = field(258);
                next[27] = c[177];
                c[177]
            }
            57 => c[174],
            _ => Fp3::ZERO,
        };
        c[130] = good;
        assert_eq!(check(x, &c, &next)[residual], Fp3::ZERO);
        c[130] = if column == 58 {
            field(256)
        } else {
            good + Fp3::ONE
        };
        assert_ne!(check(x, &c, &next)[residual], Fp3::ZERO);
    }
    let r = fixed[55].iter().position(|&x| x == Fp::ONE).unwrap();
    let (x, mut c) = row(r);
    c[130..136].fill(field(9));
    let mut next = [Fp3::ZERO; 38];
    next[37] = air.public_eval(&public[..6], challenges);
    let original = check(x, &c, &next);
    c[130] += Fp3::ONE;
    let changed = check(x, &c, &next);
    assert!((0..249).any(|i| original[i] == Fp3::ZERO && changed[i] != Fp3::ZERO));
}
