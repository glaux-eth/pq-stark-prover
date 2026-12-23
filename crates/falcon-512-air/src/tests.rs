use super::*;
use std::time::Instant;

const KATS: &str = include_str!("../../falcon-512/tests/vectors/round3.txt");
const KEYS: &str = include_str!("../../falcon-512/tests/vectors/pk.txt");
fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

fn fixture(i: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut fields = KATS.lines().nth(i).unwrap().split_whitespace();
    let index = fields.next().unwrap().parse().unwrap();
    (
        hex(KEYS.lines().nth(index).unwrap()),
        hex(fields.next().unwrap()),
        hex(fields.next().unwrap()),
    )
}

fn failures(air: &Instance, t: &Columns<Fp>, public: &[Fp]) -> Vec<(usize, usize)> {
    let fixed = keccak::fixed();
    let mut errors = vec![];
    for row in 0..ROWS {
        let current: Vec<_> = t.iter().chain(&fixed).map(|c| c[row]).collect();
        let next: Vec<_> = NEXT.iter().map(|&i| t[i][(row + 1) % ROWS]).collect();
        let mut index = 0;
        air.eval_constraints(
            Frame {
                x: stark_core::root(ROWS).pow(row as u64),
                current: &current,
                next: &next,
                public,
                challenges: [Fp::ZERO; 2],
                public_eval: Fp::ZERO,
            },
            |v| {
                if v != Fp::ZERO {
                    errors.push((row, index));
                }
                index += 1;
            },
        );
        assert_eq!(index, CONSTRAINTS);
    }
    errors
}

#[test]
fn round3_traces() {
    assert_eq!(KATS.lines().count(), 16);
    for (i, line) in KATS.lines().enumerate() {
        let (pk, msg, sig) = fixture(i);
        let counts = falcon_512::verify_counted(&pk, &msg, &sig).unwrap();
        let air = Instance::new(&pk, &msg, &sig[1..41]).unwrap();
        let t = air.trace(&sig).unwrap();
        assert_eq!(t[NORM][ROWS - 1].as_u64(), counts.squared_norm);
        assert_eq!(t[LENGTH][ROWS - 1].as_u64(), counts.payload_bits as u64);
        let draws: usize = line.split_whitespace().nth(3).unwrap().parse().unwrap();
        let last = keccak::FIRST_LOAD + 1 + (draws - 1) / 2;
        assert_eq!(t[LANES + STRIDE * ((draws - 1) % 2) + TAKE][last], Fp::ONE);
        let mut stream = [0u8; 136 * keccak::BLOCKS];
        falcon_512::shake256(&[&sig[1..41], &msg].concat(), &mut stream);
        let mut accepted = 0;
        for (j, &bytes) in stream.as_chunks::<2>().0.iter().enumerate() {
            let row = keccak::FIRST_LOAD + 1 + j / 2;
            let base = LANES + j % 2 * STRIDE;
            let raw = u32::from(u16::from_be_bytes(bytes));
            assert_eq!(t[QUEUE + j % 2][row], Fp::from(raw));
            let take = raw < 5 * Q && accepted < N;
            assert_eq!(t[base + TAKE][row], Fp::from(take as u32));
            assert_eq!(t[base + C][row], Fp::from(raw % Q));
            accepted += usize::from(take);
        }
        assert_eq!(accepted, N);
        let bad = failures(&air, &t, &air.public);
        assert!(
            bad.is_empty(),
            "fixture {i}, first failure {:?}",
            bad.first()
        );
    }
}

#[test]
fn measured_round3_proof() {
    let (pk, msg, sig) = fixture(0);
    falcon_512::verify_padded(&pk, &msg, &sig).unwrap();
    let start = Instant::now();
    let program = Program::new().unwrap();
    let setup = start.elapsed();
    let air = Instance::new(&pk, &msg, &sig[1..41]).unwrap();
    let start = Instant::now();
    let mut proof = program.prove(&air, &sig).unwrap();
    let proving = start.elapsed();
    let start = Instant::now();
    program.verify(&air, &proof).unwrap();
    let verifying = start.elapsed();
    println!(
        "rows={ROWS} main={MAIN_COLS} fixed={FIXED_COLS} aux=0 constraints={CONSTRAINTS} degree={MAX_DEGREE} setup_ms={:.3} prove_ms={:.3} verify_ms={:.3} bytes={}",
        setup.as_secs_f64() * 1000.,
        proving.as_secs_f64() * 1000.,
        verifying.as_secs_f64() * 1000.,
        proof.to_bytes().len()
    );
    for i in [0, 8, 16] {
        let mut invalid = air.public;
        invalid[i] += Fp::ONE;
        assert!(stark_core::verify(&air, &program.0.key(), &invalid, &proof).is_err());
    }
    let mut other_message = msg;
    other_message[0] ^= 1;
    let other = Instance::new(&pk, &other_message, &sig[1..41]).unwrap();
    assert!(program.verify(&other, &proof).is_err());
    proof.queries[0].main.row[ROT] += Fp::ONE;
    assert!(program.verify(&air, &proof).is_err());
}

// Evaluate the actual constraints with symbolic degrees. Addition and
// subtraction take a maximum, multiplication adds degrees.
#[derive(Clone, Copy, Default, Ord, PartialOrd, Eq, PartialEq)]
struct Degree(usize);

impl Add for Degree {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        self.max(rhs)
    }
}

impl Sub for Degree {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        self.max(rhs)
    }
}

impl Mul for Degree {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0.checked_add(rhs.0).unwrap())
    }
}

#[test]
fn constraint_degree_and_count() {
    let (pk, msg, sig) = fixture(0);
    let air = Instance::new(&pk, &msg, &sig[1..41]).unwrap();
    let frame = Frame {
        x: Degree(1),
        current: &[Degree(1); MAIN_COLS + FIXED_COLS],
        next: &[Degree(1); SHIFTED],
        public: &air.public,
        challenges: [Degree(0); 2],
        public_eval: Degree(0),
    };
    let mut degrees = Vec::new();
    air.keccak_constraints(&frame, &mut |v| degrees.push(v.0));
    air.arithmetic(&frame, &mut |v| degrees.push(v.0));
    assert_eq!(degrees.len(), CONSTRAINTS);
    let maximum = degrees.into_iter().max().unwrap();
    assert_eq!(maximum, MAX_DEGREE);
    assert!(maximum <= 8);
}

fn kat_trace() -> (Instance, Columns<Fp>) {
    let (pk, msg, sig) = fixture(0);
    let air = Instance::new(&pk, &msg, &sig[1..41]).unwrap();
    let t = air.trace(&sig).unwrap();
    (air, t)
}

fn first_taken(t: &Columns<Fp>) -> (usize, usize) {
    for (row, _) in t[COUNT].iter().enumerate() {
        for base in [LANES, LANES + STRIDE] {
            if t[base + TAKE][row] == Fp::ONE {
                return (row, base);
            }
        }
    }
    panic!("no samples")
}

#[test]
fn single_s1_sign_flip_preserves_norm_but_breaks_ring() {
    let (air, mut t) = kat_trace();
    let (row, base) = first_taken(&t);
    assert_ne!(t[base + S1][row], Fp::ZERO);
    t[base + S1][row] = -t[base + S1][row];
    for i in 0..14 {
        let p = base + S1_BITS + i;
        let q = base + S1_SLACK + i;
        let v = t[p][row];
        t[p][row] = t[q][row];
        t[q][row] = v;
    }
    let errors = failures(&air, &t, &air.public);
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].0, row);
}

#[test]
fn single_s2_sign_flip_with_consistent_rotations() {
    let (air, mut t) = kat_trace();
    let (row, base) = first_taken(&t);
    assert_ne!(t[ROT][row], Fp::ZERO);
    t[base + SIGN][row] = Fp::ONE - t[base + SIGN][row];
    // Track the same coefficient through every signed rotation.
    for r in 0..ROWS {
        let i = t[COUNT][r].as_u64() as usize % N;
        t[ROT + i][r] = -t[ROT + i][r];
    }
    let errors = failures(&air, &t, &air.public);
    assert_eq!(errors.len(), air.h.iter().filter(|&&h| h != 0).count());
}

#[test]
fn norm_boundary_and_one_over() {
    let program = Program::new().unwrap();
    let lines = include_str!("../../falcon-512/tests/vectors/norm.txt");
    assert_eq!(lines.lines().count(), 2);
    for (i, line) in lines.lines().enumerate() {
        let mut fields = line.split_whitespace();
        let (pk, msg, _) = fixture(fields.next().unwrap().parse().unwrap());
        let sig = hex(fields.next().unwrap());
        let air = Instance::new(&pk, &msg, &sig[1..41]).unwrap();
        let t = air.trace(&sig).unwrap();
        assert_eq!(t[NORM][ROWS - 1].as_u64(), NORM_BOUND + i as u64);
        let bad = failures(&air, &t, &air.public);
        if i == 0 {
            assert!(bad.is_empty());
        } else {
            assert_eq!(bad, [(ROWS - 1, CONSTRAINTS - 4)]);
            assert!(matches!(
                stark_core::prove(&air, &program.0, &air.public, t),
                Err(Error::Constraint)
            ));
        }
    }
}

#[test]
fn shake_transition_rejection_and_residue() {
    let (air, mut t) = kat_trace();
    let (row, base) = first_taken(&t);
    let rejected = (0..ROWS)
        .find(|&r| t[LANES + REJECT][r] == Fp::ONE)
        .unwrap();
    for (col, r) in [
        (STATE + 777, 12),
        (QUEUE, row),
        (LANES + REJECT, rejected),
        (base + TAKE, row),
    ] {
        let old = t[col][r];
        t[col][r] = Fp::ONE - old;
        assert!(!failures(&air, &t, &air.public).is_empty());
        t[col][r] = old;
    }
    // Repair both range decompositions. Division and convolution still fail.
    let c = (t[base + C][row].as_u64() + 1) % u64::from(Q);
    t[base + C][row] = Fp::from(c as u32);
    witness::bits(&mut t, row, base + C_BITS, 14, c);
    witness::bits(&mut t, row, base + C_SLACK, 14, u64::from(Q - 1) - c);
    assert_eq!(failures(&air, &t, &air.public).len(), 2);
}

#[test]
fn public_commitments_and_flag() {
    let (air, t) = kat_trace();
    for i in [0, 7, 8, 15, 16] {
        let mut public = air.public;
        public[i] += Fp::ONE;
        assert!(!failures(&air, &t, &public).is_empty());
    }
}

#[test]
fn rejects_malformed_public_and_padded_encodings() {
    let (mut pk, msg, mut sig) = fixture(0);
    let air = Instance::new(&pk, &msg, &sig[1..41]).unwrap();
    pk[1] = 0xff;
    assert!(Instance::new(&pk, &msg, &sig[1..41]).is_err());
    for i in [0, 1, SIG_LEN - 1] {
        sig[i] ^= 1;
        assert!(air.trace(&sig).is_err());
        sig[i] ^= 1;
    }
    assert!(air.trace(&sig[1..]).is_err());
}
