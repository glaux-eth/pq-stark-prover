use super::*;
use core::ops::{Add, Mul, Sub};

const KATS: &str = include_str!("../../falcon-512/tests/vectors/round3.txt");
const KEYS: &str = include_str!("../../falcon-512/tests/vectors/pk.txt");
const MESSAGE_WORD: Word = [0xa7; 32];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

fn kat(i: usize) -> (Vec<u8>, Word, Vec<u8>) {
    let mut fields = KATS.lines().nth(i).unwrap().split_whitespace();
    let index = fields.next().unwrap().parse().unwrap();
    (
        hex(KEYS.lines().nth(index).unwrap()),
        hex(fields.next().unwrap()).try_into().unwrap(),
        hex(fields.next().unwrap()),
    )
}

fn challenges() -> [Fp4; 2] {
    [
        Fp4([fp(0x1234_5678_9abc), fp(77), fp(3), fp(0xffff_ffff)]),
        Fp4::ZERO,
    ]
}

/// Rows and indices of every violated constraint, including the cyclic row.
fn failures(t: &Columns<Fp>, public: &[Fp; PUBLIC]) -> Vec<(usize, usize)> {
    let fixed = fixed();
    let aux = FalconAir.auxiliary(t, public, challenges()).unwrap();
    let at = |col: usize, row: usize| {
        if col < MAIN_COLS {
            Fp4::from_base(t[col][row])
        } else if col < MAIN_COLS + FIXED_COLS {
            Fp4::from_base(fixed[col - MAIN_COLS][row])
        } else {
            aux[col - MAIN_COLS - FIXED_COLS][row]
        }
    };
    let mut errors = vec![];
    for row in 0..ROWS {
        let current: Vec<_> = (0..MAIN_COLS + FIXED_COLS + AUX_COLS)
            .map(|c| at(c, row))
            .collect();
        let next: Vec<_> = FalconAir::NEXT_COLS
            .iter()
            .map(|&c| at(c, (row + 1) % ROWS))
            .collect();
        let mut index = 0;
        FalconAir.eval_constraints(
            Frame {
                x: Fp4::from_base(stark_core::root(ROWS).pow(row as u64)),
                current: &current,
                next: &next,
                public,
                challenges: challenges(),
                public_eval: Fp4::ZERO,
            },
            |v| {
                if v != Fp4::ZERO {
                    errors.push((row, index));
                }
                index += 1;
            },
        );
        assert_eq!(index, FalconAir::NUM_CONSTRAINTS);
    }
    errors
}

fn statement(pk: &[u8], message: &Word) -> [Fp; PUBLIC] {
    public_words(&key_commitment(pk).unwrap(), message)
}

#[test]
fn round3_kats_satisfy_every_constraint() {
    assert_eq!(KATS.lines().count(), 16);
    for i in 0..16 {
        let (pk, message, sig) = kat(i);
        let counts = falcon_512::verify_counted(&pk, &message, &sig).unwrap();
        let t = trace(&pk, &message, &sig).unwrap();
        assert_eq!(t[NORM][ROWS - 1].as_u64(), counts.squared_norm);
        assert_eq!(t[LENGTH][ROWS - 1].as_u64(), counts.payload_bits as u64);
        let bad = failures(&t, &statement(&pk, &message));
        assert!(bad.is_empty(), "vector {i}: {:?}", bad.first());
    }
}

#[test]
fn synthetic_signers_share_one_message() {
    let mut keys = std::collections::BTreeSet::new();
    for seed in 0..16 {
        let (pk, sig) = synthetic::sign(seed, &MESSAGE_WORD);
        falcon_512::verify_padded(&pk, &MESSAGE_WORD, &sig).unwrap();
        assert!(keys.insert(key_commitment(&pk).unwrap()));
        if seed < 2 {
            let t = trace(&pk, &MESSAGE_WORD, &sig).unwrap();
            assert_eq!(failures(&t, &statement(&pk, &MESSAGE_WORD)), []);
        }
    }
}

#[test]
fn every_public_word_is_bound() {
    let (pk, message, sig) = kat(0);
    let t = trace(&pk, &message, &sig).unwrap();
    let public = statement(&pk, &message);
    for i in 0..PUBLIC {
        let mut other = public;
        other[i] += Fp::ONE;
        let row = if i < 6 { schedule::KEY_END } else { 0 };
        let bad = failures(&t, &other);
        assert_eq!(bad.len(), 1);
        assert_eq!(bad[0].0, row);
    }
}

#[test]
fn wrong_key_message_or_signature_is_rejected() {
    let (pk, message, sig) = kat(0);
    let (other_pk, other_message, _) = kat(1);
    assert_ne!(pk, other_pk);
    // The trace builder accepts these decodable inputs. Only constraints reject them.
    for (pk, message) in [(&other_pk, &message), (&pk, &other_message)] {
        assert!(falcon_512::verify_padded(pk, message, &sig).is_err());
        let t = trace(pk, message, &sig).unwrap();
        let bad = failures(&t, &statement(pk, message));
        assert!(!bad.is_empty() && bad.iter().all(|&(row, _)| row == ROWS - 1));
    }
    let mut invalid = sig.clone();
    invalid[1] ^= 1;
    let t = trace(&pk, &message, &invalid).unwrap();
    assert!(!failures(&t, &statement(&pk, &message)).is_empty());
    for (i, byte) in [(0, 0x38), (SIG_LEN - 1, 1)] {
        let mut malformed = sig.clone();
        malformed[i] = byte;
        assert!(trace(&pk, &message, &malformed).is_err());
    }
    assert!(trace(&pk, &message, &sig[1..]).is_err());
}

#[test]
fn norm_boundary_and_one_over() {
    let lines = include_str!("../../falcon-512/tests/vectors/norm.txt");
    for (i, line) in lines.lines().enumerate() {
        let mut fields = line.split_whitespace();
        let (pk, message, _) = kat(fields.next().unwrap().parse().unwrap());
        let sig = hex(fields.next().unwrap());
        let t = trace(&pk, &message, &sig).unwrap();
        assert_eq!(t[NORM][ROWS - 1].as_u64(), NORM_BOUND + i as u64);
        let bad = failures(&t, &statement(&pk, &message));
        assert_eq!(bad.len(), i, "{bad:?}");
    }
}

#[test]
fn committed_witness_mutations_are_rejected() {
    let (pk, message, sig) = kat(0);
    let public = statement(&pk, &message);
    let honest = trace(&pk, &message, &sig).unwrap();
    let taken = (0..ROWS)
        .find(|&r| honest[LANE + TAKE][r] == Fp::ONE)
        .unwrap();
    let key = schedule::KEY_START;
    for (col, row) in [
        (STATE + 777, 12),
        (STATE + 1599, 40),
        (STATE + 5, key + 1),
        (QUEUE, taken),
        (COUNT, 700),
        (LANE + TAKE, taken),
        (LANE + CARRY, taken),
        (LANE + S1_BITS, taken),
        (LANE + QUOTIENT, taken),
        (LEN_SLACK, ROWS - 1),
    ] {
        let mut t = honest.clone();
        t[col][row] = Fp::ONE - t[col][row];
        assert!(!failures(&t, &public).is_empty(), "column {col} row {row}");
    }
    // A nonzero top carry coefficient cannot hide behind the reduction.
    let last = (0..ROWS)
        .rfind(|&r| honest[LANE + TAKE][r] == Fp::ONE)
        .unwrap();
    let mut t = honest.clone();
    t[LANE + CARRY][last] += Fp::ONE;
    assert_eq!(failures(&t, &public).len(), 1);
    // Flip the sign of one nonzero s2 coefficient without touching the norm.
    let row = (taken..ROWS)
        .find(|&r| honest[LANE + SIGN][r] == Fp::ONE)
        .unwrap();
    let mut t = honest;
    t[LANE + SIGN][row] = Fp::ZERO;
    let bad = failures(&t, &public);
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0].0, ROWS - 1);
}

#[test]
fn noncanonical_key_coefficients_are_rejected() {
    let (mut pk, message, sig) = kat(0);
    // The first coefficient becomes q itself, 0b11000000000001.
    pk[1] = 0b1100_0000;
    pk[2] = (pk[2] & 0b11) | 0b0000_0100;
    assert_eq!(decode_key(&pk), Err(Error::Witness));
    assert!(trace(&pk, &message, &sig).is_err());
    assert_eq!(decode_key(&pk[1..]), Err(Error::Shape));
}

/// Symbolic degree. Sums take a maximum and products add.
#[derive(Clone, Copy, Default)]
struct Degree(usize);
impl Add for Degree {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}
impl Sub for Degree {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}
impl Mul for Degree {
    type Output = Self;
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}
impl Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}

#[test]
fn degree_count_and_recursive_alignment() {
    let mut degrees = vec![];
    eval_symbolic(
        &[Degree(1); MAIN_COLS + FIXED_COLS + AUX_COLS],
        &[Degree(1); NEXT_COLS],
        &[Degree(0); PUBLIC],
        [Degree(0); 2],
        |v| degrees.push(v.0),
    );
    assert_eq!(degrees.len(), FalconAir::NUM_CONSTRAINTS);
    assert_eq!(degrees.into_iter().max(), Some(FalconAir::MAX_DEGREE));
    assert_eq!(
        (MAIN_COLS, FIXED_COLS, AUX_COLS, NEXT_COLS),
        (2438, 16, 3, 1674)
    );
    // The recursive sponge pads quartic rows of width 0, 1, 2 or 4 modulo 6,
    // and reads aligned column triples with one instruction.
    assert!(
        [MAIN_COLS, FIXED_COLS, 4 * AUX_COLS]
            .into_iter()
            .all(|width| matches!(width % 6, 0 | 1 | 2 | 4))
    );
    assert!(SHIFTED.is_multiple_of(3));
}
