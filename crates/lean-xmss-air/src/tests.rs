use super::*;
use lean_xmss_poseidon::{
    BASE, Profile, TARGET_SUM, digit_sum, keygen, keygen_window, verify_counted,
};
use pq_hash::poseidon2_w12::permute;
use stark_core::security::{ChallengeField, SoundnessReport};
use std::{
    collections::BTreeSet,
    ops::{Add, Mul, Sub},
    time::Instant,
};

type G = GoldilocksPoseidon2W12;
const SEED: [u8; 32] = [0x11; 32];
const STATEMENT: [u8; 32] = [0x42; 32];
const FIRST: u32 = 0xa5a5_a5a0;
const LAST_TREE_ROW: usize = TREE_ROW + 31;

/// A height-32 key with eight active epochs, signing at `FIRST + 5`.
fn fixture() -> (PublicKey, Signature) {
    let (pk, mut key) = keygen_window::<G>(&SEED, 32, FIRST, 3).unwrap();
    let signature = key.sign(FIRST + 5, &STATEMENT).unwrap();
    (pk, signature)
}

fn statement(pk: &PublicKey, signature: &Signature) -> Instance {
    Instance::new(pk, &STATEMENT, signature.epoch).unwrap()
}

fn digits(pk: &PublicKey, message: &[u8; 32], signature: &Signature) -> [u8; DIMENSION] {
    G::encode(
        &pk.parameter,
        tweak::message(pk.height, signature.epoch),
        &signature.randomness,
        message,
        &mut Default::default(),
    )
    .unwrap()
}

/// Rows with a nonzero residual, using the real emitter on every row.
fn failing_rows(instance: &Instance, t: &Columns<Fp>) -> BTreeSet<usize> {
    let fixed = fixed(instance.height);
    let mut rows = BTreeSet::new();
    for row in 0..ROWS {
        let current: Vec<_> = t.iter().chain(&fixed).map(|c| c[row]).collect();
        let next: Vec<_> = NEXT.iter().map(|&i| t[i][(row + 1) % ROWS]).collect();
        let mut count = 0;
        instance.eval_constraints(
            Frame {
                x: stark_core::root(ROWS).pow(row as u64),
                current: &current,
                next: &next,
                public: &instance.public,
                challenges: [Fp::ZERO; 2],
                public_eval: Fp::ZERO,
            },
            |v| {
                if v != Fp::ZERO {
                    rows.insert(row);
                }
                count += 1;
            },
        );
        assert_eq!(count, CONSTRAINTS);
    }
    rows
}

#[test]
fn permutation_matches_pq_hash() {
    let input = std::array::from_fn(|i| Fp::from(7 * i as u32 + 1));
    let mut columns = BTreeSet::new();
    let output = poseidon::run(input, |col, v| {
        columns.insert(col);
        v
    });
    let mut expected = input;
    permute(&mut expected);
    assert_eq!(output, expected);
    assert!(columns.into_iter().eq(12..poseidon::COLS));
}

#[test]
fn honest_traces_at_several_heights() {
    let (pk, signature) = fixture();
    let counts = verify_counted(&pk, &STATEMENT, &signature).unwrap();
    // One active row per native permutation.
    assert_eq!(counts.total() as usize, TREE_ROW + 32);
    let instance = statement(&pk, &signature);
    let t = witness::trace(&instance, &signature).unwrap();
    assert!(failing_rows(&instance, &t).is_empty());

    for (height, epochs) in [(1, [0, 1]), (8, [0, 255]), (10, [511, 1023])] {
        let (pk, mut key) = keygen::<G>(&SEED, height).unwrap();
        for epoch in epochs {
            let signature = key.sign(epoch, &STATEMENT).unwrap();
            let instance = statement(&pk, &signature);
            let t = witness::trace(&instance, &signature).unwrap();
            assert!(failing_rows(&instance, &t).is_empty(), "H={height}");
            let end = TREE_ROW + height as usize;
            let root: [Fp; 4] = std::array::from_fn(|i| t[NODE + i][end]);
            assert_eq!(root, pk.root);
        }
    }
}

#[test]
fn measured_proof() {
    let (pk, signature) = fixture();
    let start = Instant::now();
    let program = Program::new(32).unwrap();
    let setup = start.elapsed();
    let instance = statement(&pk, &signature);
    let start = Instant::now();
    let mut proof = program.prove(&instance, &signature).unwrap();
    let prove = start.elapsed();
    let start = Instant::now();
    program.verify(&instance, &proof).unwrap();
    let verify = start.elapsed();
    let report = SoundnessReport::calculate(
        PARAMS,
        ROWS,
        MAX_DEGREE,
        ChallengeField::Cubic,
        stark_core::ood_len::<Instance>(),
        CONSTRAINTS,
    );
    println!(
        "rows={ROWS} main={MAIN_COLS} fixed={FIXED_COLS} aux=0 next={NEXT_COLS} constraints={CONSTRAINTS} degree={MAX_DEGREE} setup_ms={:.3} prove_ms={:.3} verify_ms={:.3} bytes={} johnson_bits={:.2}",
        setup.as_secs_f64() * 1000.,
        prove.as_secs_f64() * 1000.,
        verify.as_secs_f64() * 1000.,
        proof.to_bytes().len(),
        report.proven_johnson_bits
    );

    // Every public word is bound.
    for i in 0..PUBLIC_LEN {
        let mut other = instance.clone();
        other.public[i] += Fp::ONE;
        assert!(program.verify(&other, &proof).is_err(), "public word {i}");
    }
    let other = Instance::new(&pk, &[0; 32], signature.epoch).unwrap();
    assert!(program.verify(&other, &proof).is_err());
    let other = Instance::new(&pk, &STATEMENT, signature.epoch ^ 1).unwrap();
    assert!(program.verify(&other, &proof).is_err());
    // Neither another height's program nor a changed opening is accepted.
    let short = Program::new(10).unwrap();
    assert!(short.verify(&instance, &proof).is_err());
    proof.queries[0].main.row[NODE] += Fp::ONE;
    assert!(program.verify(&instance, &proof).is_err());
}

#[test]
fn small_tree_proof() {
    let (pk, mut key) = keygen::<G>(&SEED, 10).unwrap();
    let signature = key.sign(777, &STATEMENT).unwrap();
    let instance = statement(&pk, &signature);
    let program = Program::new(10).unwrap();
    let proof = program.prove(&instance, &signature).unwrap();
    program.verify(&instance, &proof).unwrap();
}

/// Each mutation changes one committed cell of an honest trace.
#[test]
fn single_cell_mutations() {
    let (pk, signature) = fixture();
    let instance = statement(&pk, &signature);
    let mut t = witness::trace(&instance, &signature).unwrap();
    let step = (CHAIN_ROW..FINISH_ROW)
        .find(|&r| t[ABSORB][r] == Fp::ZERO)
        .unwrap();
    let absorb = (CHAIN_ROW..FINISH_ROW)
        .find(|&r| t[ABSORB][r] == Fp::ONE)
        .unwrap();
    for (name, col, row) in [
        ("first digit", QUEUE, 0),
        ("last digit", QUEUE + DIMENSION - 1, 0),
        ("spare digit", QUEUE + DIGITS - 1, 0),
        ("digit bit", DIGIT_BITS, step),
        ("high part", HIGH, 2),
        ("high bit", HIGH_BITS + 33, 4),
        ("high inverse", INVERSE, 1),
        ("message hash input", 3, 0),
        ("chain input", 0, step),
        ("chain S-box", 12 + 50, step),
        ("chain output", OUTPUT, step),
        ("chain value", NODE, step + 1),
        ("chain tweak", 11, step),
        ("chain position", POSITION, step),
        ("chain index", CHAIN, step),
        ("step taken as absorption", ABSORB, step),
        ("absorption skipped", ABSORB, absorb),
        ("sponge capacity", SPONGE + 11, absorb + 1),
        ("leaf hash", OUTPUT, FINISH_ROW),
        ("leaf node", NODE, TREE_ROW),
        ("first sibling", SPONGE, TREE_ROW),
        ("last sibling", SPONGE + 3, LAST_TREE_ROW),
        ("epoch bit", BIT, TREE_ROW + 7),
        ("node index", INDEX, TREE_ROW + 7),
        ("root", OUTPUT + 1, LAST_TREE_ROW),
        ("idle permutation", 5, ROWS - 1),
    ] {
        let old = t[col][row];
        t[col][row] = Fp::ONE - old;
        if t[col][row] == old {
            t[col][row] += Fp::ONE;
        }
        assert!(!failing_rows(&instance, &t).is_empty(), "{name}");
        t[col][row] = old;
    }
    assert!(failing_rows(&instance, &t).is_empty());
    for i in 0..PUBLIC_LEN {
        let mut other = instance.clone();
        other.public[i] += Fp::ONE;
        assert!(!failing_rows(&other, &t).is_empty(), "public word {i}");
    }
}

/// Rebuild the whole trace around altered signature data. All hashes, chains and
/// ranges are then consistent, so only the root comparison can fail.
#[test]
fn consistent_forgeries_fail_only_at_the_root() {
    let (pk, signature) = fixture();
    let instance = statement(&pk, &signature);
    let program = Program::new(32).unwrap();
    let mut forged = Vec::new();
    for i in [0, DIMENSION - 1] {
        let mut s = signature.clone();
        s.chains[i][2] += Fp::ONE;
        forged.push(s);
    }
    for i in [0, 31] {
        let mut s = signature.clone();
        s.path[i][1] += Fp::ONE;
        forged.push(s);
    }
    let expected = BTreeSet::from([LAST_TREE_ROW]);
    for s in forged {
        let t = witness::trace(&instance, &s).unwrap();
        assert_eq!(failing_rows(&instance, &t), expected);
        assert_eq!(program.prove(&instance, &s).err(), Some(Error::Constraint));
    }
}

#[test]
fn wrong_target_sum() {
    let (pk, signature) = fixture();
    let instance = statement(&pk, &signature);
    let program = Program::new(32).unwrap();
    let mut s = signature;
    s.randomness[0] += Fp::ONE;
    assert_ne!(digit_sum(&digits(&pk, &STATEMENT, &s)), TARGET_SUM);
    let t = witness::trace(&instance, &s).unwrap();
    assert!(failing_rows(&instance, &t).contains(&0));
    assert_eq!(program.prove(&instance, &s).err(), Some(Error::Constraint));
}

/// Digits that keep the target sum still have to match the message hash.
#[test]
fn digits_are_bound_to_the_message_hash() {
    let (pk, signature) = fixture();
    let instance = statement(&pk, &signature);
    let honest = digits(&pk, &STATEMENT, &signature);
    let raised = honest.iter().position(|&d| d < BASE - 1).unwrap();
    let lowered = (0..DIMENSION)
        .find(|&i| i != raised && honest[i] > 0)
        .unwrap();
    let t = witness::fill(&instance, &signature, |d| {
        d[raised] += 1;
        d[lowered] -= 1;
    })
    .unwrap();
    let expected = BTreeSet::from([0, LAST_TREE_ROW]);
    assert_eq!(failing_rows(&instance, &t), expected);
}

#[test]
fn other_message_or_epoch_has_no_witness() {
    let (pk, signature) = fixture();
    let program = Program::new(32).unwrap();
    let other = Instance::new(&pk, &[0; 32], signature.epoch).unwrap();
    let result = program.prove(&other, &signature);
    assert_eq!(result.err(), Some(Error::Constraint));

    let mut moved = signature.clone();
    moved.epoch ^= 1;
    let other = statement(&pk, &moved);
    let result = program.prove(&other, &moved);
    assert_eq!(result.err(), Some(Error::Constraint));
    // The witness builder also refuses an epoch that differs from the statement.
    let result = program.prove(&other, &signature);
    assert_eq!(result.err(), Some(Error::Shape));
}

/// A prover that skips its own checks still cannot convince the verifier.
#[test]
fn committed_invalid_trace_is_rejected() {
    let (pk, mut signature) = fixture();
    signature.path[4][0] += Fp::ONE;
    let instance = statement(&pk, &signature);
    let program = Program::new(32).unwrap();
    let t = witness::trace(&instance, &signature).unwrap();
    let public = &instance.public;
    let proof = stark_core::commit_invalid_trace(&instance, &program.cache, public, t).unwrap();
    assert!(program.verify(&instance, &proof).is_err());
}

#[test]
fn malformed_statements() {
    let (pk, signature) = fixture();
    assert!(Program::new(0).is_err());
    assert!(Program::new(33).is_err());
    let mut short = pk;
    short.height = 10;
    assert!(Instance::new(&short, &STATEMENT, 1024).is_err());
    let instance = statement(&pk, &signature);
    let mut truncated = signature;
    truncated.path.pop();
    let result = witness::trace(&instance, &truncated);
    assert_eq!(result.err(), Some(Error::Shape));
}

/// Formal degrees through the same equations. Fixed columns count as degree one.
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
    fn mul(self, rhs: Self) -> Self {
        Self(self.0.checked_add(rhs.0).unwrap())
    }
}
impl Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}

#[test]
fn constraint_degree_and_count() {
    let mut degrees = Vec::new();
    let frame = Frame {
        x: Degree(1),
        current: &[Degree(1); MAIN_COLS + FIXED_COLS],
        next: &[Degree(1); NEXT_COLS],
        public: &[Fp::ZERO; PUBLIC_LEN],
        challenges: [Degree(0); 2],
        public_eval: Degree(0),
    };
    constraints::evaluate(&frame, &mut |v: Degree| degrees.push(v.0));
    assert_eq!(degrees.len(), CONSTRAINTS);
    let (permutation, scheme) = degrees.split_at(poseidon::COLS - 12);
    assert_eq!(permutation.iter().max(), Some(&MAX_DEGREE));
    assert_eq!(scheme.iter().max(), Some(&2));
    assert_eq!((MAIN_COLS, FIXED_COLS, NEXT_COLS), (244, 10, 73));
    assert_eq!(CONSTRAINTS, 261);
}
