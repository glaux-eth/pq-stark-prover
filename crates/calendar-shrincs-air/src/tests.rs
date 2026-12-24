// SPDX-License-Identifier: MIT
//! Both paths end to end on real envelopes: every constraint on every row, real proofs,
//! and rejection of modified statements, envelopes, witnesses and proofs.
use super::*;
use calendar_shrincs_bench::{
    DISABLED_CALENDAR_ROOT, LEAVES_PER_EPOCH, MAX_EPOCHS, MAX_REPLICAS, SparseCalendar,
    verify_envelope_counted,
};
use constraints::{DIGEST_AT, DIGIT_SUM, OUTPUT_AT};
use program::{Op, Schedule};
use std::{
    ops::{Add, Mul, Sub},
    sync::OnceLock,
    time::{Duration, Instant},
};

type Fast = CalendarShrincsFastAir;
type Fallback = CalendarShrincsFallbackAir;

// The documented geometry.
const _: () = assert!(MAIN_COLS == 2_590 && FIXED_COLS == 82 && SHIFTED_COLS == 1_944);
const _: () = assert!(CONSTRAINTS == 4_706 && MAX_DEGREE == 7 && PUBLIC_INPUTS == 19);
const _: () = assert!(FAST_SLOTS == 548 && FALLBACK_SLOTS == 997);

const DIGEST: [u8; 32] = [0x5a; 32];
// Every index window of the fast path is nonzero: bottom leaf 695, top leaf 19 and
// calendar slot 37,285.
const EPOCH: u16 = 4_660;
const REPLICA: u8 = 5;
const LEAF: u16 = 20_151;

struct Fixture {
    calendar: SparseCalendar,
    key: [u8; PUBLIC_KEY_LEN],
    fast: Vec<u8>,
    fallback: Vec<u8>,
}

/// One key with a real envelope of each path over the same digest.
fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let calendar = SparseCalendar::sparse([0x42; 32], &[(EPOCH, REPLICA)]);
        let fast = calendar
            .sign_fast_envelope(EPOCH, REPLICA, LEAF, &DIGEST)
            .unwrap();
        let fallback = calendar.sign_fallback_envelope(&DIGEST).unwrap();
        Fixture {
            key: calendar.public_key(),
            fast: fast.to_vec(),
            fallback,
            calendar,
        }
    })
}

fn schedule<A: CalendarPath>() -> Schedule {
    Schedule::new(A::MODE == OUTER_MODE_FALLBACK, A::ROWS)
}

fn instance<A: CalendarPath>() -> Instance {
    Instance::new(A::MODE, &fixture().key, &DIGEST).unwrap()
}

fn signature<A: CalendarPath>() -> &'static [u8] {
    let fixture = fixture();
    if A::MODE == OUTER_MODE_FAST {
        &fixture.fast
    } else {
        &fixture.fallback
    }
}

/// Trace of the fixture envelope, built once per path.
fn valid<A: CalendarPath>() -> &'static Columns<Fp> {
    static FAST: OnceLock<Columns<Fp>> = OnceLock::new();
    static FALLBACK: OnceLock<Columns<Fp>> = OnceLock::new();
    let cell = if A::MODE == OUTER_MODE_FAST {
        &FAST
    } else {
        &FALLBACK
    };
    cell.get_or_init(|| {
        schedule::<A>()
            .trace(&instance::<A>(), signature::<A>())
            .unwrap()
    })
}

/// First row of the first slot that `find` accepts.
fn slot_row(schedule: &Schedule, find: fn(&Op) -> bool) -> usize {
    SLOT_ROWS * schedule.ops.iter().position(find).unwrap()
}

/// Failing `(row, constraint)` pairs over some rows, by direct evaluation.
fn scan(
    schedule: &Schedule,
    t: &Columns<Fp>,
    public: &[Fp],
    rows: impl Iterator<Item = usize>,
) -> Vec<(usize, usize)> {
    let mut errors = Vec::new();
    let mut current = Vec::with_capacity(MAIN_COLS + FIXED_COLS);
    let mut next = Vec::with_capacity(SHIFTED);
    for row in rows {
        let following = (row + 1) % schedule.rows;
        let fixed = schedule
            .row(row)
            .map(|v| Fp::from_canonical_checked(v).unwrap());
        current.clear();
        current.extend(t.iter().map(|column| column[row]));
        current.extend(fixed);
        next.clear();
        next.extend(t[..SHIFTED].iter().map(|column| column[following]));
        let frame = Frame {
            x: Fp::ZERO,
            current: &current,
            next: &next,
            public,
            challenges: [Fp::ZERO; 2],
            public_eval: Fp::ZERO,
        };
        let mut index = 0;
        constraints::evaluate(&frame, &mut |v: Fp| {
            if v != Fp::ZERO {
                errors.push((row, index));
            }
            index += 1;
        });
        assert_eq!(index, CONSTRAINTS);
    }
    errors
}

/// Failing `(row, constraint)` pairs over the whole trace, in row order.
fn failures(schedule: &Schedule, t: &Columns<Fp>, public: &[Fp]) -> Vec<(usize, usize)> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let chunk = schedule.rows.div_ceil(threads);
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for start in (0..schedule.rows).step_by(chunk) {
            let rows = start..(start + chunk).min(schedule.rows);
            workers.push(scope.spawn(move || scan(schedule, t, public, rows)));
        }
        let mut errors = Vec::new();
        for worker in workers {
            errors.extend(worker.join().unwrap());
        }
        errors
    })
}

fn report(bad: &[(usize, usize)]) -> String {
    let first: Vec<_> = bad
        .iter()
        .take(12)
        .map(|&(row, constraint)| (row / SLOT_ROWS, row % SLOT_ROWS, constraint))
        .collect();
    format!(
        "{} failures, first (slot, step, constraint): {first:?}",
        bad.len()
    )
}

/// The failure is an output word that differs from the master root or the fallback root.
fn is_output((row, constraint): (usize, usize), at: usize) -> bool {
    row == at && (0..5).any(|w| constraint == OUTPUT_AT + 2 * w)
}

fn bump(public: &[Fp; PUBLIC_INPUTS], i: usize) -> [Fp; PUBLIC_INPUTS] {
    let mut out = *public;
    out[i] += Fp::ONE;
    out
}

fn ms(time: Duration) -> f64 {
    time.as_secs_f64() * 1000.
}

// Symbolic degrees. Addition and subtraction take a maximum, multiplication adds.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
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

impl Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}

#[test]
fn constraint_degree_and_count() {
    let frame = Frame {
        x: Degree(1),
        current: &[Degree(1); MAIN_COLS + FIXED_COLS],
        next: &[Degree(1); SHIFTED],
        public: &[Fp::ZERO; PUBLIC_INPUTS],
        challenges: [Degree(0); 2],
        public_eval: Degree(0),
    };
    let mut degrees = Vec::new();
    constraints::evaluate(&frame, &mut |v: Degree| degrees.push(v.0));
    assert_eq!(degrees.len(), CONSTRAINTS);
    let maximum = degrees.into_iter().max().unwrap();
    assert_eq!(maximum, MAX_DEGREE);
    assert!(maximum <= PARAMS.blowup);
}

/// A real envelope satisfies every constraint on every row, and the trace spends exactly
/// the permutations of the reference verifier.
fn satisfied<A: CalendarPath>(key: &[u8; PUBLIC_KEY_LEN], signature: &[u8], t: &Columns<Fp>) {
    let schedule = schedule::<A>();
    let instance = Instance::new(A::MODE, key, &DIGEST).unwrap();
    assert_eq!(schedule.ops.len(), A::SLOTS);
    assert_eq!((t.len(), t[0].len()), (MAIN_COLS, A::ROWS));
    let (_, ops) = verify_envelope_counted(key, &DIGEST, signature).unwrap();
    assert_eq!(ops.counter.total_perms(), A::PERMUTATIONS);
    // Idle chain slots and skipped digits of 15 are the only slots without a verifier hash.
    let hashes = schedule
        .ops
        .iter()
        .enumerate()
        .filter(|&(slot, op)| {
            let row = slot * SLOT_ROWS;
            let skipped = t[LAST][row] == Fp::ONE && t[SH + 1][row] == Fp::ONE;
            !matches!(op, Op::Chain { .. }) || (t[ACT][row] == Fp::ONE && !skipped)
        })
        .count();
    assert_eq!(hashes, A::PERMUTATIONS);
    let bad = failures(&schedule, t, instance.public_words());
    assert!(bad.is_empty(), "{}", report(&bad));
}

#[test]
fn fast_trace_satisfies_every_constraint() {
    let fixture = fixture();
    satisfied::<Fast>(&fixture.key, &fixture.fast, valid::<Fast>());
}

#[test]
fn fallback_trace_satisfies_every_constraint() {
    let fixture = fixture();
    satisfied::<Fallback>(&fixture.key, &fixture.fallback, valid::<Fallback>());
}

#[test]
fn fast_boundary_coordinates_satisfy_every_constraint() {
    let slots = [
        (0, 0, 0),
        (MAX_EPOCHS - 1, MAX_REPLICAS - 1, LEAVES_PER_EPOCH - 1),
    ];
    let active = slots.map(|(epoch, replica, _)| (epoch, replica));
    let calendar = SparseCalendar::sparse([0x17; 32], &active);
    let key = calendar.public_key();
    let instance = Instance::new(OUTER_MODE_FAST, &key, &DIGEST).unwrap();
    let schedule = schedule::<Fast>();
    for (epoch, replica, leaf) in slots {
        let signature = calendar
            .sign_fast_envelope(epoch, replica, leaf, &DIGEST)
            .unwrap();
        let t = schedule.trace(&instance, &signature).unwrap();
        satisfied::<Fast>(&key, &signature, &t);
    }
}

#[test]
fn fallback_only_key_with_the_disabled_calendar_root_satisfies_every_constraint() {
    let calendar = SparseCalendar::fallback_only([0x29; 32]);
    assert_eq!(calendar.calendar_root(), DISABLED_CALENDAR_ROOT);
    let key = calendar.public_key();
    let instance = Instance::new(OUTER_MODE_FALLBACK, &key, &DIGEST).unwrap();
    let signature = calendar.sign_fallback_envelope(&DIGEST).unwrap();
    let schedule = schedule::<Fallback>();
    let t = schedule.trace(&instance, &signature).unwrap();
    satisfied::<Fallback>(&key, &signature, &t);
}

/// Each public word is read by the expected constraint and by no other on the rows that
/// read public inputs.
fn public_inputs_bound<A: CalendarPath>() {
    let (schedule, instance, t) = (schedule::<A>(), instance::<A>(), valid::<A>());
    let fast = A::MODE == OUTER_MODE_FAST;
    // The row before the slot that absorbs the digest, the master commitment output and
    // the last trace row, where the fast path binds the calendar seed.
    let digest = slot_row(&schedule, |op| {
        matches!(op, Op::Digit { public: true, .. } | Op::Message)
    });
    let digest = (digest + A::ROWS - 1) % A::ROWS;
    let master = slot_row(&schedule, |op| matches!(op, Op::Master)) + SLOT_ROWS - 1;
    let last = A::ROWS - 1;
    let mut watch = vec![digest, master, last];
    watch.sort_unstable();
    watch.dedup();
    let rows = || watch.iter().copied();
    assert!(scan(&schedule, t, instance.public_words(), rows()).is_empty());
    for i in 0..PUBLIC_INPUTS {
        let public = bump(instance.public_words(), i);
        let expected = match i {
            // The fallback verifier never hashes the calendar seed.
            0..5 if fast => vec![(last, OUTPUT_AT + 2 * i + 1)],
            0..5 => vec![],
            5..10 => vec![(master, OUTPUT_AT + 2 * (i - PUB_MASTER))],
            10..18 => vec![(digest, DIGEST_AT + i - PUB_DIGEST)],
            _ => rows().map(|row| (row, CONSTRAINTS - 1)).collect(),
        };
        assert_eq!(
            scan(&schedule, t, &public, rows()),
            expected,
            "public word {i}"
        );
    }
}

#[test]
fn fast_public_inputs_are_bound() {
    public_inputs_bound::<Fast>();
}

#[test]
fn fallback_public_inputs_are_bound() {
    public_inputs_bound::<Fallback>();
}

/// Failures of the trace of the fixture envelope with one flipped bit. The trace is built
/// without the reference verifier, which must reject the envelope on its own.
fn tampered<A: CalendarPath>(at: usize) -> Vec<(usize, usize)> {
    let mut signature = signature::<A>().to_vec();
    signature[at] ^= 1;
    assert!(verify_envelope(&fixture().key, &DIGEST, &signature).is_err());
    let (schedule, instance) = (schedule::<A>(), instance::<A>());
    let t = schedule.trace(&instance, &signature).unwrap();
    failures(&schedule, &t, instance.public_words())
}

#[test]
fn fast_air_rejects_tampered_envelopes() {
    let output = FAST_SLOTS * SLOT_ROWS - 1;
    // A top WOTS+C chain value, the top and calendar Merkle paths and the fallback key
    // hash move nothing but the master commitment.
    for at in [1_164, 1_846, 2_101, 2_260] {
        let bad = tampered::<Fast>(at);
        let only = !bad.is_empty() && bad.iter().all(|&failure| is_output(failure, output));
        assert!(only, "byte {at}: {}", report(&bad));
    }
    // The epoch, the leaf, the bottom counter, a bottom chain value and the bottom Merkle
    // path also change what the top WOTS+C proof signs.
    for at in [3, 6, 16, 77, 857] {
        let bad = tampered::<Fast>(at);
        let hit = bad.iter().any(|&failure| is_output(failure, output));
        assert!(hit, "byte {at}: {}", report(&bad));
    }
}

#[test]
fn fallback_air_rejects_tampered_envelopes() {
    let master = 2 * SLOT_ROWS - 1;
    let output = FALLBACK_SLOTS * SLOT_ROWS - 1;
    // The calendar root moves nothing but the master commitment. A chain value of the top
    // WOTS+C proof and the top Merkle path move nothing but the final root.
    for (at, row) in [
        (42, master),
        (5_856, output),
        (6_434, output),
        (6_833, output),
    ] {
        let bad = tampered::<Fallback>(at);
        let only = !bad.is_empty() && bad.iter().all(|&failure| is_output(failure, row));
        assert!(only, "byte {at}: {}", report(&bad));
    }
    // The fallback key changes the master commitment. The randomizer, a FORS leaf, a FORS
    // path and a bottom chain value change the final root along with later digit sums.
    for (at, row) in [
        (5, master),
        (30, master),
        (62, output),
        (87, output),
        (1_022, output),
        (3_871, output),
    ] {
        let bad = tampered::<Fallback>(at);
        let hit = bad.iter().any(|&failure| is_output(failure, row));
        assert!(hit, "byte {at}: {}", report(&bad));
    }
}

/// One changed witness cell breaks a constraint on its own row or the row before.
fn witness_mutations<A: CalendarPath>() {
    let (schedule, instance) = (schedule::<A>(), instance::<A>());
    let public = instance.public_words();
    let mut t = valid::<A>().clone();
    // A round row inside the first chain slot and the first row of the master commitment.
    let chain = slot_row(&schedule, |op| matches!(op, Op::Chain { .. })) + 7;
    let master = slot_row(&schedule, |op| matches!(op, Op::Master));
    let rows = [chain - 1, chain, master - 1, master];
    assert!(scan(&schedule, &t, public, rows.into_iter()).is_empty());
    for (col, row) in [
        (STATE + 777, chain),
        (PARITY + 9, chain),
        (DELTA + 9, chain),
        (SH + 3, chain),
        (CI + 1, chain),
        (ACT, chain),
        (LAST, chain),
        (DG + 5, chain),
        (TIPS + 7, chain),
        (G + 2, chain),
        (PREG, chain),
        (RREG + 4, chain),
        (INV, master),
    ] {
        let old = t[col][row];
        t[col][row] = Fp::ONE - old;
        let bad = scan(&schedule, &t, public, row - 1..row + 1);
        assert!(!bad.is_empty(), "column {col} at row {row}");
        t[col][row] = old;
    }
}

#[test]
fn fast_air_rejects_changed_witness_cells() {
    witness_mutations::<Fast>();
}

#[test]
fn fallback_air_rejects_changed_witness_cells() {
    witness_mutations::<Fallback>();
}

#[test]
fn genuine_chains_with_a_wrong_digit_sum_fail_one_constraint() {
    let fixture = fixture();
    let (schedule, instance) = (schedule::<Fast>(), instance::<Fast>());
    let public = instance.public_words();
    for target in [374, 376] {
        let (counter, _) = fixture
            .calendar
            .find_bottom_counter(EPOCH, REPLICA, LEAF, &DIGEST, 0, |sum| sum == target)
            .unwrap();
        let (signature, _) = fixture
            .calendar
            .sign_fast_envelope_with_bottom_counter(EPOCH, REPLICA, LEAF, &DIGEST, counter)
            .unwrap();
        assert!(verify_envelope(&fixture.key, &DIGEST, &signature).is_err());
        // The chains are genuine, so every hash still matches. Only the sum on the row
        // before the first chain slot is off.
        let t = schedule.trace(&instance, &signature).unwrap();
        let bad = failures(&schedule, &t, public);
        assert_eq!(bad, [(SLOT_ROWS - 1, DIGIT_SUM)], "sum {target}");
        // The prover finds the same violation in the quotient.
        if target == 376 {
            let program = FastProgram::new().unwrap();
            let proof = stark_core::prove(&program.air, &program.cache, public, t);
            assert!(matches!(proof, Err(Error::Constraint)));
        }
    }
}

#[test]
fn witness_builder_rejects_what_the_reference_verifier_rejects() {
    let fixture = fixture();
    let program = FastProgram::new().unwrap();
    let (instance, fallback) = (instance::<Fast>(), instance::<Fallback>());
    let rejected = |instance: &Instance, envelope: &[u8]| program.trace(instance, envelope).err();
    // Mode byte, inner tag, epoch, replica, leaf, padding, bottom counter, chain value and
    // path, top chain value and path, calendar path and fallback key hash.
    for at in [
        0, 1, 2, 4, 5, 6, 7, 12, 16, 77, 857, 1_164, 1_846, 2_101, 2_260,
    ] {
        let mut envelope = fixture.fast.clone();
        envelope[at] ^= 0x80;
        assert_eq!(
            rejected(&instance, &envelope),
            Some(Error::Witness),
            "byte {at}"
        );
    }
    assert_eq!(
        rejected(&instance, &fixture.fast[1..]),
        Some(Error::Witness)
    );
    assert_eq!(rejected(&instance, &fixture.fallback), Some(Error::Witness));
    assert_eq!(rejected(&fallback, &fixture.fast), Some(Error::Shape));
    // The envelope does not verify under another digest, seed or master root.
    let mut digest = DIGEST;
    digest[0] ^= 1;
    let other = Instance::new(OUTER_MODE_FAST, &fixture.key, &digest).unwrap();
    assert_eq!(rejected(&other, &fixture.fast), Some(Error::Witness));
    for at in [0, 20] {
        let mut key = fixture.key;
        key[at] ^= 1;
        let other = Instance::new(OUTER_MODE_FAST, &key, &DIGEST).unwrap();
        assert_eq!(rejected(&other, &fixture.fast), Some(Error::Witness));
    }
}

#[test]
fn instance_rejects_unknown_modes_and_zero_key_halves() {
    let key = fixture().key;
    for mode in [0, 3, 0xff] {
        assert_eq!(Instance::new(mode, &key, &DIGEST).err(), Some(Error::Shape));
    }
    for half in [0..20, 20..40] {
        let mut zero = key;
        zero[half].fill(0);
        let instance = Instance::new(OUTER_MODE_FAST, &zero, &DIGEST);
        assert_eq!(instance.err(), Some(Error::Witness));
    }
}

/// Proves and verifies the fixture envelope, prints the measurements, then checks that
/// the proof fails under every modified statement and with a modified opening.
fn measured<A: CalendarPath>(path: &str) {
    let fixture = fixture();
    let start = Instant::now();
    let program = Program::<A>::new().unwrap();
    let setup = start.elapsed();
    let instance = instance::<A>();
    let start = Instant::now();
    let mut proof = program.prove(&instance, signature::<A>()).unwrap();
    let proving = start.elapsed();
    let start = Instant::now();
    program.verify(&instance, &proof).unwrap();
    let verifying = start.elapsed();
    println!(
        "path={path} rows={} slots={} permutations={} main={MAIN_COLS} fixed={FIXED_COLS} aux=0 \
         shifted={SHIFTED_COLS} constraints={CONSTRAINTS} degree={MAX_DEGREE} setup_ms={:.3} \
         prove_ms={:.3} verify_ms={:.3} bytes={}",
        A::ROWS,
        A::SLOTS,
        A::PERMUTATIONS,
        ms(setup),
        ms(proving),
        ms(verifying),
        proof.to_bytes().len()
    );

    // Modified digest, calendar seed and master root.
    let mut digest = DIGEST;
    digest[31] ^= 1;
    let other = Instance::new(A::MODE, &fixture.key, &digest).unwrap();
    assert!(program.verify(&other, &proof).is_err());
    for at in [0, 19, 20, 39] {
        let mut key = fixture.key;
        key[at] ^= 1;
        let other = Instance::new(A::MODE, &key, &DIGEST).unwrap();
        assert!(program.verify(&other, &proof).is_err(), "key byte {at}");
    }
    // Modified mode byte, as an instance of the other path and as a bare public word.
    let other = Instance::new(A::MODE ^ 3, &fixture.key, &DIGEST).unwrap();
    assert_eq!(program.verify(&other, &proof).err(), Some(Error::Shape));
    let key = program.key();
    assert!(stark_core::verify(&program.air, &key, other.public_words(), &proof).is_err());
    for i in [PUB_P, PUB_MASTER, PUB_DIGEST, PUB_DIGEST + 7, PUB_MODE] {
        let public = bump(instance.public_words(), i);
        assert!(
            stark_core::verify(&program.air, &key, &public, &proof).is_err(),
            "public word {i}"
        );
    }
    // The prover refuses a modified statement and a modified envelope.
    let mut envelope = signature::<A>().to_vec();
    *envelope.last_mut().unwrap() ^= 1;
    let refused = program.prove(&instance, &envelope).err();
    assert_eq!(refused, Some(Error::Witness));
    let other = Instance::new(A::MODE, &fixture.key, &digest).unwrap();
    let refused = program.prove(&other, signature::<A>()).err();
    assert_eq!(refused, Some(Error::Witness));
    // Modified opening.
    proof.queries[0].main.row[STATE] += Fp::ONE;
    assert!(program.verify(&instance, &proof).is_err());
}

#[test]
fn measured_fast_proof() {
    measured::<Fast>("fast");
}

#[test]
fn measured_fallback_proof() {
    measured::<Fallback>("fallback");
}
