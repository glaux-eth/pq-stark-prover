mod common;
use common::{Record, VALID, invalid, shake, split};
use lean_sphincs_air::{
    columns::*,
    schedule::{END, LAYER_ROWS, SEMANTIC},
    *,
};
use lean_sphincs_core::{
    keccak::{self, ROUNDS},
    verify_with_trace_and_pad,
};
use pq_field::{Fp, Fp3};
use stark_core::{Air, Columns, Frame};

fn challenges() -> [Fp3; 2] {
    [[31, 2, 7], [73, 59, 61]].map(|a| Fp3(a.map(Fp::from)))
}

struct Trace {
    air: LeanSphincsAir,
    base: Columns<Fp>,
    aux: Columns<Fp3>,
    public: [Fp; PUBLIC_INPUTS_LEN],
}
impl Trace {
    fn new(record: &Record, pad: DomainPad) -> Self {
        let (pk, msg, sig) = split(record);
        let air = LeanSphincsAir(pad);
        let mut base = build_trace(pk, msg, sig, pad).unwrap();
        let public = public_words(pk, msg);
        let aux = air.auxiliary(&base, &public, challenges()).unwrap();
        base.extend(fixed_columns(pad));
        Self {
            air,
            base,
            aux,
            public,
        }
    }

    fn row(&self, i: usize) -> Row {
        let get = |col: usize, row: usize| {
            if col < AUX {
                Fp3::from_base(self.base[col][row])
            } else {
                self.aux[col - AUX][row]
            }
        };
        Row {
            air: self.air,
            public: self.public,
            current: (0..=ACC).map(|col| get(col, i)).collect(),
            next: NEXT_COLS
                .iter()
                .map(|&col| get(col, (i + 1) % ROWS))
                .collect(),
        }
    }

    fn compare(&self, record: &Record) {
        let (pk, msg, sig) = split(record);
        let reference = verify_with_trace_and_pad(pk, msg, sig, self.air.0).unwrap();
        let c = &self.base;
        let p = &c[MAIN_COLS..];
        let mut slot = 0;
        let mut calls = 0;
        for i in SEMANTIC..END {
            assert_eq!(c[CURSOR][i].as_u64() as usize, slot);
            if p[TIP][i] == Fp::ONE || (p[CANDIDATE][i] == Fp::ONE && c[FIRE][i] == Fp::ZERO) {
                continue;
            }
            calls += 1;
            let mut state = [0; 25];
            for block in 0..7 {
                let perm = &reference.permutations[slot];
                let start = slot * ROUNDS;
                assert_eq!(perm.block_index, block);
                assert_eq!(perm.pre_xor, state);
                for (j, &word) in perm.block.as_chunks::<4>().0.iter().enumerate() {
                    let expected = Fp::from(u32::from_le_bytes(word));
                    assert_eq!(c[IO + j][start], expected);
                    assert_eq!(c[BLOCKS + block * RATE_WORDS + j][i], expected);
                }
                keccak::absorb(&mut state, &perm.block);
                assert_eq!(state, perm.input);
                for (r, rc) in keccak::RC.into_iter().enumerate() {
                    for (lane, &word) in state.iter().enumerate() {
                        for z in 0..64 {
                            assert_eq!(c[lane * 64 + z][start + r].as_u64(), (word >> z) & 1);
                        }
                    }
                    state = keccak::chi(&keccak::theta_rho_pi(&state).1);
                    state[0] ^= rc;
                }
                assert_eq!(state, perm.output);
                slot += 1;
                if p[CALL_END][start + ROUNDS - 1] == Fp::ONE {
                    for (j, b) in keccak::digest(&state).into_iter().enumerate() {
                        for z in 0..8 {
                            assert_eq!(c[DIGEST + j * 8 + z][i].as_u64(), u64::from((b >> z) & 1));
                        }
                    }
                    break;
                }
            }
        }
        assert_eq!((calls, slot), (900, 920));
        assert!(
            c[..MAIN_COLS]
                .iter()
                .all(|col| col[END..].iter().all(|&v| v == Fp::ZERO))
        );
    }
}

struct Row {
    air: LeanSphincsAir,
    public: [Fp; PUBLIC_INPUTS_LEN],
    current: Vec<Fp3>,
    next: Vec<Fp3>,
}
impl Row {
    fn failure(&self) -> Option<usize> {
        let mut count = 0;
        let mut failed = None;
        self.air.eval_constraints(
            Frame {
                current: &self.current,
                next: &self.next,
                public: &self.public,
                challenges: challenges(),
                x: Fp3::ONE,
                public_eval: Fp3::ZERO,
            },
            |v| {
                if v != Fp3::ZERO {
                    failed.get_or_insert(count);
                }
                count += 1;
            },
        );
        assert_eq!(count, LeanSphincsAir::NUM_CONSTRAINTS);
        failed
    }
}

#[test]
fn all_rows_both_profiles() {
    let synthetic = shake();
    for (case, (record, pad)) in VALID
        .into_iter()
        .map(|r| (r, DomainPad::Keccak256))
        .chain([(&synthetic, DomainPad::Shake256)])
        .enumerate()
    {
        let trace = Trace::new(record, pad);
        trace.compare(record);
        for i in 0..ROWS {
            assert_eq!(trace.row(i).failure(), None, "case {case}, row {i}");
        }
    }
}

#[test]
fn invalid_upstream_records() {
    let mut count = 0;
    for record in invalid() {
        let (pk, msg, sig) = split(record);
        assert!(matches!(
            build_trace(pk, msg, sig, DomainPad::Keccak256),
            Err(stark_core::Error::Witness)
        ));
        count += 1;
    }
    assert_eq!(count, 27);
}

fn reject(trace: &Trace, i: usize, label: &str, change: impl FnOnce(&mut Row)) {
    let mut row = trace.row(i);
    assert_eq!(row.failure(), None, "baseline for {label}");
    change(&mut row);
    assert!(row.failure().is_some(), "accepted {label} on row {i}");
}

#[test]
fn semantic_mutations() {
    let mut trace = Trace::new(VALID[0], DomainPad::Keccak256);
    let h = SEMANTIC;
    let enc = LAYER_ROWS[0];
    let chain = (enc + 1..enc + 641)
        .find(|&i| trace.base[FIRE][i] == Fp::ONE)
        .unwrap();
    let skip = (enc + 1..enc + 641)
        .find(|&i| trace.base[Q][i] != Fp::ZERO)
        .unwrap();
    for (label, i, col) in [
        ("pk byte", h, PUBLIC),
        ("msg byte", h, PUBLIC + 320 + 319),
        ("message digest", h, DIGEST),
        ("FORS leaf", h + 1, PRIVATE),
        ("FORS sibling", h + 2, PRIVATE + 159),
        ("sibling order", h + 2, PATH),
        ("hypertree sibling", enc + 642, PRIVATE),
        ("chain hash", chain, DIGEST),
        ("skipped active step", chain, FIRE),
        ("early chain start", skip, FIRE),
        ("final root", END - 1, DIGEST),
        ("initial absorption", 0, 0),
    ] {
        reject(&trace, i, label, |r| {
            r.current[col] = Fp3::ONE - r.current[col]
        });
    }
    for (label, i, col) in [
        ("cursor", enc, CURSOR),
        ("chain start", enc + 1, X),
        ("missing tip", enc + 16, X),
        ("FORS compression", enc - 1, NODES),
        ("WOTS compression", enc + 641, NODES + 799),
        ("layer link", LAYER_ROWS[1], X),
        ("key copy", END - 2, KEY + 20),
        ("LogUp fraction", 0, AUX),
        ("LogUp accumulator", h, ACC),
        ("round block", 0, IO),
        ("call end digest", 23, IO),
    ] {
        reject(&trace, i, label, |r| r.current[col] += Fp3::ONE);
    }
    reject(&trace, enc, "private bit range", |r| {
        r.current[PRIVATE + 100] = Fp3::ONE + Fp3::ONE;
    });
    for i in 0..PUBLIC_INPUTS_LEN {
        reject(&trace, h, "public limb", |r| r.public[i] += Fp::ONE);
    }
    for i in LAYER_ROWS {
        // Update the loaded digit as well, so the queue equation still holds.
        reject(&trace, i, "checksum", |r| {
            let bit = &mut r.current[DIGEST + 4];
            let delta = Fp3::ONE - *bit - *bit;
            *bit += delta;
            r.next[DIGITS] += delta;
        });
    }
    reject(&trace, h, "SHAKE suffix", |r| {
        r.current[MAIN_COLS + SUFFIX] = Fp3::from_base(Fp::from(DomainPad::Shake256 as u32));
    });
    reject(&trace, h, "shifted accumulator", |r| {
        r.current[ACC] += Fp3::ONE;
        r.next[NEXT_ACC] += Fp3::ONE;
    });
    reject(&trace, ROWS - 1, "cyclic reset", |r| {
        r.next[NEXT_IO] += Fp3::ONE
    });
    reject(&trace, 188 * ROUNDS + 23, "continuation reset", |r| {
        r.next[NEXT_CHAINED] = Fp3::ZERO
    });

    // Rebuild every fraction after changing a supplied tip. The stale
    // compression input leaves an unmatched tuple at the cyclic boundary.
    trace.base.truncate(MAIN_COLS);
    trace.base[X][enc + 16] += Fp::ONE;
    trace.aux = trace
        .air
        .auxiliary(&trace.base, &trace.public, challenges())
        .unwrap();
    assert!(matches!(
        trace
            .air
            .auxiliary(&trace.base, &trace.public, [Fp3::ZERO; 2]),
        Err(stark_core::Error::Witness)
    ));
    trace.base.extend(fixed_columns(trace.air.0));
    assert_eq!(
        trace.row(h - 1).failure(),
        Some(LeanSphincsAir::NUM_CONSTRAINTS - 1)
    );
}
