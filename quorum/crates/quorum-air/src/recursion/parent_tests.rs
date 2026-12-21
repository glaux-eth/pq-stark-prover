use super::{
    parent::{Carry as ParentCarry, ParentPort, ParentValues},
    tests::{support, uniform_opening},
    *,
};
use crate::{
    QuorumFoldAir, QuorumL1bAir,
    encoding::{Mode, Policy, encode_hash},
    fold::{GroupSummary, Port, Statement},
    l1b::{L1A_PUBLIC, L1B_FIXED, L1B_PERIOD, L1B_QUORUM_ROWS, OPENINGS_QUORUM_L1A},
};
use pq_hash::Transcript;
use stark_core::{Key, Proof, Query, ood_len};

/// Constant child polynomials give the fold test control of authenticated
/// summaries while exercising transcript replay, openings and the full bus.
struct ConstantGroup;

impl Air for ConstantGroup {
    const DOMAIN: &'static [u8] = b"quorum.test.constant-l1a";
    const MAIN_COLS: usize = QuorumFoldAir::MAIN_COLS;
    const PREP_COLS: usize = QuorumFoldAir::PREP_COLS;
    const AUX_COLS: usize = QuorumFoldAir::AUX_COLS;
    const NEXT_COLS: &'static [usize] = QuorumFoldAir::NEXT_COLS;
    const NUM_CONSTRAINTS: usize = QuorumFoldAir::NUM_CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = L1A_PUBLIC;
    const MAX_DEGREE: usize = QuorumFoldAir::MAX_DEGREE;

    fn eval_constraints<F: Field>(&self, _: Frame<'_, F>, mut emit: impl FnMut(F)) {
        for _ in 0..Self::NUM_CONSTRAINTS {
            emit(F::default());
        }
    }
}

struct TestSpec;

impl ChildSpec for TestSpec {
    type Child = ConstantGroup;
    const PARAMS: Params = Params {
        grinding: 19,
        ..crate::l1a::PARAMS
    };
    const PERIOD: usize = L1B_PERIOD;
    const ROWS: usize = crate::l1a::ROWS;
    const QUORUM_START: usize = L1B_QUORUM_ROWS.start;
    const OPENINGS: &'static [(usize, usize)] = &OPENINGS_QUORUM_L1A;
    const HORNER_PUBLIC: bool = true;

    fn fixed_root() -> Digest {
        static ROOT: std::sync::OnceLock<Digest> = std::sync::OnceLock::new();
        *ROOT.get_or_init(|| uniform_opening(62, 20).0)
    }

    fn vk() -> Digest {
        static VK: std::sync::OnceLock<Digest> = std::sync::OnceLock::new();
        *VK.get_or_init(|| Self::key().prefix::<ConstantGroup>().unwrap().state())
    }

    fn eval<F: Field>(f: Frame<'_, F>, _: &[F], emit: impl FnMut(F)) {
        ConstantGroup.eval_constraints(f, emit);
    }
}

impl TestSpec {
    fn key() -> Key<Poseidon2W12> {
        Key {
            n: Self::ROWS,
            period: crate::l1a::PERIOD,
            params: Self::PARAMS,
            root: Some(Self::fixed_root()),
        }
    }
}

struct TestParent(Engine<TestSpec, 4, L1B_FIXED>);

impl Air for TestParent {
    const DOMAIN: &'static [u8] = b"quorum.test.parent-fold";
    const MAIN_COLS: usize = QuorumL1bAir::<4>::MAIN_COLS;
    const PREP_COLS: usize = QuorumL1bAir::<4>::PREP_COLS;
    const AUX_COLS: usize = QuorumL1bAir::<4>::AUX_COLS;
    const NEXT_COLS: &'static [usize] = QuorumL1bAir::<4>::NEXT_COLS;
    const NUM_CONSTRAINTS: usize = QuorumL1bAir::<4>::NUM_CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = QuorumL1bAir::<4>::PUBLIC_INPUTS_LEN;
    const MAX_DEGREE: usize = QuorumL1bAir::<4>::MAX_DEGREE;

    fn public_eval(&self, public: &[Fp], [_, beta]: [Fp3; 2]) -> Fp3 {
        public
            .iter()
            .fold(Fp3::ZERO, |a, &x| a * beta + Fp3::from_base(x))
    }

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        Engine::<TestSpec, 4, L1B_FIXED>::evaluate(
            &TestSpec::vk(),
            &TestSpec::fixed_root(),
            &f,
            &mut emit,
        );
        evaluate_parent::<4, _>(&f, emit);
    }

    fn auxiliary(
        &self,
        cols: &Columns<Fp>,
        public: &[Fp],
        challenges: [Fp3; 2],
    ) -> Result<Columns<Fp3>> {
        parent_auxiliary(
            &self.0,
            cols,
            self.public_eval(public, challenges),
            challenges,
        )
    }
}

fn constant_proof(words: &[Fp]) -> SlhProof {
    let [main, fixed, aux, quotient, f0, f1, f2, f3] =
        OPENINGS_QUORUM_L1A.map(|(width, depth)| uniform_opening(width, depth));
    let fri = [f0, f1, f2, f3];
    let mut proof = Proof {
        main: main.0,
        aux: Some(aux.0),
        quotient: quotient.0,
        ood: vec![Fp3::ZERO; ood_len::<ConstantGroup>()],
        fri: fri.each_ref().map(|f| f.0).to_vec(),
        final_poly: vec![Fp3::ZERO; TestSpec::PARAMS.final_len],
        nonce: 0,
        queries: vec![
            Query {
                main: main.1,
                fixed: Some(fixed.1),
                aux: Some(aux.1),
                quotient: quotient.1,
                fri: fri.map(|f| f.1).to_vec(),
            };
            TestSpec::PARAMS.queries
        ],
    };
    let key = TestSpec::key();
    let mut t = key.prefix::<ConstantGroup>().unwrap();
    t.absorb_fp_slice(words);
    for (digest, challenges) in [(proof.main, 2), (aux.0, 1), (proof.quotient, 1)] {
        t.absorb_digest(digest);
        for _ in 0..challenges {
            t.squeeze_fp3();
        }
    }
    t.absorb_fp3_slice(&proof.ood);
    t.squeeze_fp3();
    t.squeeze_fp3();
    for &digest in &proof.fri {
        t.absorb_digest(digest);
        t.squeeze_fp3();
    }
    t.absorb_fp3_slice(&proof.final_poly);
    proof.nonce = t.grind(TestSpec::PARAMS.grinding);
    stark_core::verify(&ConstantGroup, &key, words, &proof).unwrap();
    proof
}

fn group(count: u8, weight: u64, min: u64, max: u64) -> GroupSummary {
    GroupSummary {
        count,
        weight,
        min: [fp(min), Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ZERO],
        max: [fp(max), Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ZERO],
    }
}

#[test]
fn raw_trace_fold_mutations() {
    let air = TestParent(Engine::new().unwrap());
    let fixed = air.0.fixed_columns();
    let statement = Statement {
        roster_root: encode_hash([fp(23); 6]),
        action_digest: [73; 32],
        policy_word: Policy::new(Mode::Weighted, 16, u32::MAX, 1)
            .unwrap()
            .to_bytes(),
    };
    let empty = GroupSummary::default();
    let unit = u64::from(u32::MAX);
    let valid = [group(4, 4 * unit, 1, 4), group(1, unit, 5, 5), empty, empty];
    let trace = |stmt: Statement, groups: [GroupSummary; 4], change_word: Option<usize>| {
        let mut words = groups.map(|g| g.public_words(&stmt).unwrap());
        if let Some(i) = change_word {
            words[1][i] += Fp::ONE;
        }
        let proof0 = constant_proof(&words[0]);
        let proof1 = constant_proof(&words[1]);
        let proof2 = constant_proof(&words[2]);
        let proof3 = (words[2] != words[3]).then(|| constant_proof(&words[3]));
        let proofs = [
            &proof0,
            &proof1,
            &proof2,
            proof3.as_ref().unwrap_or(&proof2),
        ];
        let mut carry = ParentCarry::default();
        let values = core::array::from_fn::<_, 4, _>(|i| {
            let value = ParentValues::new::<4>(&stmt, i, groups[i], carry).unwrap();
            let words = carry.words();
            carry = value.end();
            (words, value)
        });
        let carries = values.each_ref().map(|v| v.0);
        air.0
            .build_trace_words(proofs, &words, &carries, |i, p| match p {
                Port::Parent(p) => values[i].1.port(p),
                _ => unreachable!(),
            })
            .unwrap()
    };
    let public = statement.words();
    let main = trace(statement, valid, None);
    support::Evaluation::new(&air, &public, &main).assert_trace(&main, &fixed);
    drop(main);

    let reject = |label, stmt: Statement, groups, word| {
        let main = trace(stmt, groups, word);
        let public = stmt.words();
        let evaluation = support::Evaluation::new(&air, &public, &main);
        let failed_alu = air.0.program.lanes.iter().enumerate().any(|(l, lane)| {
            let col = 145 + 12 * l;
            (0..4).any(|s| {
                lane.iter().enumerate().any(|(r, inst)| {
                    let row = s * L1B_PERIOD + r;
                    let error = match inst.op {
                        fp3_alu::Op::Equal => {
                            (0..3).any(|i| main[col + i][row] != main[col + 3 + i][row])
                        }
                        fp3_alu::Op::Inv => (0..3).all(|i| main[col + i][row] == Fp::ZERO),
                        _ => false,
                    };
                    error
                        && evaluation
                            .row(&main, &fixed, row)
                            .iter()
                            .any(|&v| v != Fp3::ZERO)
                })
            })
        });
        let failed_range = |row| {
            evaluation.row(&main, &fixed, row)[276..290]
                .iter()
                .any(|&v| v != Fp3::ZERO)
        };
        let high_slack = air
            .0
            .steps
            .iter()
            .position(|s| {
                matches!(
                    s.quorum,
                    Some(Port::Parent(ParentPort::Byte(parent::Bytes::Slack, 4)))
                )
            })
            .unwrap();
        assert!(
            failed_alu || failed_range(3 * L1B_PERIOD + high_slack),
            "{label}"
        );
    };
    for (label, i) in [("child R", 0), ("child D", 6), ("child P", 12)] {
        reject(label, statement, valid, Some(i));
    }
    reject(
        "equal endpoints",
        statement,
        [valid[0], group(1, unit, 4, 5), empty, empty],
        None,
    );
    reject(
        "descending endpoints",
        statement,
        [valid[0], group(1, unit, 3, 5), empty, empty],
        None,
    );
    reject(
        "nonempty after partial",
        statement,
        [group(3, 3 * unit, 1, 3), valid[1], empty, empty],
        None,
    );
    reject("count zero", statement, [empty; 4], None);
    reject(
        "count above capacity",
        statement,
        [
            valid[0],
            group(4, 4 * unit, 5, 8),
            group(4, 4 * unit, 9, 12),
            group(5, 5 * unit, 13, 17),
        ],
        None,
    );
    reject(
        "weight one below threshold",
        statement,
        [group(1, unit - 1, 1, 1), empty, empty, empty],
        None,
    );
    reject(
        "doubled high byte does not fit",
        statement,
        [group(1, (1 << 39) + unit, 1, 1), empty, empty, empty],
        None,
    );
}
