use super::*;
use crate::tests::Degree;
use pq_hash::{Transcript, poseidon2_w12::Poseidon2W12Transcript};
use stark_core::{Deep, ood_len};
extern crate std;

fn geometry<const M: usize, const D: usize, S: Spec>(air: &Engine<M, D, S>, active: usize) {
    assert_eq!(
        air.steps.iter().rposition(|s| s.has(SHORT)).unwrap() + 1,
        active
    );
    let lengths = air.program.lanes.each_ref().map(Vec::len);
    std::println!("period={} active={active} lanes={lengths:?}", S::PERIOD);
    assert!(lengths.into_iter().all(|l| l < S::PERIOD));
    let mut degrees = Vec::new();
    air.eval_constraints(
        Frame {
            x: Degree(1),
            current: &vec![Degree(1); MAIN_WIDTH + D + 7],
            next: &[Degree(1); 30],
            public: &[],
            public_eval: Degree(0),
            challenges: [Degree(0); 2],
        },
        |d| degrees.push(d.0),
    );
    assert_eq!(degrees.len(), 247);
    assert_eq!(degrees.into_iter().max(), Some(8));
}
#[test]
fn l1a_layout_and_degrees() {
    type A = RecSlhAir;
    let air = A::new().unwrap();
    assert_eq!((A::MAIN_COLS, A::PREP_COLS, A::AUX_COLS), (177, 56, 7));
    assert_eq!((RANGE, CONTROL, OPCODE, RANGE13), (13, 14, 47, 55));
    assert_eq!(ood_len::<A>(), 277);
    assert_eq!(&A::NEXT_COLS[27..], &[233, 238, 239]);
    geometry(&air, 11316);
    for (r, row) in air.fixed.iter().enumerate() {
        assert_eq!(row[RANGE], fp(r as u64));
        assert_eq!(row[RANGE13], fp((r & 8191) as u64));
    }
    check_a(&slh_l1a_key()).unwrap();
    let mut bad = slh_l1a_key();
    bad.root.as_mut().unwrap()[0] += Fp::ONE;
    assert_eq!(check_a(&bad), Err(Error::Parameters));
}
#[test]
fn l1b_layout_and_degrees() {
    type A = RecSlhAggAir<4>;
    assert_eq!((A::MAIN_COLS, A::PREP_COLS, A::AUX_COLS), (177, 55, 7));
    assert_eq!(A::NEXT_COLS, RecAir::<4>::NEXT_COLS);
    assert_eq!(ood_len::<A>(), 276);
    geometry(&A::new().unwrap(), 6692);
    let mut key = L1Key {
        n: PERIOD,
        params: L1_PARAMS,
        period: PERIOD,
        root: Some(SLH_L1B_ROOT_M1.map(fp)),
    };
    check_b::<1>(&key).unwrap();
    key.root.as_mut().unwrap()[0] += Fp::ONE;
    assert_eq!(check_b::<1>(&key), Err(Error::Parameters));
    assert!(RecSlhAggAir::<8>::new().is_err());
}
#[test]
#[ignore = "recomputes pinned SLH L1a and L1b preprocessing keys"]
fn pinned_slh_recursion_preprocessing_keys() {
    let key = preprocess_slh_l1a().unwrap().key();
    assert_eq!(key.root.unwrap().map(Fp::as_u64), SLH_L1A_PREP_ROOT);
    assert_eq!(
        key.prefix::<RecSlhAir>().unwrap().state(),
        VK_DIGEST_SLH_L1A
    );

    fn check<const M: usize>(i: usize) {
        let key = preprocess_slh_l1b::<M>().unwrap().key();
        assert_eq!(key.root.unwrap().map(Fp::as_u64), SLH_L1B_PREP_ROOTS[i]);
        assert_eq!(
            key.prefix::<RecSlhAggAir<M>>().unwrap().state(),
            SLH_L1B_VK_DIGESTS[i]
        );
    }
    check::<1>(0);
    check::<2>(1);
    check::<4>(2);
    check::<16>(3);
    check::<32>(4);
}
#[test]
fn four_layer_soundness_budgets() {
    for (n, bits, limit) in [
        (16, slh_union_bits::<4>(), 101.8),
        (64, slh_union_bits::<16>(), 101.6),
        (128, slh_union_bits::<32>(), 101.4),
    ] {
        std::println!("N={n} Johnson bits={bits:.6}");
        assert!(bits >= limit);
    }
}

// Execute the actual program to the first FRI selection. Its right operand
// must match the native DEEP batch including all masked next coefficients.
fn deep<S: Spec>() {
    let (_, t) = schedule::<S>();
    let program = Program::compile::<S>(&t);
    let mut memory = vec![Fp3::ZERO; 4 * S::PERIOD + 1];
    let mut transcript = Poseidon2W12Transcript::init(b"test.deep");
    let z = transcript.squeeze_fp3();
    let ood: Vec<_> = t
        .ood
        .iter()
        .map(|&id| {
            memory[id] = transcript.squeeze_fp3();
            memory[id]
        })
        .collect();
    let mut native = transcript.clone();
    let deep = Deep::new::<S::Child>(&mut native, S::ROWS, z, &ood);
    transcript.absorb_fp3_slice(&ood);
    memory[t.rho] = transcript.squeeze_fp3();
    memory[t.linear] = transcript.squeeze_fp3();
    memory[t.z] = z;
    let q = &t.queries[0];
    let x = fp(12345);
    memory[q.x] = Fp3::from_base(x);
    let mut row = Vec::new();
    for (ids, n) in [
        (&q.main, S::Child::MAIN_COLS),
        (&q.fixed, S::Child::PREP_COLS),
    ] {
        for &id in ids {
            memory[id] = transcript.squeeze_fp3();
        }
        row.extend((0..n).map(|i| Fp3::from_base(memory[ids[i / 3]].0[i % 3])));
    }
    for &id in q.aux.iter().chain(&q.quotient) {
        memory[id] = transcript.squeeze_fp3();
        row.push(memory[id]);
    }
    let mut acc = [Fp3::ZERO; 2];
    let mut equal = 0;
    for id in program.order {
        let l = (id - 1) % 2;
        let op = program.lanes[l][(id - 1) / 2];
        if op.op == fp3_alu::Op::Equal {
            equal += 1;
            if equal == 2 {
                assert_eq!(memory[op.b], deep.value::<S::Child>(x, &row));
                return;
            }
        }
        memory[id] = op.execute(memory[op.a], memory[op.b], acc[l]);
        if !op.keep() {
            acc[l] = memory[id];
        }
    }
    panic!("missing FRI selection")
}
#[test]
fn sparse_deep_matches_native() {
    deep::<L1aSpec>();
    deep::<L1bSpec>();
}

#[test]
fn grinding_24_exact_endpoints() {
    crate::tests::endpoints::<L1aSpec>(8);
    crate::tests::endpoints::<L1bSpec>(8);
    let mut flags = [Fp::ZERO; CONTROLS];
    flags[NONCE] = Fp::ONE;
    let mut row = [Fp::ZERO; 240];
    for low in [255, 256] {
        row[170] = fp(low);
        assert_eq!(
            logup::bridge::<L1aSpec, _>(&row, &[Fp::ZERO; 30], &flags)[1][0],
            fp(32 * low)
        );
    }
}

#[test]
fn range13_excludes_8192() {
    // Attempt to match three limbs against the table at row 8192.
    // The full address is 8192, but the committed range entry is zero.
    let air = RecSlhAir::new().unwrap();
    let mut c = [Fp::ZERO; 240];
    c[MAIN_WIDTH..233].copy_from_slice(&air.fixed[8192]);
    c[169] = fp(3);
    for value in [0, 8192] {
        c[170..173].fill(fp(value));
        let mut residual = Fp::ZERO;
        logup::eval::<L1aSpec, _>(
            &Frame {
                x: Fp::ONE,
                current: &c,
                next: &[Fp::ZERO; 30],
                public: &[],
                challenges: [fp(5), fp(7)],
                public_eval: Fp::ZERO,
            },
            &fp3_alu::decode(&c[MAIN_WIDTH..]),
            &mut |r| residual = r,
        );
        assert_eq!(residual == Fp::ZERO, value == 0);
    }
}

#[path = "../../../../vectors/slh/fixture.rs"]
mod fixture;

fn repeated_slh_pairs() -> [SlhSlot; 4] {
    use bridge::erc4337_glaux_slh_v1::{key_id, key_set_hash, op_digest};
    let (pk, _) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let pk = pk.to_bytes();
    let msg = op_digest([0; 32], key_set_hash(&[key_id(&pk)]).unwrap());
    [(pk, msg); 4]
}

fn l1a_fixture() -> SlhL1aProof {
    fixture::read::<RecSlhAir, _>(
        include_bytes!("../../../../vectors/slh/n16.l1a"),
        SLH_L1A_PARAMS,
        &OPENINGS_SLH_L1A,
    )
}

#[test]
fn l1a_n4_roundtrip() {
    use crate::tests::{FAST, check};
    let pairs = repeated_slh_pairs();
    let (pk, msg) = pairs[0];
    let child: SlhProof = fixture::read::<SlhAir, _>(
        include_bytes!("../../../../vectors/slh/n16.l0"),
        SLH_L0_PARAMS,
        &slh_air::OPENINGS_SLH_L0,
    );
    let key = slh_air::slh_l0_key();
    slh_air::verify_slh_l0(&key, &pairs[0].0, &msg, &child).unwrap();
    let mut children = core::array::from_fn(|_| child.clone());
    let air = RecSlhAir::new().unwrap();
    let public = slh_public_inputs(&pairs);
    let mut main = air.witness(&children, &pairs).unwrap();
    assert!(check(&air, &main, &public));
    main[174][SLH_L1A_PERIOD + 2] = Fp::ZERO;
    assert!(!check(&air, &main, &public));
    main[174][SLH_L1A_PERIOD + 2] = Fp::ONE;
    let cache = air.preprocess(FAST).unwrap();
    let fast = stark_core::prove(&air, &cache, &public, main).unwrap();
    stark_core::verify(&air, &cache.key(), &public, &fast).unwrap();
    let a = l1a_fixture();
    verify_slh_l1a(&slh_l1a_key(), &public, &a).unwrap();
    let mut wrong = public.clone();
    wrong[47] += Fp::ONE;
    assert!(verify_slh_l1a(&slh_l1a_key(), &wrong, &a).is_err());
    let mutations: [fn(&mut SlhProof); 6] = [
        |p| p.queries[0].main.row[215] += Fp::ONE,
        |p| p.queries[0].fixed.as_mut().unwrap().row[65] += Fp::ONE,
        |p| p.queries[0].aux.as_mut().unwrap().row[35] += Fp::ONE,
        |p| p.queries[0].fri[3].row[11] += Fp::ONE,
        |p| p.ood[399] += Fp3::ONE,
        |p| p.nonce ^= 1,
    ];
    // One slot suffices for mutations local to a single child.
    let slot = Engine::<1, 56, L1aSpec>::new().unwrap();
    let local = |p: &SlhProof| {
        let words = &public[..12];
        let main = slot.witness_words(core::array::from_ref(p), words).unwrap();
        check(&slot, &main, words)
    };
    assert!(local(&child));
    for change in mutations {
        children[0] = child.clone();
        change(&mut children[0]);
        assert!(slh_air::verify_slh_l0(&key, &pk, &msg, &children[0]).is_err());
        assert!(!local(&children[0]));
    }
    children[0].queries[0].aux = None;
    assert_eq!(air.witness(&children, &pairs), Err(Error::Shape));
}

#[test]
fn l1b_rejects_l1a_proof_and_slot_mutations() {
    use crate::tests::check;
    let pairs = [repeated_slh_pairs(); 4];
    let public = slh_public_inputs(pairs.as_flattened());
    let child = l1a_fixture();
    let short = &child.queries[0].fri[3];
    assert_eq!((short.row.len(), short.path.siblings.len()), (6, 12));
    let mut groups = core::array::from_fn(|_| child.clone());
    let air = RecSlhAggAir::<4>::new().unwrap();
    let mut main = air.witness(&groups, &pairs).unwrap();
    assert!(check(&air, &main, &public));
    main[174][PERIOD + 2] = Fp::ZERO;
    assert!(!check(&air, &main, &public), "slot column");
    drop(main);

    let key = slh_l1a_key();
    let mut reject = |name, change: fn(&mut SlhL1aProof)| {
        groups[0] = child.clone();
        change(&mut groups[0]);
        assert!(
            verify_slh_l1a(&key, &public[..48], &groups[0]).is_err(),
            "{name}"
        );
        let main = air.witness(&groups, &pairs).unwrap();
        assert!(!check(&air, &main, &public), "{name}");
    };
    reject("RANGE13", |p| {
        p.queries[0].fixed.as_mut().unwrap().row[RANGE13] += Fp::ONE;
    });
    reject("auxiliary opening", |p| {
        p.queries[0].aux.as_mut().unwrap().row[20] += Fp::ONE;
    });
    reject("short FRI round", |p| p.queries[0].fri[3].row[5] += Fp::ONE);
    reject("OOD opening", |p| p.ood[276] += Fp3::ONE);
    reject("nonce", |p| p.nonce ^= 1);
}
