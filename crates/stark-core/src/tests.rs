use super::*;
use pq_field::Fp4;
use pq_hash::{K384, Poseidon2K384, Poseidon2W12};

struct Lookup;
impl<E: ExtField> Air<E> for Lookup {
    const DOMAIN: &'static [u8] = b"permutation";
    const MAIN_COLS: usize = 2;
    const PREP_COLS: usize = 0;
    const AUX_COLS: usize = 1;
    const NEXT_COLS: &'static [usize] = &[2];
    const NUM_CONSTRAINTS: usize = 1;
    const PUBLIC_INPUTS_LEN: usize = 0;
    const MAX_DEGREE: usize = 3;
    fn auxiliary(&self, main: &Columns<Fp>, _: &[Fp], [a, b]: [E; 2]) -> Result<Columns<E>> {
        let mut sum = E::ZERO;
        let mut col = vec![];
        for (&x, &y) in main[0].iter().zip(&main[1]) {
            col.push(sum);
            let f = |v| (a + b.scale(v)).inv().ok_or(Error::Witness);
            sum += f(x)? - f(y)?;
        }
        Ok(vec![col])
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        let [a, b] = f.challenges;
        let x = a + b * f.current[0];
        let y = a + b * f.current[1];
        // Cyclic shift enforces a zero total logarithmic derivative.
        emit((f.next[0] - f.current[2]) * x * y - (y - x));
    }
}
#[test]
fn test_logup_two_phase_roundtrip_and_negative_mutation() {
    fn run<H: StarkHasher>(arity: usize, blowup: usize) {
        let p = Params {
            blowup,
            queries: 5,
            grinding: 4,
            arity,
            dedup_queries: true,
            final_len: 2,
        };
        let cache = PreprocessedCommit::<H>::new::<Lookup>(16, p, vec![]).unwrap();
        let col: Vec<_> = (0..16u32).map(Fp::from).collect();
        let mut main = vec![col.clone(), col.into_iter().rev().collect()];
        let make = |m| prove(&Lookup, &cache, &[], m);
        let mut proof = make(main.clone()).unwrap();
        let check = |p: &Proof<H>| verify(&Lookup, &cache.key(), &[], p);
        check(&proof).unwrap();
        proof.queries[0].aux.as_mut().unwrap().row[0] += Fp::ONE;
        assert_eq!(check(&proof), Err(Error::Merkle));
        main[0][0] += Fp::ONE;
        assert!(matches!(make(main), Err(Error::Constraint)));
    }
    run::<K384>(2, 8);
    run::<Poseidon2W12>(4, 16);
    run::<K384>(8, 64);
    run::<K384>(2, 256);
}

struct Periodic;
impl Air for Periodic {
    const DOMAIN: &'static [u8] = b"periodic";
    const MAIN_COLS: usize = 1;
    const PREP_COLS: usize = 1;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = &[1, 0];
    const NUM_CONSTRAINTS: usize = 2;
    const PUBLIC_INPUTS_LEN: usize = 1;
    const MAX_DEGREE: usize = 3;
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        let scale = F::lift(f.public[0]);
        emit(f.current[0] - scale * f.current[1]);
        emit(f.next[1] - scale * f.next[0]);
    }
}
#[test]
fn reuse_periodic_commitment_and_check_shape() {
    let params = Params {
        blowup: 8,
        queries: 4,
        grinding: 0,
        arity: 4,
        dedup_queries: true,
        final_len: 1,
    };
    let values = [Fp::ONE, Fp::from(2), Fp::from(3), Fp::from(4)];
    let cache =
        PreprocessedCommit::<K384>::new::<Periodic>(32, params, vec![values.to_vec()]).unwrap();
    let key = cache.key();
    for x in [Fp::from(5), Fp::from(7)] {
        let col = values.map(|v| v * x).repeat(8);
        let mut proof = prove(&Periodic, &cache, &[x], vec![col]).unwrap();
        let check = |p: &Proof<K384>| verify(&Periodic, &key, &[x], p);
        check(&proof).unwrap();
        let mut other = key;
        other.root = Some([0; 48]);
        assert!(verify(&Periodic, &other, &[x], &proof).is_err());
        proof.queries[0].fixed = None;
        assert_eq!(check(&proof), Err(Error::Shape));
        proof.ood.pop();
        assert_eq!(check(&proof), Err(Error::Shape));
    }
}

#[test]
fn reject_invalid_parameters() {
    let p = Params {
        blowup: 8,
        queries: 3,
        grinding: 0,
        arity: 2,
        dedup_queries: true,
        final_len: 1,
    };
    for bad in [
        Params { queries: 0, ..p },
        Params { arity: 3, ..p },
        Params { blowup: 1, ..p },
        Params { final_len: 0, ..p },
        Params { grinding: 33, ..p },
    ] {
        assert_eq!(bad.check::<Lookup, Fp3>(16), Err(Error::Parameters));
    }
}

#[test]
fn independent_draws_and_deduplication() {
    let mut key = Key::<K384> {
        n: 16,
        period: 16,
        params: Params {
            blowup: 8,
            queries: 128,
            dedup_queries: false,
            grinding: 0,
            arity: 8,
            final_len: 2,
        },
        root: None,
    };
    let mut transcript = <K384 as StarkHasher>::Transcript::init(b"sampling");
    let witness = transcript.grind(0);
    let mut direct = transcript.clone();
    direct.absorb_bytes(&witness.to_be_bytes());
    let expected: Vec<_> = (0..128).map(|_| direct.squeeze_bits(7) as usize).collect();
    let raw = key.draws(&mut transcript, witness).unwrap();
    assert_eq!(raw, expected);
    assert_eq!(transcript.state(), direct.state());
    assert!(raw.iter().enumerate().any(|(i, x)| raw[..i].contains(x)));
    key.params.dedup_queries = true;
    let mut transcript = <K384 as StarkHasher>::Transcript::init(b"sampling");
    let witness = transcript.grind(0);
    let mut unique = key.draws(&mut transcript, witness).unwrap();
    unique.sort_unstable();
    assert_eq!(unique, (0..128).collect::<Vec<_>>());
}
#[test]
fn multiproof_roundtrip() {
    let p = Params {
        blowup: 8,
        queries: 37,
        grinding: 0,
        arity: 8,
        final_len: 1,
        dedup_queries: true,
    };
    let cache =
        PreprocessedCommit::<K384>::new::<Periodic>(32, p, vec![(1..=4).map(Fp::from).collect()])
            .unwrap();
    let key = cache.key();
    let mut proof = prove(
        &Periodic,
        &cache,
        &[W],
        vec![
            (1..=4)
                .map(|i| W * Fp::from(i))
                .collect::<Vec<_>>()
                .repeat(8),
        ],
    )
    .unwrap();
    let wire = proof.to_multiproof_bytes(&Periodic, &key, &[W]).unwrap();
    // Digest of the cubic wire captured before parameterizing the prover.
    assert_eq!(
        pq_hash::keccak256(&wire),
        [
            145, 115, 126, 66, 228, 193, 193, 95, 201, 183, 125, 102, 162, 96, 92, 177, 243, 7, 27,
            40, 61, 196, 113, 112, 244, 107, 77, 28, 97, 85, 134, 120
        ]
    );
    let read = |b: &[u8]| Proof::from_multiproof_bytes(&Periodic, &key, &[W], b);
    let decoded = read(&wire).unwrap();
    assert_eq!(decoded.to_bytes(), proof.to_bytes());
    verify(&Periodic, &key, &[W], &decoded).unwrap();
    assert!(wire.len() < proof.to_bytes().len());
    for n in [0, 48, 96, wire.len() - 1] {
        assert!(read(&wire[..n]).is_err());
    }
    let mut bad = wire.clone();
    bad.push(0);
    assert!(read(&bad).is_err());
    for i in [0, 48, 96, wire.len() - 1] {
        let mut bad = wire.clone();
        bad[i] ^= 1;
        assert!(read(&bad).is_err());
    }
    for i in [
        96,
        96 + ood_len::<Periodic>() * 24 + 96,
        96 + ood_len::<Periodic>() * 24 + 96 + 32,
    ] {
        let mut bad = wire.clone();
        bad[i..i + 8].copy_from_slice(&pq_field::P.to_be_bytes());
        assert!(read(&bad).is_err());
    }
    proof.queries.swap(0, 1);
    assert!(proof.to_multiproof_bytes(&Periodic, &key, &[W]).is_err());
}

#[test]
fn parallel_query_openings_match_sequential() {
    fn run<H: StarkHasher>() {
        let (n, b) = (64usize, 8usize);
        let cols: Columns<Fp> = (1..=5u32)
            .map(|c| (0..n as u32).map(|i| -Fp::from(i * i + c)).collect())
            .collect();
        let tree = fft::commit::<H, _>(&cols, n, b, W);
        // More queries than threads, unsorted and with repeats.
        let ids: Vec<usize> = (0..41)
            .map(|i| (i * 211 + 7) % (n * b))
            .chain([7, 0, n * b - 1, 7])
            .collect();
        let open = |&i: &usize| {
            let o = fft::open(&tree, &cols, i, b, W);
            (o.row, o.path.siblings)
        };
        let expected: Vec<_> = ids.iter().map(open).collect();
        for count in [0, 1, 3, 4, ids.len()] {
            assert_eq!(fft::map(&ids[..count], open), expected[..count]);
        }
        #[cfg(feature = "std")]
        for workers in [1, 2, 3, 7, 16, 64] {
            let mut out = vec![None; ids.len()];
            fft::chunks_on(&mut out, workers, |start, part| {
                for (v, i) in part.iter_mut().zip(&ids[start..]) {
                    *v = Some(open(i));
                }
            });
            assert!(out.iter().flatten().eq(&expected), "workers={workers}");
        }
        for (i, (row, siblings)) in ids.iter().zip(expected) {
            let path = GenericMerkleProof::<H> { siblings };
            assert!(path.verify(tree.root(), n * b, position(*i, n, b), &row));
        }
    }
    run::<K384>();
    run::<Poseidon2W12>();
}

#[test]
fn quartic_two_phase_and_fourth_limb_mutations() {
    fn run<H: StarkHasher>()
    where
        H::Transcript: ExtTranscript<Fp4>,
    {
        let p = Params {
            blowup: 8,
            queries: 5,
            grinding: 2,
            arity: 4,
            dedup_queries: true,
            final_len: 1,
        };
        let cache = PreprocessedCommit::<H>::new_ext::<Lookup, Fp4>(16, p, vec![]).unwrap();
        let col: Vec<_> = (0..16u32).map(Fp::from).collect();
        let main = vec![col.clone(), col.into_iter().rev().collect()];
        let proof: Proof<H, Fp4> = prove_ext(&Lookup, &cache, &[], main).unwrap();
        let check = |proof| verify_ext(&Lookup, &cache.key(), &[], proof);
        check(&proof).unwrap();
        assert_eq!(proof.queries[0].aux.as_ref().unwrap().row.len(), 4);
        assert_eq!(proof.queries[0].quotient.row.len(), 8);
        let mut bad = proof.clone();
        bad.ood[3].0[3] += Fp::ONE;
        assert_eq!(check(&bad), Err(Error::Constraint));
        let mut bad = proof.clone();
        bad.queries[0].fri[0].row[3] += Fp::ONE;
        assert_eq!(check(&bad), Err(Error::Merkle));
        let mut bad = proof.clone();
        bad.final_poly[0].0[3] += Fp::ONE;
        assert!(check(&bad).is_err());
    }
    run::<K384>();
    run::<Poseidon2W12>();
    run::<Poseidon2K384>();
}

#[test]
fn quartic_wire_and_deep_replay() {
    let p = Params {
        blowup: 8,
        queries: 7,
        grinding: 0,
        arity: 8,
        dedup_queries: true,
        final_len: 1,
    };
    let cache = PreprocessedCommit::<K384>::new_ext::<Lookup, Fp4>(16, p, vec![]).unwrap();
    let key = cache.key();
    let col: Vec<_> = (0..16u32).map(Fp::from).collect();
    let proof: Proof<K384, Fp4> = prove_ext(
        &Lookup,
        &cache,
        &[],
        vec![col.clone(), col.into_iter().rev().collect()],
    )
    .unwrap();
    let wire = proof.to_multiproof_bytes(&Lookup, &key, &[]).unwrap();
    let read = |b: &[u8]| Proof::<K384, Fp4>::from_multiproof_bytes(&Lookup, &key, &[], b);
    let restored = read(&wire).unwrap();
    verify_ext(&Lookup, &key, &[], &restored).unwrap();
    assert_eq!(restored.to_bytes(), proof.to_bytes());
    assert_eq!(&wire[144..176], &proof.ood[0].to_be_bytes());
    let mut bad = wire;
    bad[168..176].copy_from_slice(&pq_field::P.to_be_bytes());
    assert!(read(&bad).is_err());

    let (mut t, c) = key.start::<Lookup, Fp4>(&Lookup, &[], proof.main).unwrap();
    t.absorb_digest(proof.aux.unwrap());
    let alpha = t.squeeze_fp4();
    t.absorb_digest(proof.quotient);
    let z = t.squeeze_fp4();
    assert_ne!(z.0[3], Fp::ZERO);
    let check = |x| check_identity(&Lookup, 16, &[], c, alpha, x, &proof.ood);
    check(z).unwrap();
    assert_eq!(check(Fp4([W, W, W, Fp::ZERO])), Err(Error::Shape));
    let deep = Deep::new::<Lookup>(&mut t, 16, z, &proof.ood);
    for &d in &proof.fri {
        t.absorb_digest(d);
        t.squeeze_fp4();
    }
    t.absorb_fp4_slice(&proof.final_poly);
    let i = key.draws(&mut t, proof.nonce).unwrap()[0];
    let q = &proof.queries[0];
    let mut row: Vec<_> = q.main.row.iter().copied().map(Fp4::from_base).collect();
    for o in [q.aux.as_ref().unwrap(), &q.quotient] {
        row.extend(o.row.as_chunks::<4>().0.iter().copied().map(Fp4));
    }
    let x = W * root(128).pow(i as u64);
    let expected = Fp4(q.fri[0].row.as_chunks::<4>().0[i / 16]);
    assert_eq!(deep.value::<Lookup>(x, &row), expected);
    row[2].0[3] += Fp::ONE;
    assert_ne!(deep.value::<Lookup>(x, &row), expected);
}

#[test]
fn quartic_ood_redraws_whole_challenge() {
    struct Draws(usize);
    impl Transcript for Draws {
        type Digest = ();
        fn init(_: &[u8]) -> Self {
            Self(0)
        }
        fn absorb_digest(&mut self, _: ()) {
            assert_eq!(self.0, 0);
        }
        fn absorb_bytes(&mut self, _: &[u8]) {
            unreachable!()
        }
        fn squeeze_fp(&mut self) -> Fp {
            unreachable!()
        }
        fn squeeze_bits(&mut self, _: u8) -> u32 {
            unreachable!()
        }
        fn valid_nonce(&self, _: u64, _: u8) -> bool {
            unreachable!()
        }
    }
    impl extension::sealed::SealedTranscript<Fp4> for Draws {}
    impl ExtTranscript<Fp4> for Draws {
        fn squeeze_ext(&mut self) -> Fp4 {
            self.0 += 1;
            match self.0 {
                1 => Fp4([W, W, W, Fp::ZERO]),
                2 => Fp4([Fp::ZERO, Fp::ZERO, Fp::ZERO, W]),
                _ => panic!("unexpected retry"),
            }
        }
        fn absorb_ext_slice(&mut self, _: &[Fp4]) {
            unreachable!()
        }
    }
    let mut draws = Draws::init(b"test");
    assert_eq!(
        ood_point::<Fp4, _>(&mut draws, ()),
        Fp4([Fp::ZERO, Fp::ZERO, Fp::ZERO, W])
    );
    assert_eq!(draws.0, 2);
}

#[test]
fn quartic_prefix_and_l2_blowup_are_field_specific() {
    let mut p = Params {
        blowup: 16,
        queries: 26,
        grinding: 32,
        arity: 8,
        dedup_queries: true,
        final_len: 64,
    };
    let key = PreprocessedCommit::<K384>::new::<Lookup>(32768, p, vec![])
        .unwrap()
        .key();
    assert_ne!(
        key.prefix::<Lookup>().unwrap().state(),
        key.prefix_ext::<Lookup, Fp4>().unwrap().state()
    );
    p.blowup = 2048;
    assert_eq!(p.check::<Lookup, Fp3>(32768), Err(Error::Parameters));
    p.check::<Lookup, Fp4>(32768).unwrap();
    assert_eq!(p.check::<Lookup, Fp4>(1 << 21), Err(Error::Parameters));
}
