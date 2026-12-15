use super::*;
use pq_hash::{K384, Poseidon2W12};

struct Lookup;
impl Air for Lookup {
    const DOMAIN: &'static [u8] = b"permutation";
    const MAIN_COLS: usize = 2;
    const PREP_COLS: usize = 0;
    const AUX_COLS: usize = 1;
    const NEXT_COLS: &'static [usize] = &[2];
    const NUM_CONSTRAINTS: usize = 1;
    const PUBLIC_INPUTS_LEN: usize = 0;
    const MAX_DEGREE: usize = 3;
    fn auxiliary(&self, main: &Columns<Fp>, _: &[Fp], [a, b]: [Fp3; 2]) -> Result<Columns<Fp3>> {
        let mut sum = Fp3::ZERO;
        let mut col = vec![];
        for (&x, &y) in main[0].iter().zip(&main[1]) {
            col.push(sum);
            let f = |v| (a + b.mul_base(v)).inv().ok_or(Error::Witness);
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
        assert_eq!(bad.check::<Lookup>(16), Err(Error::Parameters));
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
    let wire = proof.to_multiproof_bytes::<Periodic>(&key, &[W]).unwrap();
    let read = |b: &[u8]| Proof::from_multiproof_bytes::<Periodic>(&key, &[W], b);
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
    assert!(proof.to_multiproof_bytes::<Periodic>(&key, &[W]).is_err());
}
