#![forbid(unsafe_code)]
use pq_field::{Fp, Fp3, W};
use quorum_zk::{Degree, Error, Layer, ProofRng};
use stark_core::{Fft, root};

fn cubic(i: usize) -> Fp3 {
    let x = Fp::from(i as u32 + 1);
    Fp3([x, x.square(), x * W])
}

fn eval(coeffs: &[Fp3], x: Fp3) -> Fp3 {
    coeffs.iter().rev().fold(Fp3::ZERO, |acc, &c| acc * x + c)
}

fn coset(coeffs: &[Fp3], size: usize) -> Vec<Fp3> {
    let mut v = vec![Fp3::ZERO; size];
    let mut x = Fp::ONE;
    for (v, &c) in v.iter_mut().zip(coeffs) {
        *v = c.mul_base(x);
        x *= W;
    }
    Fft::new(size, false).apply(&mut v);
    v
}

#[test]
fn main_and_auxiliary_on_every_subgroup_and_coset_point() {
    let d = Degree::new(512, 17, 56).unwrap();
    let n = d.n();
    let mut rng = ProofRng::from_seed(Layer::L0, 0, [7; 32]);
    let aux: Vec<_> = (0..n).map(cubic).collect();
    let main: Vec<_> = aux.iter().map(|x| x.0[1]).collect();
    let t = d.blind_main(&main, 0, &mut rng).unwrap();
    let a = d.blind_auxiliary(&aux, 0, &mut rng).unwrap();
    assert!(d.blind_main(&t, 0, &mut rng).is_err());
    assert!(d.blind_auxiliary(&a, 0, &mut rng).is_err());
    let lift = |v: Vec<Fp>| v.into_iter().map(Fp3::from_base).collect::<Vec<_>>();
    for (plain, masked) in [(lift(main), lift(t)), (aux, a)] {
        assert_eq!(masked.len(), d.k());
        let mut x = Fp3::ONE;
        for _ in 0..n {
            assert_eq!(eval(&plain, x), eval(&masked, x));
            x = x.mul_base(root(n));
        }
        let size = 16 * n;
        let randomizer = coset(&masked[n..], size);
        let before = coset(&plain, size);
        let after = coset(&masked, size);
        let mut x = W;
        for i in 0..size {
            let vanishing = x.pow(n as u64) - Fp::ONE;
            assert_ne!(vanishing, Fp::ZERO);
            assert_eq!(after[i] - before[i], randomizer[i].mul_base(vanishing));
            // For this deterministic fixture R has no root on the coset.
            assert_ne!(before[i], after[i]);
            x *= root(size);
        }
    }
}

#[test]
fn full_l2_trace_and_quotient_coset() {
    let d = Layer::L2.degree();
    let mut rng = ProofRng::from_seed(Layer::L2, 0, [27; 32]);
    let mut plain: Vec<_> = (0..d.n()).map(|i| Fp::from(i as u32).square()).collect();
    let mut masked = d.blind_main(&plain, 0, &mut rng).unwrap();
    // H consists of every sixteenth point of the unshifted FFT.
    let size = 16 * d.n();
    let fft = Fft::new(size, false);
    plain.resize(size, Fp::ZERO);
    masked.resize(size, Fp::ZERO);
    let mut delta: Vec<_> = masked.iter().zip(&plain).map(|(&a, &b)| a - b).collect();
    fft.apply(&mut delta);
    assert!(delta.iter().step_by(16).all(|&x| x == Fp::ZERO));
    let mut power = Fp::ONE;
    for (a, b) in plain.iter_mut().zip(&mut masked) {
        *a *= power;
        *b *= power;
        power *= W;
    }
    fft.apply(&mut plain);
    fft.apply(&mut masked);
    assert!(plain.iter().zip(masked).all(|(&a, b)| a != b));
}

#[test]
fn trace_streams_separate_columns_and_attempts() {
    let d = Layer::L1a.degree();
    let mut rng = ProofRng::from_seed(Layer::L1a, 1, [3; 32]);
    let mut replay = ProofRng::from_seed(Layer::L1a, 1, [3; 32]);
    let a = d.blind_main(&[], 0, &mut rng).unwrap();
    assert_ne!(a, d.blind_main(&[], 1, &mut replay).unwrap());
    assert_ne!(a, d.blind_main(&[], 0, &mut rng).unwrap());
}

#[test]
fn exact_division_uses_all_sixteen_cosets() {
    let d = Degree::new(256, 2, 30).unwrap();
    let n = d.n();
    let q: Vec<_> = (0..d.quotient_bound()).map(cubic).collect();
    let mut c = vec![Fp3::ZERO; 16 * n];
    for (i, &v) in q.iter().enumerate() {
        c[i] -= v;
        c[i + n] += v;
    }
    assert_ne!(c[8 * d.k() - 1], Fp3::ZERO);
    assert_eq!(d.quotient(coset(&c, 16 * n)), Ok(q));
    assert_eq!(d.quotient(coset(&c, 8 * n)), Err(Error::Shape));
    c[0] += Fp3::ONE;
    assert_eq!(d.quotient(coset(&c, 16 * n)), Err(Error::Remainder));
    c[0] -= Fp3::ONE;
    c[8 * d.k()] = Fp3::ONE;
    assert_eq!(d.quotient(coset(&c, 16 * n)), Err(Error::Degree));
}

#[test]
fn telescoping_holds_coefficientwise_on_h_and_at_cubic_points() {
    let d = Degree::new(256, 3, 28).unwrap();
    let n = d.n();
    let mut q: Vec<_> = (0..d.quotient_bound()).map(cubic).collect();
    let mut rng = ProofRng::from_seed(Layer::L0, 0, [5; 32]);
    let masked = d.mask_quotient(&q, &mut rng).unwrap();
    let mut sum = vec![Fp3::ZERO; 8 * n + d.r()];
    for (i, u) in masked.chunks().iter().enumerate() {
        assert_eq!(u.len(), d.k());
        for (out, &v) in sum[i * n..].iter_mut().zip(u) {
            *out += v;
        }
        if i < 7 {
            assert!(u[n..].iter().any(|&v| v != Fp3::ZERO));
        } else {
            assert!(u[n..].iter().all(|&v| v == Fp3::ZERO));
        }
    }
    assert_eq!(sum[..q.len()], q);
    assert!(sum[q.len()..].iter().all(|&v| v == Fp3::ZERO));
    let mut x = Fp3::ONE;
    for _ in 0..n {
        assert_eq!(d.recombine(x, &masked.values(x)), eval(&q, x));
        x = x.mul_base(root(n));
    }
    for z in (0..32)
        .map(cubic)
        .chain([Fp3([Fp::ZERO, Fp::ONE, Fp::ZERO])])
    {
        let mut u = masked.values(z);
        let expected = eval(&q, z);
        assert_eq!(d.recombine(z, &u), expected);
        let c = (z.pow(n as u64) - Fp3::ONE) * expected;
        assert_eq!(d.check_identity(z, c, &u), Ok(()));
        u[7] += Fp3::ONE;
        assert_eq!(d.check_identity(z, c, &u), Err(Error::Identity));
    }
    assert_eq!(
        d.check_identity(Fp3::ONE, Fp3::ZERO, &masked.values(Fp3::ONE)),
        Err(Error::Identity)
    );
    q.push(Fp3::ONE);
    assert!(matches!(d.mask_quotient(&q, &mut rng), Err(Error::Degree)));
}
