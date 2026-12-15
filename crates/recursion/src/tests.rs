use super::*;
extern crate std;
const WIDTH: usize = AUX_START + RecAir::<1>::AUX_COLS;

// Upper bound in units of one trace column. Fixed columns and x count
// as variables, while challenges and public inputs are constants.
#[derive(Clone, Copy, Default)]
pub(crate) struct Degree(pub(crate) usize);
impl Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}
impl core::ops::Add for Degree {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}
impl core::ops::Sub for Degree {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}
impl core::ops::Mul for Degree {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }
}

#[test]
fn layout_and_degrees() {
    type A = RecAir<1>;
    assert_eq!(A::PREP_COLS, 55);
    assert_eq!(WIDTH, 239);
    assert_eq!(stark_core::ood_len::<A>(), 276);
    let mut degrees = Vec::new();
    let air = A::new().unwrap();
    assert_eq!(A::NEXT_COLS.len(), 30);
    assert_eq!(A::PUBLIC_INPUTS_LEN, 48);
    assert_eq!(AUX_START, 232);
    assert!(!air.steps[PERIOD - 1].has(PUBLIC));
    assert_eq!(air.fixed[PERIOD - 1][CONTROL + PUBLIC], Fp::ZERO);
    assert_eq!(air.steps.iter().filter(|s| s.has(PUBLIC)).count(), 8);
    // Check both lanes, including literal padding, against the compiled program.
    for (r, fixed) in air.fixed.iter().enumerate() {
        for (flags, lane) in fp3_alu::decode(fixed).iter().zip(&air.program.lanes) {
            let op = lane.get(r).copied().unwrap_or_default().op as usize;
            assert_eq!(*flags, core::array::from_fn(|i| fp((op == i) as u64)));
        }
    }
    air.eval_constraints(
        Frame {
            x: Degree(1),
            current: &[Degree(1); WIDTH],
            next: &[Degree(1); A::NEXT_COLS.len()],
            public: &[Fp::ZERO; A::PUBLIC_INPUTS_LEN],
            public_eval: Degree(0),
            challenges: [Degree(0); 2],
        },
        |d| degrees.push(d.0),
    );
    assert_eq!(degrees.len(), A::NUM_CONSTRAINTS);
    assert_eq!(degrees.into_iter().max(), Some(A::MAX_DEGREE));
    assert_eq!(A::MAX_DEGREE, 8);
}

#[test]
fn pinned_key() {
    let start = std::time::Instant::now();
    let key = L1Key {
        n: PERIOD,
        period: PERIOD,
        params: L1_PARAMS,
        root: Some(L1_ROOT_M1.map(fp)),
    };
    check_key::<1>(&key).unwrap();
    assert_eq!(check_key::<2>(&key), Err(Error::Parameters));
    let mut bad = key;
    bad.params.queries -= 1;
    assert_eq!(check_key::<1>(&bad), Err(Error::Parameters));
    let mut bad = key;
    bad.root.as_mut().unwrap()[0] += Fp::ONE;
    assert_eq!(check_key::<1>(&bad), Err(Error::Parameters));
    std::println!("pin checks took {:?}", start.elapsed());
}

#[test]
#[ignore = "production L1 parameters including grinding"]
fn production_roundtrip() {
    let (mut child, pairs) = fixture();
    let cache = preprocess_l1::<1>().unwrap();
    let key = cache.key();
    check_key::<1>(&key).unwrap();
    let public = public_inputs(&[pairs]);
    let proof = prove_l1(core::array::from_ref(&child), &[pairs], &cache).unwrap();
    assert_eq!(proof.ood.len(), 276);
    verify_l1::<1>(&key, &public, &proof).unwrap();

    let mut bad = key;
    bad.root.as_mut().unwrap()[0] += Fp::ONE;
    assert_eq!(
        verify_l1::<1>(&bad, &public, &proof),
        Err(Error::Parameters)
    );
    let mut bad = key;
    bad.params.queries -= 1;
    assert_eq!(
        verify_l1::<1>(&bad, &public, &proof),
        Err(Error::Parameters)
    );
    assert_eq!(
        verify_l1::<1>(&key, &public[..47], &proof),
        Err(Error::Shape)
    );
    assert_eq!(
        verify_l1::<2>(&key, &public, &proof),
        Err(Error::Parameters)
    );
    let mut wrong_batch = public;
    wrong_batch[0] += Fp::ONE;
    assert_eq!(
        verify_l1::<1>(&key, &wrong_batch, &proof),
        Err(Error::Constraint)
    );

    child.queries[0].main.row[0] += Fp::ONE;
    assert!(matches!(
        prove_l1(&[child], &[pairs], &cache),
        Err(Error::Merkle)
    ));
}

fn fixture() -> (SigProof, [PublicSlot; 4]) {
    static FIXTURE: std::sync::OnceLock<(SigProof, [PublicSlot; 4])> = std::sync::OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let kp = pq_sig::keygen_from_seed([66; 32]);
            let pairs = core::array::from_fn(|i| (kp.public_key, [0xaa + i as u8; 32]));
            let signatures = pairs.map(|(_, m)| kp.sign(&m));
            let cache = stark_core::sig::preprocess::<4>().unwrap();
            let p = stark_core::sig::prove_sig(&cache, &pairs, &signatures).unwrap();
            stark_core::sig::verify_sig(&sig_key(), &pairs, &p).unwrap();
            (p, pairs)
        })
        .clone()
}
pub(crate) fn check<const M: usize, const D: usize, S: Spec>(
    air: &Engine<M, D, S>,
    cols: &Columns<Fp>,
    public: &[Fp],
) -> bool {
    let challenges = challenges();
    let aux = air.auxiliary(cols, public, challenges).unwrap();
    let n = S::PERIOD * M;
    let g = root(n);
    let mut x = Fp::ONE;
    let mut bad = 0;
    let mut storage = [Fp3::ZERO; WIDTH + 1];
    let current = &mut storage[..S::AUX_START + 7];
    let public_eval = air.public_eval(public, challenges);
    for r in 0..n {
        for (i, v) in current.iter_mut().enumerate() {
            *v = match i {
                0..MAIN_WIDTH => Fp3::from_base(cols[i][r]),
                _ if i < S::AUX_START => Fp3::from_base(air.fixed[r % S::PERIOD][i - MAIN_WIDTH]),
                _ => aux[i - S::AUX_START][r],
            };
        }
        let next: [Fp3; 30] = core::array::from_fn(|j| {
            let i = Engine::<M, D, S>::NEXT_COLS[j];
            let k = (r + 1) % n;
            if i < MAIN_WIDTH {
                Fp3::from_base(cols[i][k])
            } else {
                aux[i - S::AUX_START][k]
            }
        });
        let mut j = 0;
        air.eval_constraints(
            Frame {
                x: Fp3::from_base(x),
                current,
                next: &next,
                public,
                public_eval,
                challenges,
            },
            |v| {
                if v != Fp3::ZERO {
                    if bad < 12 {
                        std::println!("row {r} residual {j} {v:?}");
                    }
                    bad += 1;
                }
                j += 1;
            },
        );
        assert_eq!(j, 247);
        x *= g;
    }
    bad == 0
}
pub(crate) const FAST: Params = Params {
    blowup: 8,
    queries: 4,
    grinding: 0,
    ..L1_PARAMS
};
fn e2e<const M: usize>(p: &SigProof, pairs: [PublicSlot; 4]) {
    let air = RecAir::<M>::new().unwrap();
    let pairs = [pairs; M];
    let public = public_inputs(&pairs);
    let main = air
        .witness(&core::array::from_fn(|_| p.clone()), &pairs)
        .unwrap();
    assert!(check(&air, &main, &public));
    let cache = air.preprocess(FAST).unwrap();
    let proof = stark_core::prove(&air, &cache, &public, main).unwrap();
    stark_core::verify(&air, &cache.key(), &public, &proof).unwrap();
}
#[test]
fn roundtrip() {
    let (p, pairs) = fixture();
    let words: Vec<_> = pairs.iter().flat_map(air::public_words).collect();
    assert_eq!(public_inputs(&[pairs]), words);
    let air = RecAir::<1>::new().unwrap();
    isolated(
        &air,
        &air.witness(core::array::from_ref(&p), &[pairs]).unwrap(),
        &public_inputs(&[pairs]),
    );
    e2e::<1>(&p, pairs);
    e2e::<2>(&p, pairs);
}

#[test]
fn budgets() {
    assert!((union_bits::<4>() - 101.747278).abs() < 0.000001);
    assert!((union_bits::<16>() - 101.394218).abs() < 0.000001);
    assert!((union_bits::<32>() - 101.027347).abs() < 0.000001);
}

fn assert_only_residual(
    air: &RecAir<1>,
    cols: &Columns<Fp>,
    aux: &Columns<Fp3>,
    public: &[Fp],
    row: usize,
    expected: usize,
    change: impl FnOnce(&mut [Fp3], &mut [Fp3]),
) {
    let mut c = [Fp3::ZERO; WIDTH];
    for (x, col) in c.iter_mut().zip(cols) {
        *x = Fp3::from_base(col[row]);
    }
    for (x, &v) in c[MAIN_WIDTH..].iter_mut().zip(&air.fixed[row]) {
        *x = Fp3::from_base(v);
    }
    for (x, col) in c[AUX_START..].iter_mut().zip(aux) {
        *x = col[row];
    }
    let mut next: [Fp3; 30] = core::array::from_fn(|j| {
        let i = RecAir::<1>::NEXT_COLS[j];
        let r = (row + 1) % PERIOD;
        if i < MAIN_WIDTH {
            Fp3::from_base(cols[i][r])
        } else {
            aux[i - AUX_START][r]
        }
    });
    change(&mut c, &mut next);
    let mut residuals = Vec::new();
    air.eval_constraints(
        Frame {
            x: Fp3::from_base(root(PERIOD).pow(row as u64)),
            current: &c,
            next: &next,
            public,
            public_eval: air.public_eval(public, challenges()),
            challenges: challenges(),
        },
        |v| residuals.push(v),
    );
    let actual: Vec<_> = residuals
        .iter()
        .enumerate()
        .filter_map(|(i, &v)| (v != Fp3::ZERO).then_some(i))
        .collect();
    assert_eq!(actual, [expected], "row {row}");
}

fn challenges() -> [Fp3; 2] {
    [Fp3([fp(23), fp(7), fp(19)]), Fp3([fp(43), fp(4), fp(11)])]
}
fn isolated(air: &RecAir<1>, cols: &Columns<Fp>, public: &[Fp]) {
    let aux = air.auxiliary(cols, public, challenges()).unwrap();
    let test = |row, expected, change: fn(&mut [Fp3], &mut [Fp3])| {
        assert_only_residual(air, cols, &aux, public, row, expected, change)
    };
    // Re-run the remaining rounds after perturbing one partial S-box.
    test(8100, 48, |c, _| {
        p2w12_chip::run(c[..12].try_into().unwrap(), |i, v| {
            c[i] = if i == 60 { v + Fp3::ONE } else { v };
            c[i]
        });
    });
    let path = air
        .steps
        .iter()
        .position(|s| s.has(DM) && s.has(LO))
        .unwrap();
    // Davies-Meyer route, index update, and domain point update.
    test(path, 132, |_, n| n[0] += Fp3::ONE);
    test(path, 216, |_, n| n[12] += Fp3::ONE);
    test(path, 219, |_, n| n[13] += Fp3::ONE);
    test(8100, 214, |c, _| c[136] = Fp3::from_base(fp(2)));
    test(8100, 229, |c, _| c[MAIN_WIDTH + LITERAL] += Fp3::ONE);
    let z = air.steps.iter().position(|s| s.has(Z)).unwrap();
    test(z, 220, |c, _| c[173] = Fp3::ZERO);
    test(176, 228, |c, _| c[173] += Fp3::ONE);
    test(178, 228, |c, _| c[173] += Fp3::ONE);
    // Make each boundary predicate spuriously true on a non-boundary
    // frame. Supply the corresponding boundary data to isolate IsZero.
    test(1, 118, |c, _| c[175] = Fp3::ZERO);
    assert_only_residual(air, cols, &aux, public, 8190, 119, |c, n| {
        for (x, col) in c[..130].iter_mut().zip(cols) {
            *x = Fp3::from_base(col[8191]);
        }
        c[176] = Fp3::ZERO;
        n[26] = -Fp3::ONE;
        n[29] = Fp3::ZERO;
    });
    test(0, 212, |c, n| {
        c[AUX_START + 6] += Fp3::ONE;
        n[29] += Fp3::ONE;
    });
    test(2, 213, |_, n| n[29] += Fp3::ONE);
    test(8191, 213, |_, n| n[29] += Fp3::ONE);
    test(8191, 245, |_, n| n[27] += Fp3::ONE);
    test(8191, 246, |_, n| n[28] += Fp3::ONE);
}

#[test]
#[ignore = "recommit each invalid trace including quotient, DEEP and FRI"]
fn recommitted_mutations() {
    let (p, pairs) = fixture();
    let air = RecAir::<1>::new().unwrap();
    let cache = air.preprocess(FAST).unwrap();
    let public = public_inputs(&[pairs]);
    let witness = |p, pairs| air.witness(&[p], &[pairs]).unwrap();
    let main = witness(p.clone(), pairs);
    let reject = |cols: Columns<Fp>, inputs: &[Fp]| {
        assert!(!check(&air, &cols, inputs));
        let proof = stark_core::commit_invalid_trace(&air, &cache, inputs, cols).unwrap();
        assert_eq!(
            stark_core::verify(&air, &cache.key(), inputs, &proof),
            Err(Error::Constraint)
        );
    };
    for change in [
        (|p: &mut SigProof| p.queries[0].main.path.siblings[0][0] += Fp::ONE) as fn(&mut SigProof),
        |p| p.queries[0].fri[2].row[7] += Fp::ONE,
        // Rotate by one cubic word, moving every FRI value to a wrong position.
        |p| p.queries[0].fri[0].row.rotate_left(3),
        |p| p.queries[0].fixed.as_mut().unwrap().path.siblings[0][0] += Fp::ONE,
        |p| p.ood[0] += Fp3::ONE,
        |p| p.nonce ^= 1,
    ] {
        let mut bad = p.clone();
        change(&mut bad);
        reject(witness(bad, pairs), &public);
    }
    let row = |flag| air.steps.iter().position(|s| s.has(flag)).unwrap();
    let mut bad = main.clone();
    bad[120][row(Z)] = Fp::ZERO;
    reject(bad, &public);

    // Keep the scaled copy consistent. The raw limb fits in 13 bits,
    // but 64 * 128 is outside the range table.
    let high = row(HIGH);
    let copy = air
        .steps
        .iter()
        .position(|s| s.has(SHORT) && s.links[1] == port(PERIOD, high, 1))
        .unwrap();
    let mut bad = main.clone();
    for (r, value) in [(high, 64), (copy, PERIOD)] {
        let old = bad[172][r].as_u64() as usize;
        bad[169][old] -= Fp::ONE;
        bad[172][r] = fp(value as u64);
    }
    bad[169][64] += Fp::ONE;
    bad[137][high + 1] = bad[170][high] + fp(8192) * bad[171][high] + fp(1 << 32);
    reject(bad, &public);
    let mut other = pairs;
    other[0].1[0] ^= 1;
    reject(witness(p.clone(), other), &public);
    // Inject the exact forbidden outputs at the permutation boundary.
    // Also set their decompositions to the matching maximal high half.
    for (r, output, limit) in [
        (176, 174, (pq_field::P - 1) >> 23),
        (178, 178, pq_field::P - 1),
    ] {
        let mut cols = main.clone();
        cols[118][output] = fp(limit);
        cols[137][r] = Fp::ZERO;
        cols[138][r] = Fp::ZERO;
        for (i, v) in [8191, 8191, 63].into_iter().enumerate() {
            cols[170 + i][r] = fp(v);
        }
        reject(cols, &public);
    }
    for i in [0, 6] {
        let mut input = public.clone();
        input[i] += Fp::ONE;
        reject(main.clone(), &input);
    }
    let mut bad = main.clone();
    bad[169][0] += Fp::ONE;
    reject(bad, &public);
    let mut bad = main;
    bad[130][row(PUBLIC)] += Fp::ONE;
    reject(bad, &public);
    let two = RecAir::<2>::new().unwrap();
    let cache = two.preprocess(FAST).unwrap();
    let public = public_inputs(&[pairs, pairs]);
    let mut stolen = two.witness(&[p.clone(), p], &[pairs, pairs]).unwrap();
    stolen[174][PERIOD + 2] = Fp::ZERO;
    assert!(!check(&two, &stolen, &public));
    let proof = stark_core::commit_invalid_trace(&two, &cache, &public, stolen).unwrap();
    assert_eq!(
        stark_core::verify(&two, &cache.key(), &public, &proof),
        Err(Error::Constraint)
    );
}

#[test]
fn exact_range_endpoints() {
    endpoints::<Sig4>(9)
}
pub(crate) fn endpoints<S: Spec>(pow_shift: usize) {
    // Isolate the range equations from the permutation producing the sample.
    let x = root(S::PERIOD);
    for (flag, shift) in [(POW_END, pow_shift), (INDEX, 32)] {
        let limit = (pq_field::P - 1) >> (32 - shift);
        for value in [limit - 1, limit] {
            let mut s = [Fp::ZERO; CONTROLS];
            s[flag] = Fp::ONE;
            let mut c = vec![Fp::ZERO; S::AUX_START + 7];
            c[175] = (x - Fp::ONE).inv().unwrap();
            c[176] = (x - root(S::PERIOD).inv().unwrap()).inv().unwrap();
            let high = value >> shift;
            c[170] = fp(high & 8191);
            c[171] = fp((high >> 13) & 8191);
            c[172] = fp(high >> 26);
            c[173] = (fp(high) - fp(u32::MAX as u64)).inv().unwrap_or_default();
            let n = [Fp::ZERO; 30];
            if flag == INDEX {
                c[118] = fp(value);
                c[137] = fp(value & 0x3fffff);
                c[138] = fp((value >> 22) & 1023);
            } else {
                c[137] = fp(value & ((1 << shift) - 1));
                assert_eq!(logup::bridge::<S, _>(&c, &n, &s)[0][0], fp(value));
            }
            let mut residuals = Vec::new();
            schedule::eval::<1, S, _>(
                &S::vk(),
                &Frame {
                    x,
                    current: &c,
                    next: &n,
                    public: &[Fp::ZERO; 48],
                    public_eval: Fp::ZERO,
                    challenges: [Fp::ZERO; 2],
                },
                &s,
                &mut |v| residuals.push(v),
            );
            assert_eq!(
                residuals.pop().unwrap(),
                if value == limit { -Fp::ONE } else { Fp::ZERO }
            );
            assert!(residuals.iter().all(|&v| v == Fp::ZERO));
        }
    }
}
