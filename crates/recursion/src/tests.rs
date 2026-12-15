use super::*;
extern crate std;
const WIDTH: usize = AUX_START + RecAir::<1>::AUX_COLS;

// Upper bound in units of one trace column. Fixed columns and x count
// as variables, while challenges and public inputs are constants.
#[derive(Clone, Copy, Default)]
struct Degree(usize);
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
    assert_eq!(WIDTH, 250);
    assert_eq!(stark_core::ood_len::<A>(), 298);
    let mut degrees = Vec::new();
    let air = A::new().unwrap();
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
    assert_eq!(proof.ood.len(), 298);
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
    let mut wrong_vk = public;
    wrong_vk[6] += Fp::ONE;
    assert_eq!(
        verify_l1::<1>(&key, &wrong_vk, &proof),
        Err(Error::Parameters)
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
fn check<const M: usize>(air: &RecAir<M>, cols: &Columns<Fp>, public: &[Fp; 12]) -> bool {
    let challenges = challenges();
    let aux = air.auxiliary(cols, public, challenges).unwrap();
    let n = PERIOD * M;
    let g = root(n);
    let mut x = Fp::ONE;
    let mut bad = 0;
    for r in 0..n {
        let current: [Fp3; WIDTH] = core::array::from_fn(|i| match i {
            0..MAIN_WIDTH => Fp3::from_base(cols[i][r]),
            MAIN_WIDTH..AUX_START => Fp3::from_base(air.fixed[r % PERIOD][i - MAIN_WIDTH]),
            _ => aux[i - AUX_START][r],
        });
        let next: [Fp3; 41] = core::array::from_fn(|j| {
            let i = RecAir::<M>::NEXT_COLS[j];
            let k = (r + 1) % n;
            if i < MAIN_WIDTH {
                Fp3::from_base(cols[i][k])
            } else {
                aux[i - AUX_START][k]
            }
        });
        let mut j = 0;
        air.eval_constraints(
            Frame {
                x: Fp3::from_base(x),
                current: &current,
                next: &next,
                public,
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
        x *= g;
    }
    bad == 0
}
const FAST: Params = Params {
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
    assert_ne!(batch_digest(&[pairs]), Poseidon2W12Sponge::hash(&words));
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
    assert!((union_bits::<16>() - 101.46).abs() < 0.01);
    assert!((union_bits::<32>() - 101.08).abs() < 0.01);
}

fn assert_only_residual(
    air: &RecAir<1>,
    cols: &Columns<Fp>,
    aux: &Columns<Fp3>,
    public: &[Fp; 12],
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
    let mut next: [Fp3; 41] = core::array::from_fn(|j| {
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
fn isolated(air: &RecAir<1>, cols: &Columns<Fp>, public: &[Fp; 12]) {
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
    test(path, 268, |_, n| n[12] += Fp3::ONE);
    test(path, 271, |_, n| n[13] += Fp3::ONE);
    test(8100, 266, |c, _| c[136] = Fp3::from_base(fp(2)));
    test(8100, 281, |c, _| c[MAIN_WIDTH + LITERAL] += Fp3::ONE);
    let z = air.steps.iter().position(|s| s.has(Z)).unwrap();
    test(z, 272, |c, _| c[185] = Fp3::ZERO);
    test(176, 280, |c, _| c[185] += Fp3::ONE);
    test(178, 280, |c, _| c[185] += Fp3::ONE);
    // Make each boundary predicate spuriously true on a non-boundary
    // frame. Supply the corresponding boundary data to isolate IsZero.
    test(1, 118, |c, _| c[187] = Fp3::ZERO);
    assert_only_residual(air, cols, &aux, public, 8190, 119, |c, n| {
        for (x, col) in c[..130].iter_mut().zip(cols) {
            *x = Fp3::from_base(col[8191]);
        }
        c[188] = Fp3::ZERO;
        n[38] = -Fp3::ONE;
    });
    test(8191, 297, |_, n| n[39] += Fp3::ONE);
    test(8191, 298, |_, n| n[40] += Fp3::ONE);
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
    let reject = |cols: Columns<Fp>, inputs: [Fp; 12]| {
        assert!(!check(&air, &cols, &inputs));
        let proof = stark_core::commit_invalid_trace(&air, &cache, &inputs, cols).unwrap();
        assert_eq!(
            stark_core::verify(&air, &cache.key(), &inputs, &proof),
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
        reject(witness(bad, pairs), public);
    }
    let row = |flag| air.steps.iter().position(|s| s.has(flag)).unwrap();
    let mut bad = main.clone();
    bad[120][row(Z)] = Fp::ZERO;
    reject(bad, public);

    // Keep the scaled copy consistent. The raw limb fits in 13 bits,
    // but 64 * 128 is outside the range table.
    let high = row(HIGH);
    let copy = air
        .steps
        .iter()
        .position(|s| s.has(SHORT) && s.links[1] == port(high, 1))
        .unwrap();
    let mut bad = main.clone();
    for (r, value) in [(high, 64), (copy, PERIOD)] {
        let old = bad[184][r].as_u64() as usize;
        bad[181][old] -= Fp::ONE;
        bad[184][r] = fp(value as u64);
    }
    bad[181][64] += Fp::ONE;
    bad[137][high + 1] = bad[182][high] + fp(8192) * bad[183][high] + fp(1 << 32);
    reject(bad, public);
    let mut other = pairs;
    other[0].1[0] ^= 1;
    reject(witness(p.clone(), other), public);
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
            cols[182 + i][r] = fp(v);
        }
        reject(cols, public);
    }
    for i in [0, 6] {
        let mut input = public;
        input[i] += Fp::ONE;
        reject(main.clone(), input);
    }
    let mut bad = main.clone();
    bad[181][0] += Fp::ONE;
    reject(bad, public);
    let mut bad = main;
    bad[145][PERIOD - 1] += Fp::ONE;
    reject(bad, public);
    let two = RecAir::<2>::new().unwrap();
    let cache = two.preprocess(FAST).unwrap();
    let public = public_inputs(&[pairs, pairs]);
    let mut stolen = two.witness(&[p.clone(), p], &[pairs, pairs]).unwrap();
    stolen[186][PERIOD + 2] = Fp::ZERO;
    assert!(!check(&two, &stolen, &public));
    let proof = stark_core::commit_invalid_trace(&two, &cache, &public, stolen).unwrap();
    assert_eq!(
        stark_core::verify(&two, &cache.key(), &public, &proof),
        Err(Error::Constraint)
    );
}

#[test]
fn exact_range_endpoints() {
    // Isolate the range equations from the permutation producing the sample.
    let x = root(PERIOD);
    for (flag, shift) in [(POW_END, 9), (INDEX, 32)] {
        let limit = (pq_field::P - 1) >> (32 - shift);
        for value in [limit - 1, limit] {
            let mut s = [Fp::ZERO; CONTROLS];
            s[flag] = Fp::ONE;
            let mut c = [Fp::ZERO; WIDTH];
            c[187] = (x - Fp::ONE).inv().unwrap();
            c[188] = (x - root(PERIOD).inv().unwrap()).inv().unwrap();
            let high = value >> shift;
            c[182] = fp(high & 8191);
            c[183] = fp((high >> 13) & 8191);
            c[184] = fp(high >> 26);
            c[185] = (fp(high) - fp(u32::MAX as u64)).inv().unwrap_or_default();
            let n = [Fp::ZERO; 41];
            if flag == INDEX {
                c[118] = fp(value);
                c[137] = fp(value & 0x3fffff);
                c[138] = fp((value >> 22) & 1023);
            } else {
                c[137] = fp(value & 511);
                assert_eq!(logup::bridge(&c, &n, &s)[0][0], fp(value));
            }
            let mut residuals = Vec::new();
            schedule::eval::<1, _>(
                &Frame {
                    x,
                    current: &c,
                    next: &n,
                    public: &[Fp::ZERO; 12],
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
