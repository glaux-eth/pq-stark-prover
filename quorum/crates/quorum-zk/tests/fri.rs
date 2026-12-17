#![forbid(unsafe_code)]
use pq_field::{Fp, Fp3, W};
use pq_hash::{
    K384, K384P2Transcript, K384Transcript, Poseidon2W12, Poseidon2W12Transcript, Transcript,
};
use quorum_zk::{Capacity, Degree, Error, Eta, Layer, Ood, ProofRng};
use stark_core::Fft;

#[test]
fn commitment_and_post_ood_challenges_bind_the_first_fri_word() {
    let d = Degree::new(256, 2, 30).unwrap();
    let layer = Layer::L0;
    let size = d.n() * layer.blowup();
    let mut rng = ProofRng::from_seed(layer, 2, [12; 32]);
    let masked = d.mask_quotient(&[Fp3::ONE], &mut rng).unwrap();
    let m0 = masked.mask_at(W);
    let joint = masked.commit::<Poseidon2W12>(&mut rng).unwrap();
    assert_eq!(joint.open(0).unwrap().mask, m0);
    let mut t = Poseidon2W12Transcript::init(b"zk-blinding-test");
    let mut replay = t.clone();
    replay.absorb_digest(joint.root());
    let ood = Ood::draw(&mut t, layer, joint.root()).unwrap();
    let z = ood.point();
    assert_eq!(z, replay.squeeze_fp3());
    let u = joint.ood_values(z);
    d.check_identity(z, z.pow(d.n() as u64) - Fp3::ONE, &u)
        .unwrap();
    let current = [Fp3::ONE; 294];
    let next = [Fp3::ZERO; 99];
    let challenges = ood.finish(&current, &u, &next).unwrap();
    let mut vector = current.to_vec();
    vector.extend(u);
    vector.extend(next);
    assert_eq!(vector.len(), 401);
    replay.absorb_fp3_slice(&vector);
    assert_eq!(challenges.weight, replay.squeeze_fp3());
    assert_eq!(challenges.linear, replay.squeeze_fp3());
    let eta = replay.squeeze_fp3();
    assert_eq!(challenges.eta, Eta::new(eta).unwrap());
    assert_eq!(t.state(), replay.state());

    let mut word = vec![Fp3::ONE; size];
    joint.mask_codeword(challenges.eta, &mut word).unwrap();
    for i in [0, 1, 16, 31, 73, 1024, size - 1] {
        let mut opening = joint.open(i).unwrap();
        assert_eq!(opening.mask + eta, word[i]);
        let input = opening.fri_input(layer, d, joint.root(), i, challenges.eta, |chunks| {
            assert_eq!(chunks, &opening.chunks);
            Fp3::ONE
        });
        assert_eq!(input, Ok(word[i]));
        opening.mask += Fp3::ONE;
        assert_eq!(
            opening.fri_input(layer, d, joint.root(), i, challenges.eta, |_| panic!()),
            Err(Error::Authentication)
        );
        opening.mask -= Fp3::ONE;
        opening.chunks[7] += Fp3::ONE;
        assert_eq!(
            opening.fri_input(layer, d, joint.root(), i, challenges.eta, |_| panic!()),
            Err(Error::Authentication)
        );
    }
    assert!(joint.open(size).is_err());
    assert_eq!(
        joint.mask_codeword(challenges.eta, &mut word[1..]),
        Err(Error::Shape)
    );
    Fft::new(size, true).apply(&mut word);
    assert_ne!(word[d.k() - 1], Fp3::ZERO);
    assert!(word[d.k()..].iter().all(|&x| x == Fp3::ZERO));
}

#[test]
fn hybrid_and_outer_transcripts_have_no_mask_claim() {
    fn check<T: Transcript + Clone>(layer: Layer, digest: T::Digest, current: usize, next: usize)
    where
        T::Digest: Copy,
    {
        let mut t = T::init(b"zk-blinding");
        let u = [Fp3::ONE; 8];
        let mut other = t.clone();
        let mut invalid = t.clone();
        let a = Ood::draw(&mut t, layer, digest).unwrap();
        let b = Ood::draw(&mut other, layer, digest).unwrap();
        assert_eq!(a.point(), b.point());
        let curr = vec![Fp3::ZERO; current];
        let shifted = vec![Fp3::ONE; next];
        let mut changed = u;
        changed[7] += Fp3::ONE;
        let a = a.finish(&curr, &u, &shifted).unwrap();
        let b = b.finish(&curr, &changed, &shifted).unwrap();
        assert_ne!(a.eta, b.eta);
        let invalid = Ood::draw(&mut invalid, layer, digest).unwrap();
        assert!(matches!(
            invalid.finish(&vec![Fp3::ONE; current + 1], &u, &shifted),
            Err(Error::Shape)
        ));
    }
    check::<K384P2Transcript>(Layer::L1b(Capacity::C64), [Fp::ONE; 6], 249, 36);
    check::<K384Transcript>(Layer::L2, [1; 48], 69, 44);
}

#[test]
fn zero_eta_and_wrong_commitment_backend_rejected() {
    assert_eq!(Eta::new(Fp3::ZERO), Err(Error::ZeroEta));
    let eta = Fp3([Fp::ONE, W, Fp::ZERO]);
    let deep = eta.square();
    assert_eq!(
        Eta::new(eta).unwrap().mix(Fp3::ONE, deep),
        Fp3::ONE + eta * deep
    );
    let mut rng = ProofRng::from_seed(Layer::L0, 4, [8; 32]);
    let q = Degree::new(256, 1, 24)
        .unwrap()
        .mask_quotient(&[], &mut rng)
        .unwrap();
    assert!(matches!(q.commit::<K384>(&mut rng), Err(Error::Parameters)));
}
