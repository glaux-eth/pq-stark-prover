mod support;
use pq_field::{Fp, Fp3};
use slh_air::*;
use std::time::Instant;

#[test]
#[ignore = "production proof, signature mutations and preprocessing"]
fn e2e_bench() {
    let (pk, sk) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let pk = pk.to_bytes();
    let msg = [0xab; 32];
    let mut sig = slh_dsa::sign_pure(&sk, &msg, None);
    let now = Instant::now();
    let cache = preprocess_slh_l0().unwrap();
    println!("preprocess_slh_l0 {:?}", now.elapsed());
    let key = slh_l0_key();
    assert_eq!(cache.key().root, key.root);
    assert_eq!(
        cache.key().prefix::<SlhAir>().unwrap().state(),
        vk_digest_slh_l0()
    );
    let now = Instant::now();
    let digest = support::trace_digest(&build_slh_trace(&pk, &msg, &sig).unwrap());
    let proof = support::production("signed", digest, || {
        prove_slh_l0(&cache, &pk, &msg, &sig).unwrap()
    });
    println!(
        "L0 trace and proof {:?}, {} bytes",
        now.elapsed(),
        proof.to_bytes().len()
    );
    let now = Instant::now();
    verify_slh_l0(&key, &pk, &msg, &proof).unwrap();
    println!("verify_slh_l0 {:?}", now.elapsed());
    assert_eq!(proof.to_bytes().len(), 514_136);
    for query in &proof.queries {
        let shape = std::iter::once(&query.main)
            .chain(&query.fixed)
            .chain(&query.aux)
            .chain([&query.quotient])
            .chain(&query.fri)
            .map(|opening| (opening.row.len(), opening.path.siblings.len()));
        assert!(shape.eq(OPENINGS_SLH_L0));
    }
    let mut other_key = slh_l0_key();
    other_key.root.as_mut().unwrap()[0] += Fp::ONE;
    assert!(matches!(
        verify_slh_l0(&other_key, &pk, &msg, &proof),
        Err(stark_core::Error::Parameters)
    ));
    assert!(verify_slh_l0(&key, &[0; 32], &msg, &proof).is_err());
    assert!(verify_slh_l0(&key, &pk, &[0; 32], &proof).is_err());
    let reject = |change: fn(&mut SlhProof)| {
        let mut p = proof.clone();
        change(&mut p);
        assert!(verify_slh_l0(&key, &pk, &msg, &p).is_err());
    };
    reject(|p| p.main[0] += Fp::ONE);
    reject(|p| p.aux.as_mut().unwrap()[0] += Fp::ONE);
    reject(|p| p.quotient[1] += Fp::ONE);
    reject(|p| p.ood[0] += Fp3::ONE);
    reject(|p| p.ood[216] += Fp3::ONE);
    reject(|p| p.ood[282] += Fp3::ONE);
    reject(|p| p.ood[294] += Fp3::ONE);
    reject(|p| p.ood[399].0[1] += Fp::ONE);
    reject(|p| p.fri[0][0] += Fp::ONE);
    reject(|p| p.queries[0].fri[0].path.siblings[0][0] += Fp::ONE);
    reject(|p| p.queries[0].fri[3].row[3] += Fp::ONE);
    reject(|p| p.nonce ^= 1);
    reject(|p| p.final_poly[0] += Fp3::ONE);
    reject(|p| p.queries[0].main.row[0] += Fp::ONE);
    reject(|p| p.queries[0].fixed.as_mut().unwrap().row[0] += Fp::ONE);
    reject(|p| p.queries[0].aux.as_mut().unwrap().row[0] += Fp::ONE);
    reject(|p| p.queries[0].quotient.row[0] += Fp::ONE);
    reject(|p| {
        p.queries.pop();
    });
    sig.0[7] ^= 1;
    assert!(matches!(
        prove_slh_l0(&cache, &pk, &msg, &sig),
        Err(stark_core::Error::Witness)
    ));
}
