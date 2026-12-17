use lean_sphincs_air::*;
use pq_field::Fp;
use std::time::Instant;

#[test]
fn upstream_signature_roundtrip() {
    let fixture = include_bytes!("../../lean-sphincs-core/tests/vectors/key0_0.bin");
    let (pk, rest) = fixture.split_first_chunk().unwrap();
    let (msg, sig) = rest.split_first_chunk().unwrap();
    let pad = DomainPad::Keccak256;
    let start = Instant::now();
    let mut proof = prove_lean_sphincs_l0(pk, msg, sig.try_into().unwrap(), pad).unwrap();
    let proving = start.elapsed();
    let start = Instant::now();
    verify_lean_sphincs_l0(pk, msg, pad, &proof).unwrap();
    println!(
        "prove={proving:.3?} verify={:.3?} proof_bytes={}",
        start.elapsed(),
        proof.to_bytes().len()
    );
    assert_eq!(proof.queries.len(), 72);
    assert_eq!(proof.ood.len(), 5362);
    assert_eq!(proof.nonce, 0);
    for q in &proof.queries {
        let shape: Vec<_> = std::iter::once(&q.main)
            .chain(&q.fixed)
            .chain(&q.aux)
            .chain([&q.quotient])
            .chain(&q.fri)
            .map(|o| (o.row.len(), o.path.siblings.len()))
            .collect();
        assert_eq!(
            shape,
            [
                (3618, 18),
                (90, 18),
                (27, 18),
                (21, 18),
                (24, 15),
                (24, 12),
                (24, 9),
                (12, 7)
            ]
        );
    }
    let mut bad = *pk;
    bad[39] ^= 1;
    assert!(verify_lean_sphincs_l0(&bad, msg, pad, &proof).is_err());
    bad = *msg;
    bad[0] ^= 1;
    assert!(verify_lean_sphincs_l0(pk, &bad, pad, &proof).is_err());
    assert!(verify_lean_sphincs_l0(pk, msg, DomainPad::Shake256, &proof).is_err());
    proof.queries[0].aux.as_mut().unwrap().row[0] += Fp::ONE;
    assert!(verify_lean_sphincs_l0(pk, msg, pad, &proof).is_err());
}
