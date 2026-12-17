use keccak_air::*;
use lean_sphincs_core::{
    DomainPad::*,
    keccak::{ROUNDS, digest},
    verify_with_trace,
};
use std::time::Instant;

fn roundtrip(label: &str, perms: &[KeccakPermInput]) {
    let rows = perms.len() * ROUNDS;
    let start = Instant::now();
    let proof = prove_keccak_batch(perms).unwrap();
    let proving = start.elapsed();
    let bytes = proof.to_bytes().len();
    let start = Instant::now();
    verify_keccak_batch(perms, &proof).unwrap();
    println!(
        "{label}  permutations={}  rows={rows}  padded={}  prove={proving:.3?}  proof_bytes={bytes}  verify={:.3?}",
        perms.len(),
        rows.next_power_of_two(),
        start.elapsed()
    );
}

#[test]
fn both_suffixes_single_and_multi_block() {
    // SHAKE256 results independently computed with hashlib.shake_256.
    for (len, expected) in [
        (
            0,
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
        ),
        (
            135,
            "55b991ece1e567b6e7c2c714444dd201cd51f4f3832d08e1d26bebc63e07a3d7",
        ),
        (
            136,
            "8fcc5a08f0a1f6827c9cf64ee8d16e0443106359ca6c8efd230759256f44996a",
        ),
        (
            137,
            "a44e1a438dad6273d540be65ee26386c59588efb09139dc086385d2db0c25782",
        ),
        (
            300,
            "542e4338ca18e43776834307a2b6158f70c14f22400081b2dc345cc54a6298cd",
        ),
    ] {
        let data = vec![b'a'; len];
        let k = sponge_permutations(&data, Keccak256);
        let s = sponge_permutations(&data, Shake256);
        assert_eq!(digest(&k.last().unwrap().output), pq_hash::keccak256(&data));
        let hex: String = digest(&s.last().unwrap().output)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, expected);
        assert_eq!(s.len(), len / 136 + 1);
        assert_ne!(k, s);
        if matches!(len, 135 | 136) {
            roundtrip("Keccak-256", &k);
            roundtrip("SHAKE256", &s);
        }
    }
}

#[test]
fn real_signature_batch() {
    let fixture = include_bytes!("../../lean-sphincs-core/tests/vectors/key0_0.bin");
    let (pk, rest) = fixture.split_first_chunk().unwrap();
    let (msg, sig) = rest.split_first_chunk().unwrap();
    let trace = verify_with_trace(pk, msg, sig.try_into().unwrap()).unwrap();
    // Include the complete three-block FORS compression and both reset edges.
    let batch: Vec<_> = trace.permutations[176..208]
        .iter()
        .map(KeccakPermInput::from)
        .collect();
    assert_eq!(batch.iter().filter(|p| p.is_chained).count(), 2);
    roundtrip("leanSPHINCS [176,208)", &batch);
    if std::env::var_os("LEAN_SPHINCS_FULL_BATCH").is_some() {
        let all: Vec<_> = trace
            .permutations
            .iter()
            .map(KeccakPermInput::from)
            .collect();
        roundtrip("leanSPHINCS full trace", &all);
    }
}

#[test]
fn statement_and_proof_tampering() {
    let batch = sponge_permutations(&[42; 136], Keccak256);
    let mut proof = prove_keccak_batch(&batch).unwrap();
    verify_keccak_batch(&batch, &proof).unwrap();
    for change in 0..4 {
        let mut bad = batch.clone();
        match change {
            0 => bad[0].block[0] ^= 1,
            1 => bad[1].is_chained = false,
            2 => bad[0].output[24] ^= 1 << 63,
            _ => bad[1].output[0] ^= 1,
        }
        assert!(verify_keccak_batch(&bad, &proof).is_err());
    }
    assert!(verify_keccak_batch(&batch[..1], &proof).is_err());
    proof.queries[0].main.row[0] += pq_field::Fp::ONE;
    assert!(verify_keccak_batch(&batch, &proof).is_err());
    assert!(prove_keccak_batch(&[]).is_err());
    assert!(prove_keccak_batch(&batch[1..]).is_err());
    let mut invalid = batch;
    invalid[0].output[12] ^= 1;
    assert!(matches!(
        prove_keccak_batch(&invalid),
        Err(stark_core::Error::Constraint)
    ));
}
