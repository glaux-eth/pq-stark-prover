//! Replay deterministic L0 proofs only for the exact trace used to generate them.
//! With the reprove feature, also rebuild and compare the entire proof.
#[path = "../../../../vectors/slh/fixture.rs"]
mod fixture;

use pq_field::Fp;
use pq_hash::keccak256;
use slh_air::{OPENINGS_SLH_L0, SLH_L0_PARAMS, SlhAir, SlhProof};
use stark_core::Columns;

pub fn trace_digest(main: &Columns<Fp>) -> [u8; 32] {
    let mut digests = Vec::with_capacity(main.len() * 32);
    let mut bytes = Vec::new();
    for col in main {
        bytes.clear();
        bytes.extend(col.iter().flat_map(|x| x.to_be_bytes()));
        digests.extend(keccak256(&bytes));
    }
    keccak256(&digests)
}

pub fn production(name: &str, digest: [u8; 32], prove: impl FnOnce() -> SlhProof) -> SlhProof {
    let file = format!("../../vectors/slh/{name}.trace-proof");
    let bytes = std::fs::read(file).unwrap();
    assert_eq!(digest, bytes[..32], "changed trace for {name}");
    let expected = &bytes[32..];
    if cfg!(feature = "reprove") {
        let proof = prove();
        assert!(
            proof.to_bytes() == expected,
            "changed production proof for {name}"
        );
        proof
    } else {
        fixture::read::<SlhAir, _>(expected, SLH_L0_PARAMS, &OPENINGS_SLH_L0)
    }
}
