//! Replay deterministic L0 proofs only for the exact trace used to generate them.
//! With the reprove feature, also rebuild and compare the entire proof.
#[path = "../../../../vectors/slh/fixture.rs"]
mod fixture;

use pq_field::Fp;
use pq_hash::keccak256;
use slh_air::{OPENINGS_SLH_L0, SLH_L0_PARAMS, SlhAir, SlhProof};
use stark_core::Columns;
use std::path::Path;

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
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/slh")
        .join(format!("{name}.trace-proof"));
    let bytes = std::fs::read(file).unwrap();
    let file_digest = match name {
        "signed" => [
            84, 192, 15, 224, 251, 20, 115, 221, 86, 31, 117, 252, 42, 134, 139, 230, 13, 190, 4,
            17, 80, 194, 135, 66, 165, 10, 89, 229, 217, 23, 231, 49,
        ],
        "sigma0" => [
            118, 43, 14, 93, 178, 18, 5, 172, 250, 22, 232, 237, 10, 129, 216, 208, 217, 103, 189,
            130, 106, 135, 9, 113, 231, 102, 192, 196, 91, 45, 36, 80,
        ],
        "last-xmss-root" => [
            96, 188, 178, 107, 162, 150, 246, 241, 127, 187, 155, 164, 151, 109, 6, 255, 109, 137,
            32, 169, 202, 199, 151, 192, 225, 102, 67, 122, 252, 251, 145, 164,
        ],
        _ => panic!("unknown trace fixture {name}"),
    };
    assert_eq!(
        keccak256(&bytes),
        file_digest,
        "changed fixture file for {name}"
    );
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
