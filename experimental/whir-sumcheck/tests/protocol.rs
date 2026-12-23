#![forbid(unsafe_code)]
use pq_field::{Fp4 as F, P};
use whir_sumcheck::{commit, evaluate, params::Params, sample, sample_point, verify};

const PROFILE: Params = Params {
    log_size: 15,
    log_blowup: 3,
    digest: 32,
    target: 128,
};
const PUBLIC: &[u8] = include_bytes!("../fixtures/3-32-128.public");
const PROOF: &[u8] = include_bytes!("../fixtures/3-32-128.bin");
const NONCE: usize = 4 * 128 + 32 + 32;

fn tamper(i: usize) {
    let mut bytes = PROOF.to_vec();
    bytes[i] ^= 1;
    assert!(!verify(PROFILE, PUBLIC, &bytes));
}

#[test]
fn opening_matches_boolean_and_extension_points() {
    let data = sample(15);
    let commitment = commit(PROFILE, &data);
    let value_pos = 4 + 32 + 3 * 32;
    for index in [0, 5, 32767] {
        let point: Vec<_> = (0..15)
            .map(|i| if index >> i & 1 == 1 { F::ONE } else { F::ZERO })
            .collect();
        let result = commitment.open(&point);
        assert!(result.statement.starts_with(commitment.public()));
        assert_eq!(
            &result.statement[value_pos..value_pos + 32],
            &F::from(data[index]).to_be_bytes()
        );
        assert!(verify(PROFILE, &result.statement, &result.bytes));
    }
    let point = sample_point(15);
    let result = commitment.open(&point);
    let table = data.into_iter().map(F::from).collect();
    assert_eq!(
        &result.statement[value_pos..value_pos + 32],
        &evaluate(table, &point).to_be_bytes()
    );
    assert_eq!(result.statement, PUBLIC);
    assert_eq!(result.bytes, PROOF);
    assert!(verify(PROFILE, PUBLIC, PROOF));
}

#[test]
fn all_exported_fixtures_are_current() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let data = sample(15);
    for log_blowup in [2, 3] {
        for digest in [32, 40, 48] {
            for target in [128, 160] {
                let p = Params {
                    log_blowup,
                    digest,
                    target,
                    ..PROFILE
                };
                let proof = commit(p, &data).open(&sample_point(15));
                assert!(verify(p, &proof.statement, &proof.bytes));
                let name = format!("{log_blowup}-{digest}-{target}");
                assert!(proof.bytes == std::fs::read(dir.join(format!("{name}.bin"))).unwrap());
                assert_eq!(
                    proof.statement,
                    std::fs::read(dir.join(format!("{name}.public"))).unwrap()
                );
                assert!(proof.bytes.len() <= p.max_bytes());
            }
        }
    }
}

#[test]
fn finite_parameters() {
    for log_size in 15..=20 {
        for log_blowup in [2, 3] {
            for target in [128, 160] {
                let p = Params {
                    log_size,
                    log_blowup,
                    target,
                    ..PROFILE
                };
                assert!(p.johnson_bits() >= target as f64);
                assert!(p.expected_bytes() < p.max_bytes() as f64);
                let mut size = 1 << log_size;
                for layer in p.layers() {
                    assert_eq!(layer.size, size);
                    size /= layer.width;
                    let a = layer.agreement;
                    assert!(a * a > layer.rows * (size - 1));
                    assert!((a - 1).pow(2) < layer.rows * size);
                    assert!(layer.list >= 1);
                }
                assert_eq!(size, 2);
            }
        }
    }
    let geometry: Vec<_> = PROFILE
        .layers()
        .iter()
        .map(|l| (l.rows, l.queries))
        .collect();
    assert_eq!(geometry, [(16384, 88), (2048, 66), (512, 44), (512, 33)]);
}

#[test]
fn rejects_sumcheck() {
    tamper(32);
}
#[test]
fn rejects_ood() {
    tamper(NONCE - 1);
}
#[test]
fn rejects_merkle_sibling() {
    tamper(PROOF.len() - 1);
}
#[test]
fn rejects_shift_evaluation() {
    tamper(NONCE + 8);
}
#[test]
fn rejects_nonce() {
    tamper(NONCE + 7);
}
#[test]
fn rejects_noncanonical_limb() {
    for i in [0, 8, 16, 24, NONCE + 8] {
        let mut bytes = PROOF.to_vec();
        bytes[i..i + 8].copy_from_slice(&P.to_be_bytes());
        assert!(!verify(PROFILE, PUBLIC, &bytes));
    }
}
#[test]
fn binds_profile_commitment_and_claims() {
    for i in [0, 1, 2, 3, 4, 36, 68, 100, 132, 164, PUBLIC.len() - 1] {
        let mut s = PUBLIC.to_vec();
        s[i] ^= 1;
        assert!(!verify(PROFILE, &s, PROOF));
    }
    assert!(!verify(
        Params {
            target: 160,
            ..PROFILE
        },
        PUBLIC,
        PROOF
    ));
}
#[test]
fn exact_consumption() {
    for end in [0, 31, 128, NONCE, NONCE + 7, PROOF.len() - 1] {
        assert!(!verify(PROFILE, PUBLIC, &PROOF[..end]));
    }
    for end in [0, 4, 10, PUBLIC.len() - 1] {
        assert!(!verify(PROFILE, &PUBLIC[..end], PROOF));
    }
    assert!(!verify(PROFILE, PUBLIC, &[PROOF, &[0]].concat()));
    assert!(!verify(PROFILE, &[PUBLIC, &[0]].concat(), PROOF));
}
