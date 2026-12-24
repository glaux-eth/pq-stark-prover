//! Deterministic two-signer fixture with both real envelope formats.
#![forbid(unsafe_code)]

use calendar_shrincs_bench::SparseCalendar;
use calendar_shrincs_recursion::{Approval, Statement, Verifier, prove};
use pq_hash::keccak256;
use std::{fs, path::Path};

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../quorum/vectors/quorum");
    let key_path = dir.join("calendar-shrincs-l2-c16.vk");
    let proof_path = dir.join("calendar-shrincs-l2-c16.bin");
    let domain = keccak256(b"calendar-shrincs.c16.example.domain");
    let action = keccak256(b"calendar-shrincs.c16.example.action");
    let mut signers = [0x42, 0x43].map(|seed| SparseCalendar::sparse([seed; 32], &[(4660, 5)]));
    signers.sort_by_key(SparseCalendar::public_key);
    let keys = signers.each_ref().map(SparseCalendar::public_key);
    let stmt = Statement::new(domain, &keys, action).unwrap();
    let (mut verifier, mut wire) = match std::env::args().nth(1).as_deref() {
        Some("--check") => {
            let verifier = Verifier::preprocess().unwrap();
            assert_eq!(
                fs::read(key_path).unwrap(),
                verifier.deployment_key().unwrap()
            );
            (verifier, fs::read(proof_path).unwrap())
        }
        None => {
            let message = stmt.message();
            let fast = signers[0]
                .sign_fast_envelope(4660, 5, 20151, &message)
                .unwrap();
            let fallback = signers[1].sign_fallback_envelope(&message).unwrap();
            let approvals = [
                Approval {
                    public_key: keys[0],
                    envelope: &fast,
                },
                Approval {
                    public_key: keys[1],
                    envelope: &fallback,
                },
            ];
            let (verifier, wire) = prove(&stmt, &approvals).unwrap();
            fs::write(key_path, verifier.deployment_key().unwrap()).unwrap();
            fs::write(proof_path, &wire).unwrap();
            (verifier, wire)
        }
        _ => panic!("usage: calendar_c16 [--check]"),
    };
    verifier.verify(&stmt, &wire).unwrap();
    assert_eq!(&wire[241..243], &[1, 2]);
    for offset in [
        0,
        1,
        33,
        65,
        97,
        129,
        161,
        181,
        241,
        243,
        275,
        323,
        467,
        wire.len() - 1,
    ] {
        wire[offset] ^= 1;
        assert!(verifier.verify(&stmt, &wire).is_err());
        wire[offset] ^= 1;
    }
    eprintln!("{} bytes, Keccak-256 {:02x?}", wire.len(), keccak256(&wire));
}
