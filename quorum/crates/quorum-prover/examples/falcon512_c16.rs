//! Public, deterministic benchmark only. Reuses the empty group three times.
#![forbid(unsafe_code)]

use quorum_air::{
    encoding::{Mode, Policy, encode_hash},
    fold::Slot,
    fp4::falcon::{FalconFoldAir, FalconL1bAir, decode_group, decode_parent, decode_signature},
    roster::{Member, Roster},
};
use quorum_prover::{ParentStatement, falcon512 as wire};
use std::{path::Path, time::Instant};

#[path = "../../../../crates/falcon-512/tests/common/mod.rs"]
mod vectors;

fn timed<T>(name: &str, run: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = run();
    println!("{name} {:.6} s", start.elapsed().as_secs_f64());
    result
}

fn main() {
    quorum_zk::ProofRng::with_fixture_seed([90; 32], || timed("total", generate));
}

fn generate() {
    let kat = vectors::kats().remove(0);
    println!(
        "Round-3 draws {}, payload {} bits, norm {}",
        kat.draws, kat.bits, kat.norm
    );
    let pk = kat.pk;
    let message = kat.msg.try_into().unwrap();
    let sig = kat.sig;
    let public_key = wire::key_commitment(&pk).unwrap();
    let roster = Roster::new(&[Member {
        public_key,
        weight: 1,
    }])
    .unwrap();
    let stmt = ParentStatement {
        roster_root: encode_hash(roster.root()),
        action_digest: message,
        policy_word: Policy::new(Mode::Unweighted, 16, 1, 1).unwrap().to_bytes(),
    };
    let cache = timed("L0 preprocess", || wire::preprocess_l0().unwrap());
    let approval = timed("L0 approve", || {
        wire::approve(
            &cache,
            &roster,
            &message,
            wire::SignedKey {
                public_key: &pk,
                signature: &sig,
            },
            1,
            0,
        )
        .unwrap()
    });
    drop(cache);
    let bytes = approval.l0.to_bytes();
    println!("L0 {} B", bytes.len());
    let leaf = decode_signature(&bytes).unwrap();
    let (fold, cache) = timed("L1a preprocess", || {
        let air = FalconFoldAir::new().unwrap();
        let cache = air.preprocess().unwrap();
        (air, cache)
    });
    let group = |i, slots| {
        let (summary, proof) = fold
            .prove_group(
                &cache,
                &stmt,
                [&leaf; 4],
                &[(public_key, message); 4],
                &slots,
                i,
            )
            .unwrap();
        let bytes = proof.to_bytes();
        println!("L1a {i} {} B", bytes.len());
        (summary, decode_group(&bytes).unwrap())
    };
    let mut slots = [Slot::default(); 4];
    slots[0] = Slot::active(
        1,
        quorum_air::roster::MembershipPath {
            index: approval.index,
            siblings: approval.path,
        },
    );
    let (active, a) = timed("L1a active", || group(0, slots));
    let (empty, b) = timed("L1a empty", || group(1, [Slot::default(); 4]));
    drop(cache);
    drop(fold);
    let (parent, cache) = timed("L1b preprocess", || {
        let air = FalconL1bAir::<4>::new().unwrap();
        let cache = air.preprocess().unwrap();
        (air, cache)
    });
    let child = timed("L1b prove", || {
        parent
            .prove(
                &cache,
                &stmt,
                [&a, &b, &b, &b],
                &[active, empty, empty, empty],
            )
            .unwrap()
    });
    drop(cache);
    drop(parent);
    let bytes = child.to_bytes();
    println!("L1b {} B", bytes.len());
    let child = decode_parent::<4>(&bytes).unwrap();
    let proof = timed("L2 wrap and verify", || wire::wrap(&stmt, &child).unwrap());
    println!("L2 {} B, wire {} B", proof.len() - 112, proof.len());
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/quorum/falcon512-l2-c16.bin");
    std::fs::write(path, proof).unwrap();
}
