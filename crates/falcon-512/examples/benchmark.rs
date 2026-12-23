#![forbid(unsafe_code)]
#[path = "../tests/common/mod.rs"]
mod common;
use falcon_512::{stark_cost::*, verify_counted, verify_padded};
use std::hint::black_box;
use std::time::Instant;

fn time(inputs: &[common::Kat], repetitions: u32) {
    let batch = || {
        for v in inputs {
            verify_padded(black_box(&v.pk), black_box(&v.msg), black_box(&v.sig)).unwrap();
        }
    };
    for _ in 0..10 {
        batch();
    }
    let mut samples = [0; 11];
    for ns in &mut samples {
        let start = Instant::now();
        for _ in 0..repetitions {
            batch();
        }
        *ns = start.elapsed().as_nanos() / (u128::from(repetitions) * inputs.len() as u128);
    }
    samples.sort_unstable();
    println!(
        "{} KAT(s), ns/verify median {} min {} max {}",
        inputs.len(),
        samples[5],
        samples[0],
        samples[10]
    );
}

fn main() {
    let inputs = common::kats();
    let mut layouts = Vec::new();
    for (i, v) in inputs.iter().enumerate() {
        let work = verify_counted(&v.pk, &v.msg, &v.sig).unwrap();
        assert_eq!(
            (work.draws, work.payload_bits, work.squared_norm),
            (v.draws, v.bits, v.norm)
        );
        let layout = work.estimate();
        layouts.push(layout.geometry);
        println!("KAT {i:02} {work:?} active rows {}", layout.active);
    }
    time(&inputs[..1], 100);
    time(&inputs, 100);
    let falcon = layouts.into_iter().max_by_key(|g| g.rows).unwrap();
    for (name, geometry) in [
        ("Falcon", falcon),
        ("SLH", SLH),
        ("lean", LEAN),
        ("ML", ML_DSA_65),
    ] {
        println!(
            "{name} {geometry:?} dense constraint slots {}",
            geometry.constraint_slots()
        );
    }
    println!("lean alternative rows {LEAN_COMPARISON_ROWS}");
    for (name, direct) in [
        ("Falcon SHAKE", SHAKE),
        ("Falcon Keccak", KECCAK),
        ("SLH", RAW_SLH),
        ("lean", RAW_LEAN),
        (
            "ML floor only",
            Direct {
                bytes: 3309,
                execution: 0,
            },
        ),
        (
            "ML scenario",
            Direct {
                bytes: 3309,
                execution: 1_000_000,
            },
        ),
    ] {
        println!(
            "{name} {direct:?} marginal gas {} t* {}",
            direct.marginal_gas(),
            direct.break_even()
        );
    }
}
