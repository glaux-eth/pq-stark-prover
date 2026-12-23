#![forbid(unsafe_code)]
use ml_dsa_65::{keygen, sign, stark_cost::*, verify, verify_counted};
use std::hint::black_box;
use std::time::Instant;

fn time(label: &str, mut verify: impl FnMut() -> bool) {
    for _ in 0..10 {
        assert!(verify());
    }
    let mut samples = [0; 11];
    for ns in &mut samples {
        let start = Instant::now();
        for _ in 0..100 {
            assert!(verify());
        }
        *ns = start.elapsed().as_nanos() / 100;
    }
    samples.sort_unstable();
    println!(
        "{label} ns/verify median {} min {} max {}",
        samples[5], samples[0], samples[10]
    );
}

fn report(name: &str, g: Geometry, raw: Direct) {
    println!(
        "{name}: {g:?}, witness words {}, constraint slots {}, direct bytes {}, tx gas {}, gas t* {}, bytes t* {}",
        g.witness_words(),
        g.constraint_slots(),
        raw.bytes,
        raw.transaction(1),
        raw.gas_break_even(),
        raw.bytes_break_even()
    );
}

fn main() {
    let msg = [0x42; 32];
    let (pk, sk) = keygen(&[0x11; 32]);
    let sig = sign(&sk, &msg, b"").unwrap();
    let ops = verify_counted(&pk, &msg, b"", &sig).unwrap();
    println!("{ops:#?}");
    println!(
        "SHAKE128 {}, SHAKE256 {}, lifted products {}",
        ops.shake128(),
        ops.shake256(),
        ops.lifted_products()
    );
    let estimate = ops.estimate();
    println!("{estimate:#?}");
    time("ML-DSA-65", || {
        verify(black_box(&pk), black_box(&msg), b"", black_box(&sig))
    });
    report("SLH", SLH, RAW_SLH);
    report("lean", LEAN, RAW_LEAN);
    println!("lean alternative rows {LEAN_COMPARISON_ROWS}");
    for gas in [0, 250_000, 1_000_000] {
        report(
            &format!("ML execution={gas}"),
            estimate.geometry,
            raw_ml(gas),
        );
    }
    #[cfg(compare)]
    compare(&msg);
}

#[cfg(compare)]
fn compare(msg: &[u8; 32]) {
    let (pk, sk) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let sig = slh_dsa::sign_pure(&sk, msg, None);
    let trace = slh_dsa::trace_verify_pure(&pk, msg, &sig).unwrap();
    println!("SLH SHA-256 blocks {}", trace.blocks.len());
    time("SLH-DSA-SHA2-128s", || {
        slh_dsa::verify_pure(black_box(&pk), black_box(msg), black_box(&sig))
    });
    let data =
        include_bytes!("../../../lean-sphincs/crates/lean-sphincs-core/tests/vectors/key0_0.bin");
    let (pk, rest) = data.split_first_chunk().unwrap();
    let (msg, sig) = rest.split_first_chunk().unwrap();
    let sig = sig.try_into().unwrap();
    let trace = lean_sphincs_core::verify_with_trace(pk, msg, sig).unwrap();
    println!("lean Keccak-f permutations {}", trace.permutations.len());
    time("leanSPHINCS-160", || {
        lean_sphincs_core::verify(black_box(pk), black_box(msg), black_box(sig))
    });
}
