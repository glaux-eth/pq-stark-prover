// SPDX-License-Identifier: MIT
//! EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK
//!
//! Benchmark harness measuring Calendar-SHRINCS fast path (`0x01`, `2,261 B` sig /
//! `3,268 B` EntryPoint v0.7 bundle calldata) and stateless `leanSPHINCS-160` fallback
//! (`0x02`, `6,834 B` sig / `7,844 B` EntryPoint v0.7 bundle calldata) using the same
//! protocol as `crates/ml-dsa-65` and `crates/falcon-512` (10 warmups + 11 batches × 100 calls).

#![forbid(unsafe_code)]

use calendar_shrincs_bench::{
    SparseCalendar, VerifiedEnvelope,
    stark_cost::{
        CALENDAR_FALLBACK_GEOM, CALENDAR_FAST_GEOM, DIRECT_CALENDAR_FALLBACK_STEADY_PK_SIG,
        DIRECT_CALENDAR_FAST_FLOOR_PK_SIG, DIRECT_CALENDAR_FAST_STEADY_PK_SIG,
        DIRECT_FALCON_512_KECCAK_PK_SIG, DIRECT_FALCON_512_SHAKE_PK_SIG, DIRECT_LEAN_PK_SIG,
        DIRECT_ML_DSA_65_FLOOR, DIRECT_SLH_PK_SIG, DirectCost, ENTRYPOINT_V07_FALLBACK_CALLDATA,
        ENTRYPOINT_V07_FAST_CALLDATA, FALCON_512_GEOM, Geometry, LEAN_GEOM, ML_DSA_65_GEOM,
        SLH_GEOM,
    },
    verify_envelope, verify_envelope_counted,
};
use std::hint::black_box;
use std::time::Instant;

fn measure(label: &str, mut verify: impl FnMut() -> bool) {
    for _ in 0..10 {
        assert!(verify());
    }
    let mut samples = [0u128; 11];
    for ns in &mut samples {
        let start = Instant::now();
        for _ in 0..100 {
            assert!(verify());
        }
        *ns = start.elapsed().as_nanos() / 100;
    }
    samples.sort_unstable();
    let median_us = samples[5] as f64 / 1_000.0;
    let min_us = samples[0] as f64 / 1_000.0;
    let max_us = samples[10] as f64 / 1_000.0;
    println!(
        "{label}: median {median_us:.3} us ({} ns), range {min_us:.3}..{max_us:.3} us ({}..{} ns)",
        samples[5], samples[0], samples[10]
    );
}

fn report_scheme(name: &str, geom: Geometry, direct: DirectCost) {
    println!(
        "{name}: rows={}, main/fixed/aux={}/{}/{}, constraints={}, witness_words={}, constraint_slots={}, packed_B={}, exec_gas={}, marginal_gas={} (floor_binds={}), 1tx_gas={}, gas_t*={}, bytes_t*={}",
        geom.rows,
        geom.main,
        geom.fixed,
        geom.auxiliary,
        geom.constraints,
        geom.witness_words(),
        geom.constraint_slots(),
        direct.bytes,
        direct.execution,
        direct.marginal_gas(),
        direct.floor_binds(),
        direct.transaction_gas(1),
        direct.gas_break_even(),
        direct.bytes_break_even()
    );
}

fn main() {
    println!(
        "Calendar-SHRINCS Benchmark [EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK]"
    );
    let digest = [0x42u8; 32];
    let cal = SparseCalendar::sparse([0x11u8; 32], &[(1, 3)]);
    let pk = cal.public_key();

    let fast_sig = cal.sign_fast_envelope(1, 3, 7, &digest).unwrap();
    let fallback_sig = cal.sign_fallback_envelope(&digest).unwrap();

    let (fast_verdict, fast_ops) = verify_envelope_counted(&pk, &digest, &fast_sig).unwrap();
    assert!(matches!(fast_verdict, VerifiedEnvelope::Fast(_)));
    let fast_l0 = fast_ops.estimate_l0();

    let (fb_verdict, fb_ops) = verify_envelope_counted(&pk, &digest, &fallback_sig).unwrap();
    assert_eq!(fb_verdict, VerifiedEnvelope::Fallback);
    let fb_l0 = fb_ops.estimate_l0();

    println!(
        "\n--- Fast path (0x01, {} B sig / {} B EntryPoint v0.7 handleOps calldata) ---",
        fast_sig.len(),
        ENTRYPOINT_V07_FAST_CALLDATA
    );
    println!("{fast_ops:#?}");
    println!("{fast_l0:#?}");

    println!(
        "\n--- Fallback path (0x02, {} B sig / {} B EntryPoint v0.7 handleOps calldata) ---",
        fallback_sig.len(),
        ENTRYPOINT_V07_FALLBACK_CALLDATA
    );
    println!("{fb_ops:#?}");
    println!("{fb_l0:#?}");

    println!("\n--- Timing (10 warmups + 11 batches x 100 calls, black_box) ---");
    measure("Calendar-SHRINCS fast (0x01)", || {
        verify_envelope(black_box(&pk), black_box(&digest), black_box(&fast_sig)).is_ok()
    });
    measure("Calendar-SHRINCS fallback (0x02)", || {
        verify_envelope(black_box(&pk), black_box(&digest), black_box(&fallback_sig)).is_ok()
    });

    println!("\n--- 5-Scheme Cost Model Summary (Prague/Osaka EIP-7623 vs blinded C=16 STARK) ---");
    report_scheme("SLH-DSA-SHA2-128s", SLH_GEOM, DIRECT_SLH_PK_SIG);
    report_scheme("leanSPHINCS-160", LEAN_GEOM, DIRECT_LEAN_PK_SIG);
    report_scheme("ML-DSA-65 (floor)", ML_DSA_65_GEOM, DIRECT_ML_DSA_65_FLOOR);
    report_scheme(
        "Falcon-512 (SHAKE max)",
        FALCON_512_GEOM,
        DIRECT_FALCON_512_SHAKE_PK_SIG,
    );
    report_scheme(
        "Falcon-512 (Keccak max)",
        FALCON_512_GEOM,
        DIRECT_FALCON_512_KECCAK_PK_SIG,
    );
    report_scheme(
        "Calendar-SHRINCS fast (0x01, steady validateUserOp)",
        CALENDAR_FAST_GEOM,
        DIRECT_CALENDAR_FAST_STEADY_PK_SIG,
    );
    report_scheme(
        "Calendar-SHRINCS fast (0x01, pure-verify floor)",
        CALENDAR_FAST_GEOM,
        DIRECT_CALENDAR_FAST_FLOOR_PK_SIG,
    );
    report_scheme(
        "Calendar-SHRINCS fallback (0x02, steady)",
        CALENDAR_FALLBACK_GEOM,
        DIRECT_CALENDAR_FALLBACK_STEADY_PK_SIG,
    );
}
