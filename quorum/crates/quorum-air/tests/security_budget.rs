#![forbid(unsafe_code)]

use quorum_air::security::{budget, l0, l1a, l1b, l2};

fn close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() <= 5e-7,
        "{actual:.12} versus {expected:.6}"
    );
}

fn check<const M: usize>(expected: f64) {
    let report = budget::<M>();
    for (i, layer) in report.layers.iter().enumerate() {
        assert!(layer.masking_error > 0.0);
        let (n, r, b) = [
            (262144, 2048, 16),
            (65536, 1024, 64),
            (8192 * M, 128 * M, 64),
            (32768, 512, 512),
        ][i];
        assert_eq!(layer.rate, (n + r) as f64 / (n * b) as f64);
        assert!(layer.proven_johnson_bits >= 102.0, "layer {i} at M={M}");
    }
    assert!(report.meets_minimum(), "M={M}");
    assert!(report.union_bits > 101.0, "M={M}");
    close(report.union_bits, expected);
}

#[test]
fn finite_johnson_budget() {
    check::<4>(101.578338);
    check::<16>(101.386772);
    check::<32>(101.165310);
    close(l0().proven_johnson_bits, 111.569186);
    close(l1a().proven_johnson_bits, 108.562954);
    close(l1b::<4>().proven_johnson_bits, 102.928932);
    close(l1b::<16>().proven_johnson_bits, 102.928659);
    close(l1b::<32>().proven_johnson_bits, 102.927786);
    close(l2().proven_johnson_bits, 102.413398);
}
