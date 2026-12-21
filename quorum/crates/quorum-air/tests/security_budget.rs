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
        assert!(layer.proven_johnson_bits >= 100.0, "layer {i} at M={M}");
    }
    assert!(report.meets_minimum(), "M={M}");
    assert!(report.union_bits > 101.0, "M={M}");
    close(report.union_bits, expected);
}

#[test]
fn finite_johnson_budget() {
    check::<4>(101.820606);
    check::<16>(101.637526);
    check::<32>(101.424580);
    close(l0().proven_johnson_bits, 111.837583);
    close(l1a().proven_johnson_bits, 108.897418);
    close(l1b::<4>().proven_johnson_bits, 103.242077);
    close(l1b::<16>().proven_johnson_bits, 103.241732);
    close(l1b::<32>().proven_johnson_bits, 103.240629);
    close(l2().proven_johnson_bits, 102.602516);
}
