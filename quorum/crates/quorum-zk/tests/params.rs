#![forbid(unsafe_code)]
use pq_field::{Fp, W};
use quorum_zk::{Budget, Capacity::*, Degree, Error, Layer::*};

#[test]
fn pinned_profiles_and_query_losses() {
    for (layer, n, q, r, k, final_len, bits) in [
        (L0, 262144, 48, 2048, 264192, 129, 0.2694541301580989),
        (L1a, 65536, 30, 1024, 66560, 65, 0.3355171954268176),
        (L1b(C16), 32768, 28, 512, 33280, 65, 0.31314938239836315),
        (L1b(C64), 131072, 28, 2048, 133120, 65, 0.31314938239836315),
        (L1b(C128), 262144, 28, 4096, 266240, 65, 0.31314938239836315),
        (L2, 32768, 17, 512, 33280, 65, 0.19012641074186334),
    ] {
        let d = layer.degree();
        assert_eq!((d.n(), d.queries(), d.r(), d.k()), (n, q, r, k));
        assert_eq!(d.final_len(layer.folds()), Ok(final_len));
        assert!(d.quotient_bound() < 8 * n);
        assert_ne!(W.pow((16 * n) as u64), Fp::ONE);
        assert!((d.query_loss_bits() - bits).abs() < 1e-14);
        let mut size = n * layer.blowup();
        for &arity in layer.folds() {
            assert!(size.is_power_of_two());
            size /= arity;
        }
        assert!(size.is_power_of_two() && final_len <= size);
    }
}

#[test]
fn degree_guards_include_strict_alias_bound() {
    let n = 1024;
    for r in [0, 117, n / 8, n / 8 + 1, usize::MAX] {
        assert_eq!(Degree::new(n, 48, r), Err(Error::Degree));
    }
    for r in [118, 127] {
        let d = Degree::new(n, 48, r).unwrap();
        assert_eq!(d.final_len(&[8]), Err(Error::Degree));
        assert_eq!(d.final_len(&[0]), Err(Error::Degree));
    }
    for (n, q) in [
        (0, 1),
        (1023, 1),
        (1024, 0),
        (1024, usize::MAX),
        (usize::MAX, 1),
    ] {
        assert!(Degree::new(n, q, 64).is_err());
    }
}

#[test]
fn rows_and_slots_charge_every_salted_tree_and_the_wider_quotient() {
    for (budget, free, prefixes, extra, remaining) in [
        (Budget::l1a(), 972, 48 * 7, 48, 588),
        (Budget::l1b(), 409, 30 * 7, 30, 169),
        (Budget::l2(C16), 57, 6, 1, 50),
        (Budget::l2(C64), 29, 7, 1, 21),
        (Budget::l2(C128), 21, 7, 1, 13),
    ] {
        assert_eq!(
            (budget.free_before, budget.prefixes, budget.wider_quotient),
            (free, prefixes, extra)
        );
        assert_eq!(budget.remaining(0), Ok(remaining));
        assert_eq!(budget.remaining(remaining), Ok(0));
        assert_eq!(budget.remaining(remaining + 1), Err(Error::Budget));
        assert_eq!(budget.remaining(usize::MAX), Err(Error::Budget));
    }
}
