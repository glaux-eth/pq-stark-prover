use lean_sphincs_recursion::*;
use pq_field::Fp;
use stark_core::{Air, Error, Proof};

#[test]
fn separate_key_prefixes() {
    let mut prefixes = Vec::new();
    for pad in [DomainPad::Keccak256, DomainPad::Shake256] {
        let a = Profile::Initial.key(pad);
        let b = Profile::Recursive.key(pad);
        assert_eq!(a.root, b.root);
        for profile in [Profile::Initial, Profile::Recursive] {
            let prefix = profile.prefix(pad).unwrap().state();
            assert!(!prefixes.contains(&prefix));
            prefixes.push(prefix);
        }
    }
}

#[test]
fn separate_l1a_domains() {
    assert_eq!(
        InitialL1a::DOMAIN,
        b"glaux.lean_sphincs.scheme2.initial_l1a.v1"
    );
    assert_eq!(L1a::DOMAIN, b"glaux.lean_sphincs.scheme2.l1a.v1");
    let key = L1a::key(DomainPad::Keccak256);
    assert_ne!(
        key.prefix::<InitialL1a>().unwrap().state(),
        key.prefix::<L1a>().unwrap().state()
    );
}

#[test]
fn batch_rejects_mismatched_keys_before_proof_shape() {
    // A matching key pair reaches check_shape. A substituted key must
    // fail earlier, even when every dimension of the key is correct.
    let synthetic_pow = u64::from(std::process::id());
    let proof = Proof {
        main: [Fp::ZERO; 6],
        aux: None,
        quotient: [Fp::ZERO; 6],
        ood: vec![],
        fri: vec![],
        final_poly: vec![],
        nonce: synthetic_pow,
        queries: vec![],
    };
    use DomainPad::{Keccak256, Shake256};
    for (pad, other) in [(Keccak256, Shake256), (Shake256, Keccak256)] {
        let batch = BatchStatement {
            pad,
            pairs: &[([1; 40], [2; 40])],
        };
        let a = L1a::key(pad);
        let wrong_a = L1a::key(other);
        assert!(matches!(
            L1b::<4>::new(pad, &wrong_a),
            Err(Error::Parameters)
        ));
        let b = L1b::<4>::key(pad).unwrap();
        let replay = |a: &_, b: &_| L2Statement::replay::<4>(&batch, a, b, &proof).err();
        assert_eq!(replay(&a, &b), Some(Error::Shape));
        assert_eq!(replay(&wrong_a, &b), Some(Error::Parameters));
        assert_eq!(
            replay(&a, &L1b::<4>::key(other).unwrap()),
            Some(Error::Parameters)
        );
        for other_size in [L1b::<16>::key(pad).unwrap(), L1b::<32>::key(pad).unwrap()] {
            assert_eq!(
                replay(
                    &a,
                    &stark_core::Key {
                        root: other_size.root,
                        ..b
                    }
                ),
                Some(Error::Parameters)
            );
        }
        assert!(L1b::<8>::key(pad).is_err());
    }
}

#[test]
#[ignore = "rebuilds eight fixed commitments"]
fn recompute_recursive_keys() {
    fn check_parent<const M: usize>(pad: DomainPad) {
        let air = L1b::<M>::new(pad, &L1a::key(pad)).unwrap();
        let actual = air.preprocess().unwrap().key();
        assert_eq!(
            actual.root,
            L1b::<M>::key(pad).unwrap().root,
            "{pad:?}, M={M}"
        );
    }
    for pad in [DomainPad::Keccak256, DomainPad::Shake256] {
        let actual = L1a::new(pad).unwrap().preprocess().unwrap().key();
        assert_eq!(actual.root, L1a::key(pad).root, "{pad:?}");
        check_parent::<4>(pad);
        check_parent::<16>(pad);
        check_parent::<32>(pad);
    }
}
