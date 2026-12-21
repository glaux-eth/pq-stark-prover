#![forbid(unsafe_code)]
use pq_field::{Fp, P};
use pq_hash::{GenericMerkleTree, K384, K384Tag, Poseidon2K384, Poseidon2W12, Poseidon2W12Sponge};
use quorum_zk::{Capacity, Error, Layer, LeafDomain, LeafHasher, ProofRng, Tree};

fn check_roots<H: LeafHasher>(layer: Layer, tree: Tree) {
    let domain = LeafDomain::new(layer, tree).unwrap();
    let row = vec![Fp::ONE; domain.width()];
    let rows = vec![row.clone(); 8];
    let fixed = GenericMerkleTree::<H>::new(&rows).unwrap().root();
    let commit = |byte| {
        let key = ProofRng::from_seed(layer, 4, [byte; 32])
            .leaves(tree)
            .unwrap();
        let hashes = (0..8).map(|i| key.hash::<H>(i, &row).unwrap()).collect();
        (key, GenericMerkleTree::<H>::from_hashes(hashes).unwrap())
    };
    let (a, t) = commit(1);
    let (b, other) = commit(2);
    assert_ne!(a.blinding(3), b.blinding(3));
    assert_ne!(t.root(), other.root());
    assert_ne!(t.root(), fixed);
    assert_eq!(commit(1).1.root(), t.root());
    assert_eq!(GenericMerkleTree::<H>::new(&rows).unwrap().root(), fixed);
    let path = t.open(3).unwrap();
    let verify = |index, blinding, payload: &[Fp]| {
        domain.verify(t.root(), 8, index, blinding, payload, &path)
    };
    assert_eq!(verify(3, a.blinding(3), &row), Ok(()));
    assert_eq!(verify(3, b.blinding(3), &row), Err(Error::Authentication));
    assert!(verify(2, a.blinding(3), &row).is_err());
    assert!(verify(8, a.blinding(3), &row).is_err());
    assert_eq!(verify(3, a.blinding(3), &row[1..]), Err(Error::Shape));
    assert_ne!(
        domain.hash::<H>(2, a.blinding(3), &row),
        domain.hash::<H>(3, a.blinding(3), &row)
    );
}

#[test]
fn all_private_trees_salted_fixed_trees_unchanged() {
    fn check<H: LeafHasher>(layer: Layer) {
        check_roots::<H>(layer, Tree::Main);
        if layer != Layer::L2 {
            check_roots::<H>(layer, Tree::Auxiliary);
        }
        check_roots::<H>(layer, Tree::Quotient);
        for i in 0..layer.folds().len() {
            check_roots::<H>(layer, Tree::Fri(i as u8));
        }
    }
    check::<Poseidon2W12>(Layer::L0);
    check::<Poseidon2W12>(Layer::L1a);
    check::<Poseidon2K384>(Layer::L1b(Capacity::C16));
    check::<K384>(Layer::L2);
}

#[test]
fn poseidon_six_word_prefix_and_standard_padding() {
    let domain = LeafDomain::new(Layer::L0, Tree::Fri(0)).unwrap();
    let words = [1, 2, 3, 4].map(Fp::from);
    let blinding = words
        .map(Fp::to_be_bytes)
        .as_flattened()
        .try_into()
        .unwrap();
    let row = [Fp::ONE; 24];
    let mut sponge = Poseidon2W12Sponge::new(domain.tag());
    sponge.absorb(&[Fp::from(7), Fp::from(24)]);
    sponge.absorb(&words);
    sponge.absorb(&row);
    let expected = sponge.finish();
    assert_eq!(domain.hash::<Poseidon2W12>(7, blinding, &row), Ok(expected));
    let mut invalid = blinding;
    invalid[24..].copy_from_slice(&P.to_be_bytes());
    assert_eq!(
        domain.hash::<Poseidon2W12>(7, invalid, &row),
        Err(Error::Salt)
    );
    for (layer, tree) in [(Layer::L0, Tree::Fri(1)), (Layer::L1a, Tree::Fri(0))] {
        let other = LeafDomain::new(layer, tree).unwrap();
        assert_ne!(
            other.hash::<Poseidon2W12>(7, blinding, &row).unwrap(),
            expected
        );
    }
}

#[test]
fn k384_prefix_is_48_bytes_and_accepts_raw_blinding() {
    let domain = LeafDomain::new(Layer::L2, Tree::Quotient).unwrap();
    let blinding: [u8; 32] = std::array::from_fn(|_| 0xff);
    let row = [Fp::from(5); 27];
    let mut preimage = domain.tag().to_be_bytes().to_vec();
    preimage.extend(13u32.to_be_bytes());
    preimage.extend(27u64.to_be_bytes());
    preimage.extend(blinding);
    assert_eq!(preimage.len(), 48);
    preimage.extend(row.map(Fp::to_be_bytes).as_flattened());
    assert_eq!(
        domain.hash::<K384>(13, blinding, &row),
        Ok(K384::hash(K384Tag::Leaf, &preimage))
    );
    assert!(domain.hash::<Poseidon2W12>(13, blinding, &row).is_err());
    assert!(LeafDomain::new(Layer::L2, Tree::Auxiliary).is_err());
    assert!(LeafDomain::new(Layer::L2, Tree::Fri(3)).is_err());
}

#[test]
fn openings_serialize_a_single_blinding_before_each_unique_payload() {
    let mut rng = ProofRng::from_seed(Layer::L2, 0, [12; 32]);
    let key = rng.leaves(Tree::Quotient).unwrap();
    let a = [Fp::ZERO; 27];
    let b = [Fp::ONE; 27];
    let encoded = key.encode_openings(&[(9, &b), (1, &a), (9, &b)]).unwrap();
    let mut expected = Vec::new();
    for (i, row) in [(1, a), (9, b)] {
        expected.extend(key.blinding(i));
        expected.extend(row.map(Fp::to_be_bytes).as_flattened());
    }
    assert_eq!(encoded.len(), 2 * 248);
    assert_eq!(encoded, expected);
    assert_eq!(key.encode_openings(&[(1, &a), (1, &b)]), Err(Error::Shape));
    assert_eq!(key.encode_openings(&[(1, &a[1..])]), Err(Error::Shape));
}

#[test]
fn entropy_failure_is_fatal_and_blindings_are_independent() {
    assert!(ProofRng::from_entropy(Layer::L0, 2, &[1; 31][..]).is_err());
    let fresh = || {
        ProofRng::new(Layer::L0, 2)
            .unwrap()
            .leaves(Tree::Main)
            .unwrap()
            .blinding(0)
    };
    assert_ne!(fresh(), fresh());
    let derive_blinding = |layer, slot, tree, i| {
        ProofRng::from_seed(layer, slot, [42; 32])
            .leaves(tree)
            .unwrap()
            .blinding(i)
    };
    let mut rng = ProofRng::from_entropy(Layer::L0, 2, &[42; 32][..]).unwrap();
    let key = rng.leaves(Tree::Main).unwrap();
    let a = key.blinding(0);
    assert_eq!(a, derive_blinding(Layer::L0, 2, Tree::Main, 0));
    assert_ne!(a, key.blinding(1));
    assert_eq!(a, key.blinding(0));
    assert_ne!(a, rng.leaves(Tree::Main).unwrap().blinding(0));
    assert_ne!(a, derive_blinding(Layer::L1a, 2, Tree::Main, 0));
    assert_ne!(a, derive_blinding(Layer::L0, 3, Tree::Main, 0));
    assert_ne!(a, derive_blinding(Layer::L0, 2, Tree::Auxiliary, 0));
    assert_ne!(
        derive_blinding(Layer::L0, 2, Tree::Fri(0), 0),
        derive_blinding(Layer::L0, 2, Tree::Fri(1), 0)
    );
}
