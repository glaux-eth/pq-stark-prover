use lean_sphincs_recursion::*;
use pq_hash::keccak256;

#[test]
fn canonical_batch_and_public_tail() {
    let a = ([1; 40], [2; 40]);
    let b = ([3; 40], [4; 40]);
    let pad = DomainPad::Keccak256;
    let batch = BatchStatement {
        pad,
        pairs: &[a, b],
    };
    let mut expected = b"glaux.lean_sphincs.scheme2.batch.v1".to_vec();
    expected.extend([2, 1]);
    expected.extend(2u64.to_be_bytes());
    for (pk, msg) in [a, b] {
        expected.extend(keccak256(&[pk, msg].concat()));
    }
    assert_eq!(batch.encode(), expected);
    assert_eq!(batch.public_inputs_hash(), keccak256(&expected));
    let hash = batch.public_inputs_hash();
    for pairs in [&[b, a][..], &[a, b, b], &[a, (a.0, b.1)], &[a, (b.0, a.1)]] {
        assert_ne!(BatchStatement { pad, pairs }.public_inputs_hash(), hash);
    }
    assert_ne!(
        BatchStatement {
            pad: DomainPad::Shake256,
            ..batch
        }
        .public_inputs_hash(),
        hash
    );
    let public = batch.padded_words::<4>().unwrap();
    assert_eq!(public.len(), 56 * 4);
    assert_eq!(&public[..14], &lean_sphincs_air::public_words(&a.0, &a.1));
    for &chunk in public[14..].as_chunks::<14>().0 {
        assert_eq!(chunk, lean_sphincs_air::public_words(&b.0, &b.1));
    }
    assert!(
        BatchStatement { pad, pairs: &[] }
            .padded_words::<4>()
            .is_err()
    );
    assert!(
        BatchStatement {
            pad,
            pairs: &[a; 17]
        }
        .padded_words::<4>()
        .is_err()
    );
}
