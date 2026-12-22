use lean_sphincs_recursion::bridge_gate::*;
use pq_field::Fp;
use pq_hash::{Poseidon2W12, StarkHasher, keccak256};
use stark_core::Error;

fn fixture() -> [Leaf; N] {
    core::array::from_fn(|i| Leaf {
        scheme_id: 1 + (i % 2) as u8,
        pk_hash: [i as u8 + 1; 32],
        msg_hash: [i as u8 + 17; 32],
    })
}

// Independent, level-order reference using the native Merkle primitives.
fn reference(leaves: &[Leaf; N]) -> Roots {
    let mut level = leaves.map(|leaf| {
        let bytes = leaf.encode();
        let words: Vec<_> = bytes
            .chunks(7)
            .map(|chunk| {
                let mut word = [0; 8];
                word[8 - chunk.len()..].copy_from_slice(chunk);
                Fp::from_canonical_checked(u64::from_be_bytes(word)).unwrap()
            })
            .collect();
        Roots {
            k: keccak256(&bytes),
            p: Poseidon2W12::hash_leaf(&words),
        }
    });
    let mut n = N;
    while n > 1 {
        n /= 2;
        for i in 0..n {
            let (left, right) = (level[i * 2], level[i * 2 + 1]);
            level[i] = Roots {
                k: keccak256(&[left.k, right.k].concat()),
                p: Poseidon2W12::hash_pair(left.p, right.p),
            };
        }
    }
    level[0]
}

#[test]
fn heterogeneous_bridge() {
    let leaves = fixture();
    let expected = reference(&leaves);
    // Shared with bridge-evm/test/BridgeGate.t.sol.
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(&expected.k),
        "f4b4c4476deef3822facd3e5cabb4dfa86538c4852df52fbb8bca0334376d5f5"
    );
    assert_eq!(
        hex(&expected.poseidon_bytes()),
        "768f19de6853cc0e8305f10f6845df851474131c8e820cfd13bc0d2605a21e843f99e24882b9fa2b2a9fb58ee794d031"
    );
    let (roots, mut proof) = prove(&leaves).unwrap();
    assert_eq!(roots, expected);
    verify(&expected, &proof).unwrap();
    eprintln!("bridge proof bytes={}", proof.to_bytes().len());

    let mut swapped = leaves;
    swapped.swap(0, 7);
    let swapped_k = reference(&swapped).k;
    assert_ne!(swapped_k, roots.k);
    assert!(
        verify(
            &Roots {
                k: swapped_k,
                ..roots
            },
            &proof
        )
        .is_err()
    );
    for field in 0..3 {
        let mut bad = leaves;
        match field {
            0 => bad[2].scheme_id ^= 1,
            1 => bad[2].pk_hash[0] ^= 1,
            _ => bad[2].msg_hash[31] ^= 1,
        }
        if field == 0 {
            assert!(matches!(prove(&bad), Err(Error::Witness)));
        }
        let changed = reference(&bad);
        assert_ne!(changed.k, roots.k);
        assert_ne!(changed.p, roots.p);
        assert!(
            verify(
                &Roots {
                    k: changed.k,
                    ..roots
                },
                &proof
            )
            .is_err()
        );
        assert!(
            verify(
                &Roots {
                    p: changed.p,
                    ..roots
                },
                &proof
            )
            .is_err()
        );
    }
    proof.queries[0].main.row[0] += Fp::ONE;
    assert!(verify(&roots, &proof).is_err());
}

#[test]
fn permutation_budget() {
    for (n, keccak, poseidon, padded_rows) in [
        (8, 15, 23, 512),
        (256, 511, 767, 16384),
        (512, 1023, 1535, 32768),
        (1024, 2047, 3071, 65536),
        (4096, 8191, 12287, 262144),
    ] {
        assert_eq!(
            cost(n).unwrap(),
            Cost {
                keccak,
                poseidon,
                padded_rows
            }
        );
    }
    for n in [0, 1, 7, usize::MAX / 2 + 1] {
        assert_eq!(cost(n), Err(Error::Shape));
    }
}
