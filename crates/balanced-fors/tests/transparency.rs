use balanced_fors::{Cap, Error, Layout, Message, Profile, ReplicaSet, Signature};
use lean_sphincs_core::{
    CallTag, DomainPad, PK_LEN, VERIFY_HASHES, VERIFY_PERMUTATIONS, keccak::hash256, verify,
    verify_with_trace,
};

fn schedule(pk: &[u8; PK_LEN], message: &Message, signature: &Signature) -> Vec<(CallTag, usize)> {
    assert_eq!(signature.len(), 6_772);
    assert!(verify(pk, message, signature));
    let calls = verify_with_trace(pk, message, signature)
        .unwrap()
        .permutations;
    assert_eq!(calls.len(), VERIFY_PERMUTATIONS);
    assert_eq!(calls.len(), 920);
    assert_eq!(
        calls.iter().filter(|p| p.block_index == 0).count(),
        VERIFY_HASHES
    );
    calls.into_iter().map(|p| (p.tag, p.block_index)).collect()
}

#[test]
fn occupied_candidates_preserve_the_verifier_schedule() {
    let layout = Layout::new(Profile::Standard, Cap::One, 1).unwrap();
    let mut keys = ReplicaSet::new([0; 32], layout);
    let pk = keys.public_key();
    let mut signer = keys.take(0).unwrap();
    let mut message = [0; 40];
    message[..8].copy_from_slice(b"CALSHR01");

    // Same test seed and message, with zero to four occupied candidates.
    let mut baseline = None;
    let mut occupied = Vec::new();
    for skips in 0..=4 {
        let mut fresh = ReplicaSet::new([0; 32], layout);
        let mut replica = fresh.take(0).unwrap();
        for previous in &occupied {
            assert_eq!(replica.allocate_slot_only(&message).unwrap(), *previous);
        }
        let signed = replica.sign(&message).unwrap();
        let allocation = signed.allocation;
        assert_eq!(allocation, signer.allocate_slot_only(&message).unwrap());
        assert_eq!(&signed.signature[..20], &allocation.randomizer);
        assert!(
            occupied.iter().all(
                |other| other.index != allocation.index && other.attempts < allocation.attempts
            )
        );
        occupied.push(allocation);
        assert_eq!(replica.occupied_slots(), skips + 1);

        let actual = schedule(&pk, &message, &signed.signature);
        if let Some(expected) = &baseline {
            assert_eq!(&actual, expected);
        } else {
            baseline = Some(actual);
        }
        let mut bad = signed.signature;
        for offset in [0, 20, 3760, 3764, bad.len() - 1] {
            bad[offset] ^= 1;
            assert!(!verify(&pk, &message, &bad));
            bad[offset] ^= 1;
        }
    }
}

// Keccak-256 of the full signatures in bernalli/balanced-fors#3's real_vectors.json.
// The STANDARD seed is zero and messages are 40-byte big-endian integers.
const VECTORS: [(usize, u64, &str); 6] = [
    (
        236_261,
        477,
        "0b5e1eac5483cb1cf6479834526c4bb36d606e4ab61f4730f84db9198a89eb70",
    ),
    (
        237_767,
        337,
        "b690949e048aad149b23ceeabd22f959022cdb53efd10f675a7b8614ec5ed571",
    ),
    (
        64_179,
        1427,
        "608c5c17eb6c15cd14bcd65ef7900344d24be053141d720f5a2004e52ee211f4",
    ),
    (
        294_162,
        3744,
        "0592a7ad4bf30a88f74e9e0833e8c88cb8173578c9317da70ea08548d2db892a",
    ),
    (
        733_394,
        5151,
        "40d2e960a433bc55e337882c2d1ffee3481f34b3a6f43c294f5b07a1bbfb2655",
    ),
    (
        794_075,
        5685,
        "de8686336f1ff50322c4adfd58c617a18082a8516992a1c24262d135d9b2befd",
    ),
];

#[test]
fn deterministic_signatures_across_parallel_replicas() {
    for count in [1, 4] {
        let layout = Layout::new(Profile::Standard, Cap::One, count).unwrap();
        let mut keys = ReplicaSet::new([0; 32], layout);
        let pk = keys.public_key();
        std::thread::scope(|scope| {
            for id in 0..count {
                let mut signer = keys.take(id).unwrap();
                assert!(matches!(keys.take(id), Err(Error::ReplicaTaken)));
                scope.spawn(move || {
                    let cases = if count == 1 { 0..2 } else { id + 2..id + 3 };
                    for n in cases {
                        let mut message = [0; 40];
                        message[39] = n as u8;
                        let signed = signer.sign(&message).unwrap();
                        let (index, attempts, digest) = VECTORS[n];
                        assert_eq!(signed.allocation.index, index);
                        assert_eq!(signed.allocation.attempts, attempts);
                        assert!(layout.range(id).unwrap().contains(&index));
                        let actual: String = hash256(&signed.signature, DomainPad::Keccak256)
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        assert_eq!(actual, digest);
                        schedule(&pk, &message, &signed.signature);
                    }
                });
            }
        });
        assert!(matches!(keys.take(0), Err(Error::ReplicaTaken)));
    }
}

#[test]
fn hedged_signatures_verify_and_retries_validate_the_hedge_length() {
    let layout = Layout::new(Profile::Standard, Cap::One, 1).unwrap();
    let mut keys = ReplicaSet::new([0; 32], layout);
    let mut signer = keys.take(0).unwrap();
    let message = [7; 40];
    let invalid_lengths = [0, 4, 20, 32];

    for len in invalid_lengths {
        assert_eq!(
            signer.sign_hedged(&message, &[0x5a; 32][..len]),
            Err(Error::InvalidHedgeLength)
        );
    }
    assert_eq!(signer.occupied_slots(), 0);

    let signed = signer.sign_hedged(&message, &[0x5a; 19]).unwrap();
    assert_eq!(&signed.signature[..20], &signed.allocation.randomizer);
    assert!(signed.allocation.attempts > 0);
    schedule(&keys.public_key(), &message, &signed.signature);

    for len in invalid_lengths {
        assert_eq!(
            signer.sign_hedged(&message, &[0x5a; 32][..len]),
            Err(Error::InvalidHedgeLength)
        );
    }
    let retry = signer.sign_hedged(&message, &[0xa5; 19]).unwrap();
    assert_eq!(retry.signature, signed.signature);
    assert_eq!(retry.allocation.attempts, 0);
    assert_eq!(signer.occupied_slots(), 1);
}
