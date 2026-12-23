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

// Keccak-256 of each complete reference signature for the zero STANDARD seed.
// Messages are 40-byte big-endian integers. The first two use vanilla selection.
const VECTORS: [(usize, u64, &str); 6] = [
    (
        39840,
        587,
        "16ca13e956bd41c83ea7aefbb528b0581d11e0d0afb1a4c4be22d9ba742f3b35",
    ),
    (
        301143,
        105,
        "ee40b4fc16c46f95e800ae7e904b0d282d6d82b5602f3f06fc8f81d841ad4728",
    ),
    (
        121411,
        4508,
        "8717e59b8def03ff7b8e56769bae8d4d89f79cc5db20f8c7d2747214e6377558",
    ),
    (
        327861,
        1174,
        "3e72e4441efcc9aa156edf893c0ebdf55627bce50cc7c956689e3852f476d3f0",
    ),
    (
        670765,
        10253,
        "8d4e684cfed7457742bfafcb223a6a8825ff06dea2663cb7156dd9d9d615b24c",
    ),
    (
        797069,
        2393,
        "a45c310547fd69dad5f4fb87f96a30d19e952ad4d041ee68aec37e4deef8561c",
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
