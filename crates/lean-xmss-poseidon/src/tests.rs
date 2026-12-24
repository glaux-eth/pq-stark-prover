use super::*;
use koalabear::{DIAG_16, DIAG_24, KoalaBear, P, WIDTH_16, WIDTH_24, external};

const SEED: [u8; 32] = [0x11; 32];
const MESSAGE: [u8; 32] = [0x42; 32];
const FIRST: u32 = 0xa5a5_a5a0;

/// Flip the low bit of the last word that ends at byte `end`.
fn flip<P: Profile>(signature: &Signature<P>, end: usize) -> Signature<P> {
    let mut bytes = signature.to_bytes();
    bytes[end - 1] ^= 1;
    Signature::from_bytes(&bytes, signature.path.len() as u32).unwrap()
}

fn round_trip<P: Profile>(pk: PublicKey<P>, signature: &Signature<P>) {
    let bytes = signature.to_bytes();
    assert_eq!(bytes.len(), Signature::<P>::encoded_len(pk.height));
    let decoded = Signature::<P>::from_bytes(&bytes, pk.height);
    assert_eq!(decoded.as_ref(), Some(signature));
    assert!(Signature::<P>::from_bytes(&bytes[1..], pk.height).is_none());
    assert!(Signature::<P>::from_bytes(&bytes, pk.height - 1).is_none());
    let mut noncanonical = bytes;
    let first_word = 4..4 + <P::Randomness as Words>::BYTES;
    noncanonical[first_word].fill(0xff);
    assert!(Signature::<P>::from_bytes(&noncanonical, pk.height).is_none());

    let bytes = pk.to_bytes();
    assert_eq!(bytes.len(), PublicKey::<P>::LEN);
    assert_eq!(PublicKey::from_bytes(&bytes, pk.height), Some(pk));
    assert!(PublicKey::<P>::from_bytes(&bytes, 0).is_none());
    assert!(PublicKey::<P>::from_bytes(&bytes, 33).is_none());
    assert!(PublicKey::<P>::from_bytes(&bytes[1..], pk.height).is_none());
}

fn rejects_tampering<P: Profile>(pk: PublicKey<P>, signature: &Signature<P>) {
    let mut message = MESSAGE;
    message[31] ^= 1;
    assert!(verify(&pk, &message, signature).is_err());

    let mut other = signature.clone();
    other.epoch ^= 1;
    assert!(verify(&pk, &MESSAGE, &other).is_err());

    // Valid digits, so a changed node can only surface at the root.
    let node = <P::Digest as Words>::BYTES;
    let chains = 4 + <P::Randomness as Words>::BYTES;
    let path = chains + DIMENSION * node;
    let total = Signature::<P>::encoded_len(pk.height);
    for end in [chains + node, path, path + node, total] {
        let changed = flip(signature, end);
        assert_eq!(verify(&pk, &MESSAGE, &changed), Err(VerifyError::Root));
    }

    let mut wrong = pk;
    wrong.height -= 1;
    let result = verify(&wrong, &MESSAGE, signature);
    assert_eq!(result, Err(VerifyError::Shape));
    // Another root with the same parameter.
    wrong = pk;
    wrong.root = signature.chains[0];
    let result = verify(&wrong, &MESSAGE, signature);
    assert_eq!(result, Err(VerifyError::Root));
}

fn full_window<P: Profile>(height: u32, leaf: u32) {
    let (pk, mut key) = keygen::<P>(&SEED, height).unwrap();
    assert_eq!(key.public_key(), pk);
    let last = (1 << height) - 1;
    for epoch in [0, 1, 5, last - 1, last] {
        let signature = key.sign(epoch, &MESSAGE).unwrap();
        let expected = Counts {
            message: 1,
            chain: VERIFIER_STEPS,
            leaf,
            tree: height,
        };
        assert_eq!(verify_counted(&pk, &MESSAGE, &signature), Ok(expected));
        round_trip(pk, &signature);
        if epoch == 5 {
            rejects_tampering(pk, &signature);
        }
    }
    assert_eq!(key.sign(last + 1, &MESSAGE), Err(SignError::OutsideWindow));
}

fn partial_window<P: Profile>(leaf: u32) {
    let (pk, mut key) = keygen_window::<P>(&SEED, 32, FIRST, 3).unwrap();
    let signature = key.sign(FIRST + 5, &MESSAGE).unwrap();
    let counts = verify_counted(&pk, &MESSAGE, &signature).unwrap();
    assert_eq!(counts.total(), 1 + 122 + leaf + 32);
    round_trip(pk, &signature);
    rejects_tampering(pk, &signature);
    for epoch in [FIRST - 1, FIRST + 8] {
        assert_eq!(key.sign(epoch, &MESSAGE), Err(SignError::OutsideWindow));
    }
}

fn state_discipline<P: Profile>() {
    let (pk, mut key) = keygen::<P>(&SEED, 4).unwrap();
    key.sign(3, &MESSAGE).unwrap();
    assert_eq!(key.next_epoch(), 4);
    // Equal, earlier and skipped epochs are all spent.
    for epoch in [3, 2, 0] {
        assert_eq!(key.sign(epoch, &[0; 32]), Err(SignError::EpochReused));
    }
    // The callback sees the new counter before any signature exists.
    let mut stored = 0;
    let signature = key.sign_durable(7, &MESSAGE, |next| {
        stored = next;
        true
    });
    assert_eq!(verify(&pk, &MESSAGE, &signature.unwrap()), Ok(()));
    assert_eq!(stored, 8);
    // A failed write spends the epoch too.
    let failed = key.sign_durable(8, &MESSAGE, |_| false);
    assert_eq!(failed, Err(SignError::NotPersisted));
    assert_eq!(key.sign(8, &MESSAGE), Err(SignError::EpochReused));

    // Regeneration resets the counter. Restoring it closes the gap.
    let (_, mut restored) = keygen::<P>(&SEED, 4).unwrap();
    restored.advance_to(9);
    restored.advance_to(1);
    assert_eq!(restored.sign(8, &MESSAGE), Err(SignError::EpochReused));
    assert!(restored.sign(9, &MESSAGE).is_ok());
}

fn wrong_target_sum<P: Profile>() {
    let (pk, key) = keygen::<P>(&SEED, 3).unwrap();
    // Every chain value is genuine. Only the digit sum is wrong.
    for sum in [TARGET_SUM - 1, TARGET_SUM + 1] {
        let signature = key.sign_where(2, &MESSAGE, |s| s == sum).unwrap();
        assert_eq!(
            verify(&pk, &MESSAGE, &signature),
            Err(VerifyError::TargetSum)
        );
    }
    let mut outside = key.sign_where(2, &MESSAGE, |s| s == TARGET_SUM).unwrap();
    assert_eq!(verify(&pk, &MESSAGE, &outside), Ok(()));
    outside.epoch = 8;
    assert_eq!(verify(&pk, &MESSAGE, &outside), Err(VerifyError::Epoch));
}

#[test]
fn koalabear_full_windows() {
    full_window::<Eip8310KoalaBear>(8, 25);
    full_window::<Eip8310KoalaBear>(10, 25);
}

#[test]
fn goldilocks_full_windows() {
    full_window::<GoldilocksPoseidon2W12>(8, 48);
    full_window::<GoldilocksPoseidon2W12>(10, 48);
}

#[test]
fn height_32_windows() {
    partial_window::<Eip8310KoalaBear>(25);
    partial_window::<GoldilocksPoseidon2W12>(48);
}

#[test]
fn one_time_state() {
    state_discipline::<Eip8310KoalaBear>();
    state_discipline::<GoldilocksPoseidon2W12>();
}

#[test]
fn target_sum_is_enforced() {
    wrong_target_sum::<Eip8310KoalaBear>();
    wrong_target_sum::<GoldilocksPoseidon2W12>();
}

#[test]
fn wire_sizes() {
    assert_eq!(VERIFIER_STEPS, 122);
    assert_eq!(PublicKey::<Eip8310KoalaBear>::LEN, 52);
    assert_eq!(PublicKey::<GoldilocksPoseidon2W12>::LEN, 56);
    let sizes = [8, 10, 32].map(|h| {
        (
            Signature::<Eip8310KoalaBear>::encoded_len(h),
            Signature::<GoldilocksPoseidon2W12>::encoded_len(h),
        )
    });
    assert_eq!(sizes, [(1760, 1756), (1824, 1820), (2528, 2524)]);
}

#[test]
fn keygen_limits() {
    type G = GoldilocksPoseidon2W12;
    for height in [0, 33] {
        assert_eq!(keygen::<G>(&SEED, height).err(), Some(KeygenError::Height));
    }
    // Unaligned, too large for the tree, over the memory cap, past the lifetime.
    for (height, first, log) in [(10, 1, 1), (3, 0, 4), (32, 0, 21), (4, 16, 0)] {
        assert_eq!(
            keygen_window::<G>(&SEED, height, first, log).err(),
            Some(KeygenError::Window)
        );
    }
}

#[test]
fn message_packing_is_injective_per_bit() {
    let zero = message_words(&[0; 32]);
    for bit in 0..256 {
        let mut message = [0; 32];
        message[bit / 8] = 1 << (bit % 8);
        let words = message_words(&message);
        let changed = words.iter().zip(&zero).filter(|(a, b)| a != b).count();
        assert_eq!(changed, 1);
        let value = words[bit / 56].as_u64();
        assert_eq!(value, 1 << (bit % 56));
    }
}

#[test]
fn tweak_fields_do_not_overlap() {
    let max = u32::MAX;
    let chain = tweak::chain(max, 255, 255) - tweak::CHAIN;
    let message = tweak::message(32, max) - tweak::MESSAGE;
    let tree = tweak::tree(32, max) - tweak::TREE;
    assert_eq!(chain, 0xffff_ffff_ffff);
    assert_eq!(message, (32 << 48) + (0xffff_ffff << 16));
    assert_eq!(tree, (32 << 40) + 0xffff_ffff);
    assert!(tweak::leaf(max) < tweak::TREE && tweak::tree(32, max) < 1 << 59);
}

fn inverse(x: KoalaBear) -> KoalaBear {
    let (mut base, mut exponent, mut out) = (x, P - 2, KoalaBear::ONE);
    while exponent != 0 {
        if exponent & 1 == 1 {
            out = out * base;
        }
        base = base * base;
        exponent >>= 1;
    }
    out
}

/// `det(J + D) = prod(d) (1 + sum(1/d))`. Distinct entries also rule out an
/// eigenvector with a zero first lane, so no invariant subspace avoids the S-box.
fn check_diagonal(diagonal: &[KoalaBear]) {
    let mut sum = KoalaBear::ONE;
    for (i, &d) in diagonal.iter().enumerate() {
        assert_ne!(d, KoalaBear::ZERO);
        assert!(!diagonal[..i].contains(&d));
        assert_eq!(d * inverse(d), KoalaBear::ONE);
        sum += inverse(d);
    }
    assert_ne!(sum, KoalaBear::ZERO);
}

fn check_external<const W: usize>() {
    const M4: [[u32; 4]; 4] = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
    for column in 0..W {
        let mut state = [KoalaBear::ZERO; W];
        state[column] = KoalaBear::ONE;
        external(&mut state);
        for (row, value) in state.into_iter().enumerate() {
            let scale = if row / 4 == column / 4 { 2 } else { 1 };
            assert_eq!(value.as_u32(), scale * M4[row % 4][column % 4]);
        }
    }
}

#[test]
fn koalabear_reference_permutation() {
    assert_eq!(P, (1 << 31) - (1 << 24) + 1);
    // Cubing is a bijection exactly when 3 does not divide P - 1.
    assert_ne!((P - 1) % 3, 0);
    let max = KoalaBear::from_canonical_checked(P - 1).unwrap();
    assert!(KoalaBear::from_canonical_checked(P).is_none());
    assert_eq!(max * max, KoalaBear::ONE);
    assert_eq!(max + KoalaBear::ONE, KoalaBear::ZERO);

    check_diagonal(&DIAG_16);
    check_diagonal(&DIAG_24);
    // DIAG[3] is one half.
    assert_eq!(DIAG_16[3] + DIAG_16[3], KoalaBear::ONE);
    check_external::<16>();
    check_external::<24>();

    // The two widths draw independent constants.
    assert_ne!(WIDTH_16.initial[0][..], WIDTH_24.initial[0][..16]);
    let mut zero = [KoalaBear::ZERO; 24];
    let mut one = zero;
    one[23] = KoalaBear::ONE;
    WIDTH_24.permute(&mut zero);
    WIDTH_24.permute(&mut one);
    assert!(zero.iter().zip(&one).all(|(a, b)| a != b));
}
