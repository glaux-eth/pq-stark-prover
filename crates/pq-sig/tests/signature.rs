use pq_field::P;
use pq_hash::keccak256;
use pq_sig::*;
use std::sync::LazyLock;

const MSG: [u8; 32] = [0xab; 32];
static VECTOR: LazyLock<(PublicKey, Signature)> = LazyLock::new(|| {
    let kp = keygen_from_seed([0x42; 32]);
    (kp.public_key, kp.sign(&MSG))
});
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn signature_vector() {
    let (pk, sig) = &*VECTOR;
    assert_eq!(
        hex(&pk.to_bytes()),
        "a23085eedbe3d93c8369c1078cf196e8f1722b3a43e71de55022504c45f328ccaa"
    );
    assert_eq!(
        hex(&keccak256(&sig.to_bytes())),
        "1b9b5349e726bc1d4ca662a504fab4269e4f07d00e06006b01b6b10619aa9527"
    );
    assert_eq!(PUBLIC_KEY_BYTES, 33);
    assert_eq!(SIGNATURE_BYTES, 7368);
    assert_eq!(PublicKey::from_bytes(&pk.to_bytes()).as_ref(), Ok(pk));
    assert_eq!(Signature::from_bytes(&sig.to_bytes()).as_ref(), Ok(sig));
    assert_eq!(verify_counting(pk, &MSG, sig), (Ok(()), 2042));
}

#[test]
fn reject_bad_encodings() {
    let (pk, sig) = &*VECTOR;
    for tag in [0xa1, 0] {
        let mut bytes = pk.to_bytes();
        bytes[0] = tag;
        assert_eq!(PublicKey::from_bytes(&bytes), Err(DecodeError::Tag));
    }
    for value in [P, u64::MAX] {
        for offset in [1, 9, 17, 25] {
            let mut bytes = pk.to_bytes();
            bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
            assert_eq!(
                PublicKey::from_bytes(&bytes),
                Err(DecodeError::NonCanonical)
            );
        }
        for offset in [0, 16, 224, 2720, 2728, 3240, 7360] {
            let mut bytes = sig.to_bytes();
            bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
            assert_eq!(
                Signature::from_bytes(&bytes),
                Err(DecodeError::NonCanonical)
            );
        }
    }
    for n in [0, 32, 34] {
        assert_eq!(PublicKey::from_bytes(&vec![0; n]), Err(DecodeError::Length));
    }
    for n in [0, 7367, 7369, 7376] {
        assert_eq!(Signature::from_bytes(&vec![0; n]), Err(DecodeError::Length));
    }
}

#[test]
fn reject_mutations() {
    let (pk, sig) = &*VECTOR;
    let mut msg = MSG;
    msg[31] ^= 1;
    assert!(verify(pk, &msg, sig).is_err());
    for i in [1, 17] {
        let mut bytes = pk.to_bytes();
        bytes[i] ^= 1;
        assert!(verify(&PublicKey::from_bytes(&bytes).unwrap(), &MSG, sig).is_err());
    }
    let mutate = |i: usize| {
        let mut bytes = sig.to_bytes();
        bytes[i] ^= 1;
        verify_counting(pk, &MSG, &Signature::from_bytes(&bytes).unwrap())
    };
    assert_eq!(mutate(0), (Err(VerifyError::ForsConstraint), 4));
    assert_eq!(mutate(2727), (Err(VerifyError::WotsSum), 181));
    for i in [16, 224, 2728, 3240, 7367] {
        assert!(mutate(i).0.is_err());
    }
    assert_eq!(mutate(7367), (Err(VerifyError::RootMismatch), 2042));
}
