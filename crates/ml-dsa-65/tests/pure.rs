#![forbid(unsafe_code)]
use ml_dsa_65::*;

const MSG: &[u8] = b"approve";
const CTX: &[u8] = b"quorum";
const H: usize = SIG_LEN - OMEGA - K;
const ENDS: usize = SIG_LEN - K;

fn fixture() -> (PublicKey, Signature) {
    let (pk, sk) = keygen(&[42; 32]);
    let sig = sign(&sk, MSG, CTX).unwrap();
    assert!(verify(&pk, MSG, CTX, &sig));
    (pk, sig)
}

#[test]
fn deterministic_round_trips() {
    for byte in [0, 1, 255] {
        let (pk, sk) = keygen(&[byte; 32]);
        let encoded = sk.to_bytes();
        let recovered = SecretKey::from_bytes(&encoded).unwrap();
        assert_eq!(encoded, recovered.to_bytes());
        for (msg, ctx) in [
            (&b""[..], &b""[..]),
            (MSG, CTX),
            (&[0; 32], &[0, 255]),
            (&[0x5a; 4096], &[0xa5; 255]),
        ] {
            let sig = sign(&sk, msg, ctx).unwrap();
            assert_eq!(sig, sign(&recovered, msg, ctx).unwrap());
            assert!(verify(&pk, msg, ctx, &sig));
        }
    }
}

#[test]
fn malformed_secret_encoding() {
    let mut bytes = keygen(&[0; 32]).1.to_bytes();
    assert!(SecretKey::from_bytes(&bytes[1..]).is_none());
    bytes[128] |= 15;
    assert!(SecretKey::from_bytes(&bytes).is_none());
}

#[test]
fn reject_oversize_context() {
    let (pk, sk) = keygen(&[0; 32]);
    let sig = sign(&sk, MSG, b"").unwrap();
    assert_eq!(sign(&sk, MSG, &[0; 256]), Err(SignError::ContextTooLong));
    assert!(!verify(&pk, MSG, &[0; 256], &sig));
}

#[test]
fn bind_message_context_and_key() {
    let (pk, sig) = fixture();
    assert!(!verify(&pk, b"reject", CTX, &sig));
    assert!(!verify(&pk, MSG, b"quorUm", &sig));
    assert!(!verify(&pk, b"mapprove", b"quoru", &sig));
    assert!(!verify(&keygen(&[43; 32]).0, MSG, CTX, &sig));
}

#[test]
fn exact_lengths() {
    let (pk, sig) = fixture();
    let mut longer = pk.to_vec();
    longer.push(0);
    for bad in [&[][..], &pk[1..], &longer] {
        assert!(!verify(bad, MSG, CTX, &sig));
    }
    let mut longer = sig.to_vec();
    longer.push(0);
    for bad in [&[][..], &sig[1..], &longer] {
        assert!(!verify(&pk, MSG, CTX, bad));
    }
}

#[test]
fn tampered_challenge_and_response() {
    let (pk, sig) = fixture();
    for index in [0, CHALLENGE_LEN - 1, CHALLENGE_LEN, H - 1] {
        let mut bad = sig;
        bad[index] ^= 1;
        assert!(verify_counted(&pk, MSG, CTX, &bad).is_none());
    }
}

#[test]
fn reject_norm_equality_on_both_sides() {
    let (pk, mut sig) = fixture();
    for z in [GAMMA1 - BETA, BETA - GAMMA1, GAMMA1, 1 - GAMMA1] {
        // BitPack stores gamma1 - z in the low 20 bits.
        let [a, b, c, _] = (GAMMA1 - z).to_le_bytes();
        sig[48] = a;
        sig[49] = b;
        sig[50] = (sig[50] & 0xf0) | c;
        assert!(!verify(&pk, MSG, CTX, &sig));
    }
}

#[test]
fn reject_duplicate_and_unsorted_hints() {
    let (pk, sig) = fixture();
    let mut start = H;
    for &end in &sig[ENDS..] {
        if H + end as usize >= start + 2 {
            let mut bad = sig;
            bad.swap(start, start + 1);
            assert!(!verify(&pk, MSG, CTX, &bad));
            bad[start] = bad[start + 1];
            assert!(!verify(&pk, MSG, CTX, &bad));
            return;
        }
        start = H + end as usize;
    }
    panic!("expected a polynomial with at least two hints");
}

#[test]
fn reject_hint_overflow_and_decreasing_offsets() {
    let (pk, mut sig) = fixture();
    sig[ENDS] = (OMEGA + 1) as u8;
    assert!(!verify(&pk, MSG, CTX, &sig));
    sig[ENDS] = 1;
    sig[ENDS + 1] = 0;
    assert!(!verify(&pk, MSG, CTX, &sig));
}

#[test]
fn reject_nonzero_hint_padding() {
    let (pk, mut sig) = fixture();
    assert!((sig[SIG_LEN - 1] as usize) < OMEGA);
    sig[ENDS - 1] = 1;
    assert!(!verify(&pk, MSG, CTX, &sig));
}
