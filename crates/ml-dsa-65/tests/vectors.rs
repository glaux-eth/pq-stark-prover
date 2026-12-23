#![forbid(unsafe_code)]
use ml_dsa_65::{
    keygen_internal,
    shake::{shake128, shake256},
    sign, verify,
};

fn hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn fips202_empty() {
    assert_eq!(
        shake128::<64>(b""),
        hex(concat!(
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"
        ))
    );
    assert_eq!(
        shake256::<64>(b""),
        hex(concat!(
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
            "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        ))
    );
}

#[test]
fn fips202_multiblock_absorb_and_squeeze() {
    let a = [0xa3; 200];
    assert_eq!(
        shake128::<512>(&a)[480..],
        hex::<32>("44c9fb359fd56ac0a9a75a743cff6862f17d7259ab075216c0699511643b6439")
    );
    assert_eq!(
        shake256::<512>(&a)[480..],
        hex::<32>("6a1a9d7846436e4dca5728b6f760eef0ca92bf0be5615e96959d767197a0beeb")
    );
}

const SEED: &str = "A991FD42B071D49C48AE3E75C647459E0DAAD1E1BA356A04801912D3294BCFF8";

#[test]
fn acvp_keygen_65() {
    // NIST ACVP-Server v1.1.0.43, ML-DSA-keyGen-FIPS204, group 2 case 26.
    // SHAKE256 fingerprints cover every byte of both encoded keys.
    let (pk, sk) = keygen_internal(&hex(SEED));
    assert_eq!(
        shake256::<32>(&pk),
        hex("ec39b00c9031e14e972d23b06640342d1a78fa5df0ef12aa3236a50ac6e7bd8f")
    );
    assert_eq!(
        shake256::<32>(&sk.to_bytes()),
        hex("f14376615a3b3efa6c46de868e2f7d2647f1a7289d10f3b31b6c888951297c92")
    );
}

#[test]
fn deterministic_pure_openssl_interop() {
    // OpenSSL pkeyutl -rawin -sign -pkeyopt deterministic:1 -pkeyopt context-string:quorum
    let (pk, sk) = keygen_internal(&hex(SEED));
    let sig = sign(&sk, b"abc", b"quorum").unwrap();
    assert_eq!(
        shake256::<32>(&sig),
        hex("d17bd740071fb80b0db284729c6c7a113b7687fff9578804bdb36a8efad26beb")
    );
    assert!(verify(&pk, b"abc", b"quorum", &sig));
}
