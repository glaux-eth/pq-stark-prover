//! NIST ACVP-Server gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205
//! internalProjection.json, SHA2-128s key generation, empty-context Pure
//! signature generation (both modes) and all external Pure verification cases.
//! Fields are stored as comma-separated hex in the order destructured below.
use slh_dsa::*;
fn bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn fixed<const L: usize>(s: &str) -> [u8; L] {
    bytes(s).try_into().unwrap()
}
fn fields<const L: usize>(line: &str) -> [&str; L] {
    line.split(',').collect::<Vec<_>>().try_into().unwrap()
}
#[test]
fn keygen() {
    for line in include_str!("keyGen.txt").lines() {
        let [seed, prf, public, sk, pk] = fields(line);
        let (p, s) = keygen_internal(fixed(seed), fixed(prf), fixed(public));
        assert_eq!(p.to_bytes(), fixed(pk));
        assert_eq!(s.to_bytes(), fixed(sk));
    }
}
#[test]
fn siggen() {
    for line in include_str!("sigGen.txt").lines() {
        let [key, msg, rand, sig] = fields(line);
        let sk = SecretKey::from_bytes(&fixed(key));
        let s = sign_with_ctx(
            &sk,
            &bytes(msg),
            b"",
            (!rand.is_empty()).then(|| fixed(rand)),
        )
        .unwrap();
        assert_eq!(s.as_bytes(), &fixed(sig));
    }
}
#[test]
fn sigver() {
    for line in include_str!("sigVer.txt").lines() {
        let [pk, msg, ctx, sig, ok] = fields(line);
        let pk = PublicKey::from_bytes(&fixed(pk));
        let (m, c, mut s) = (bytes(msg), bytes(ctx), bytes(sig));
        assert_eq!(verify_with_ctx(&pk, &m, &c, &s), ok == "true");
        if ok == "true" {
            for i in [0, 16, 32, 2928, 3488, SIG_LEN - 1] {
                s[i] ^= 1;
                assert!(!verify_with_ctx(&pk, &m, &c, &s));
                s[i] ^= 1;
            }
            assert!(!verify_with_ctx(&pk, &m, &[0; 256], &s));
            assert!(!verify_with_ctx(&pk, &m, &c, &s[1..]));
            s.push(0);
            assert!(!verify_with_ctx(&pk, &m, &c, &s));
        }
    }
}
