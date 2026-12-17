use lean_sphincs_recursion::*;

#[test]
fn separate_key_prefixes() {
    let mut prefixes = Vec::new();
    for pad in [DomainPad::Keccak256, DomainPad::Shake256] {
        let a = Profile::Initial.key(pad);
        let b = Profile::Recursive.key(pad);
        assert_eq!(a.root, b.root);
        for profile in [Profile::Initial, Profile::Recursive] {
            let prefix = profile.prefix(pad).unwrap().state();
            assert!(!prefixes.contains(&prefix));
            prefixes.push(prefix);
        }
    }
}
