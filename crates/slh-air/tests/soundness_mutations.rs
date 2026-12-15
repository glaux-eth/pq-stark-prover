//! Two full production proofs complement the 27 algebraic cases in trace_edges.
mod support;
use pq_field::Fp;
use slh_air::{columns::*, *};
use stark_core::{Error, commit_invalid_trace};

#[test]
#[ignore = "two production proofs with truncated quotients"]
fn soundness_mutations() {
    let (pk, sk) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let pk = pk.to_bytes();
    let msg = [0xab; 32];
    let sig = slh_dsa::sign_pure(&sk, &msg, None);
    let key = slh_l0_key();
    // Only the fresh prover needs the full fixed Merkle tree.
    let cache = std::cell::LazyCell::new(|| {
        let cache = preprocess_slh_l0().unwrap();
        assert_eq!(cache.key().root, key.root);
        cache
    });
    let mut main = build_slh_trace(&pk, &msg, &sig).unwrap();
    let public = slh_public_words(&pk, &msg);
    let reject = |name: &str, trace| {
        let proof = support::production(name, support::trace_digest(&trace), || {
            commit_invalid_trace(&SlhAir, &cache, &public, trace).unwrap()
        });
        assert_eq!(
            verify_slh_l0(&key, &pk, &msg, &proof),
            Err(Error::Constraint),
            "{name}"
        );
        println!("rejected {name}");
    };

    // Keep the spread lookup and its supply consistent with the bad SHA word.
    let mut sha = main.clone();
    let old = sha[SIG0][0].as_u64() as usize;
    let new = old ^ 1;
    sha[SIG0][0] = Fp::from(new as u32);
    sha[SIG0 + 4][0] = Fp::from(table::spread(new as u16));
    sha[MULT][table::index(16, old).unwrap()] -= Fp::ONE;
    sha[MULT][table::index(16, new).unwrap()] += Fp::ONE;
    reject("sigma0", sha);

    main[PREV_LO][3895 * SHA_ROUNDS] += Fp::ONE;
    reject("last-xmss-root", main);
}
