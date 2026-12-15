//! Each case goes through the full prover with quotient truncation enabled.
//! Run in release mode with --features stark-core/negative-tests -- --ignored.
use pq_field::Fp;
use slh_air::{columns::*, *};
use stark_core::{Columns, commit_invalid_trace};

type Trace = Columns<Fp>;
fn f(x: u32) -> Fp {
    Fp::from(x)
}
const fn at(slot: usize, r: usize) -> usize {
    slot * 64 + r
}
fn flag(main: &Trace, col: usize) -> usize {
    (192..702)
        .map(|s| at(s, 0))
        .find(|&i| main[col][i] == Fp::ONE)
        .unwrap()
}

#[test]
#[ignore = "one full production-size proof per mutation"]
fn soundness_mutations() {
    let (pk, sk) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let pk = pk.to_bytes();
    let msg = [0xab; 32];
    let sig = slh_dsa::sign_pure(&sk, &msg, None);
    let cache = preprocess_slh_l0().unwrap();
    let key = slh_l0_key();
    assert_eq!(cache.key().root, key.root);
    let honest = build_slh_trace(&pk, &msg, &sig).unwrap();
    let public = slh_public_words(&pk, &msg);
    let reject = |name: &str, mutate: &dyn Fn(&mut Trace, &mut [Fp; 12])| {
        let mut main = honest.clone();
        let mut words = public;
        mutate(&mut main, &mut words);
        let proof = commit_invalid_trace(&SlhAir, &cache, &words, main).unwrap();
        assert!(verify_slh_l0(&key, &pk, &msg, &proof).is_err(), "{name}");
        // Check the malformed statement under the same transcript as the prover too.
        if words != public {
            assert!(stark_core::verify(&SlhAir, &key, &words, &proof).is_err())
        }
        println!("rejected {name}");
    };
    let flip = |name: &str, col: usize, i: usize| {
        reject(name, &|m, _| m[col][i] = f((m[col][i].as_u64() as u32) ^ 1))
    };
    let add = |name: &str, col: usize, i: usize| reject(name, &|m, _| m[col][i] += Fp::ONE);
    add("table supply", MULT, 0);
    add("memory value", MEM0, at(1, 0));
    flip("sigma0", SIG0, 0);
    flip("choice", EF + 2, 0);
    flip("schedule chunk", U, 16);
    let radix = Fp::from_canonical_checked(1 << 32).unwrap();
    for (name, carry, dest, r) in [
        ("a carry", CARRY_A, A_CHUNK, 4),
        ("e carry", CARRY_E, E_CHUNK, 4),
        ("DM carry", DM, PREV_LO + 1, 63),
    ] {
        reject(name, &|m, _| {
            m[carry][r] += Fp::ONE;
            m[dest][r + 1] -= radix
        });
    }
    reject("schedule carry", &|m, _| {
        m[CARRY_W][16] += Fp::ONE;
        m[W_LO][16] -= radix
    });
    add("midstate drift", MID, 64);
    add("seed block", W_HI, 0);
    reject("short public limb", &|_, w| w[5] += f(65536));
    reject("message", &|_, w| w[6] += Fp::ONE);
    reject("tree split", &|m, _| {
        m[RC1][at(5, 34)] += f(1 << 14);
        m[RC0][at(5, 34)] -= f(1 << 30);
    });
    let xmss = 192 + 520;
    reject("TREE keypair", &|m, _| {
        m[LEAF][at(xmss, 3)] = Fp::ONE;
        m[W_HI][at(xmss, 3)] = Fp::ONE
    });
    for (name, s) in [("WOTS_PK", 702), ("FORS_ROOTS", 188)] {
        add(&format!("{name} chain"), W_HI, at(s, 4));
        add(&format!("{name} hash"), W_HI, at(s, 5));
    }
    reject("FORS direction", &|m, _| m[DIR][at(7, 0)] = f(2));
    flip("XMSS direction", DIR, at(xmss, 0));
    reject("checksum top", &|m, _| m[RC0][at(192, 48)] = f(2));
    add("checksum", CSUM, at(192, 49));
    flip("false bypass", ZERO_STEP, flag(&honest, STEP14));
    flip("missing bypass", ZERO_STEP, flag(&honest, ZERO_STEP));
    reject("truncated pool", &|m, _| {
        for r in 0..64 {
            let i = at(701, r);
            m[ACTIVE][i] = Fp::ONE;
            m[START][i] = Fp::ONE;
            m[STEP][i] = f(13);
        }
    });
    add("last XMSS root", PREV_LO, at(3895, 0));
}
