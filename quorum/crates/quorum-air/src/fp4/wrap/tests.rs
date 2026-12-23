use super::*;
use pq_hash::{GenericMerkleProof, StarkHasher};
use quorum_zk::stark::{Opening, Query};

// Synthetic inner openings with real salted paths and independent inverse
// DFTs. Repeated draws exercise all 49 windows without building a 2^25 tree.
fn sample<const M: usize>() -> (L1Transcript<M>, L1Proof) {
    let cap = Capacity::from_m(M).unwrap();
    let layer = Layer::L1b(cap.zk_capacity());
    let domain = M * L1B_PERIOD * 64;
    let draw = domain - 12345;
    let mut x = W * root(domain).pow(draw as u64);
    let ext = |i| Fp4([fp(i), fp(i + 1), fp(i + 2), fp(i + 3)]);
    let mut inner = L1Transcript {
        roots: vec![],
        ood: (0..OOD).map(|i| ext(i as u64 + 1)).collect(),
        z: ext(3),
        rho: ext(11),
        linear: ext(17),
        eta: ext(23),
        beta: (31..35).map(ext).collect(),
        poly: vec![Fp4::ZERO; 129],
        draws: vec![draw; 49],
        public: [Fp::ONE; 12],
    };
    let (mut value, w) = inner.deep(x);
    let mut col = 0;
    let mut openings = Vec::new();
    for (tree, (len, depth)) in SCHEDULE.layout(cap).into_iter().enumerate() {
        let id = position(draw, tree, depth);
        let mut row = (0..len).map(|i| fp(1 + i as u64)).collect::<Vec<_>>();
        if tree < 2 {
            for &v in &row {
                value += w[col].mul_base(v);
                col += 1
            }
        } else if tree < 4 {
            for v in quartics(&row) {
                value += w[col] * v;
                col += 1
            }
        } else {
            let arity = len / 4;
            let lane = (draw >> depth) % arity;
            row[4 * lane..4 * lane + 4].copy_from_slice(&value.0);
            let mut values = quartics(&row);
            Fft::new(arity, true).apply(&mut values);
            let ratio =
                inner.beta[tree - 4].mul_base(root(arity).pow(lane as u64) * x.inv().unwrap());
            value = values.iter().rev().fold(Fp4::ZERO, |a, &v| a * ratio + v);
            x = x.pow(arity as u64);
        }
        let salt = (tree != 1).then_some([7; 32]);
        let mut digest = if let Some(s) = salt {
            crate::leaf_domain_ext::<Fp4>(layer, tree)
                .unwrap()
                .hash::<Poseidon2K384>(id as u32, s, &row)
                .unwrap()
        } else {
            Poseidon2K384::hash_leaf(&row)
        };
        let siblings = vec![[fp(3 + tree as u64); 6]; depth];
        for (h, &other) in siblings.iter().enumerate() {
            digest = if (id >> h) & 1 == 0 {
                Poseidon2K384::hash_pair(digest, other)
            } else {
                Poseidon2K384::hash_pair(other, digest)
            };
        }
        inner.roots.push(digest);
        openings.push(Opening {
            row,
            salt,
            path: GenericMerkleProof { siblings },
        });
    }
    inner.poly[1] = ext(17);
    inner.poly[0] = value - inner.poly[1].mul_base(x);
    let mut o = openings.into_iter();
    let query = Query {
        main: o.next().unwrap(),
        fixed: o.next(),
        aux: o.next(),
        quotient: o.next().unwrap(),
        fri: o.collect(),
    };
    let proof = Proof {
        main: inner.roots[0],
        aux: Some(inner.roots[2]),
        quotient: inner.roots[3],
        ood: inner.ood.clone(),
        fri: inner.roots[4..].to_vec(),
        final_poly: inner.poly.clone(),
        nonce: 0,
        queries: vec![query; 49],
    };
    (inner, proof)
}

#[test]
fn quartic_wrap_paths_and_short_folds() {
    fn check<const M: usize>() {
        let (inner, mut proof) = sample::<M>();
        let air = inner.outer_air([1; 32]).unwrap();
        air.witness(&proof).unwrap();
        proof.queries[0].fri[0].row[3] += Fp::ONE;
        assert!(air.witness(&proof).is_err());
        proof.queries[0].fri[0].row[3] -= Fp::ONE;
        proof.queries[48].main.salt.as_mut().unwrap()[31] ^= 1;
        assert!(air.witness(&proof).is_err());
    }
    check::<4>();
    check::<16>();
    check::<32>();
}

#[test]
fn c16_blinded_wrap_roundtrip() {
    let (inner, proof) = sample::<4>();
    let mut air = Fixture(inner.outer_air([1; 32]).unwrap());
    let trace = air.0.witness(&proof).unwrap();
    air.0.cache();
    let params = quorum_zk::stark::fixture_params();
    let cache = PreprocessedCommit::<K384>::new_ext::<Fixture, Fp4>(ROWS, params, vec![]).unwrap();
    let key = cache.key();
    let public = inner.public();
    assert!(key.prefix_ext::<QuorumWrapAir<4>, Fp4>().is_err());
    let proof = prove_blinded_ext(&air, &cache, public, trace).unwrap();
    let wire = proof.to_multiproof_bytes(&air, &key, public).unwrap();
    let decode = |air: &Fixture, wire: &[u8]| {
        Proof::<K384, Fp4>::from_multiproof_bytes(air, &key, public, wire)
    };
    let decoded = decode(&air, &wire).unwrap();
    verify_blinded_ext(&air, &key, public, &decoded).unwrap();
    assert_eq!(
        decoded.to_multiproof_bytes(&air, &key, public).unwrap(),
        wire
    );
    assert!(decode(&air, &wire[..wire.len() - 1]).is_err());
    assert!(decode(&air, &[wire.as_slice(), &[0]].concat()).is_err());
    for i in [96 + 31, HEADER_BYTES - 9, HEADER_BYTES + 1, wire.len() - 1] {
        let mut bad = wire.clone();
        bad[i] ^= 1;
        assert!(decode(&air, &bad).is_err());
    }
    air.0.hash[0] ^= 1;
    assert!(decode(&air, &wire).is_err());
    assert!(verify_blinded_ext(&air, &key, public, &decoded).is_err());
}

#[test]
#[ignore = "production inner proofs, with repeated test witnesses for inactive slots"]
fn production_inner() {
    use crate::{
        encoding::{Mode, encode_hash},
        roster::{Member, Roster, key_id},
    };
    let (pk, sk) = slh_dsa::keygen_internal([11; 16], [12; 16], [13; 16]);
    let pk = pk.to_bytes();
    let roster = Roster::new(&[Member {
        public_key: pk,
        weight: 1,
    }])
    .unwrap();
    let msg = [7; 32];
    let stmt = Statement {
        roster_root: encode_hash(roster.root()),
        action_digest: msg,
        policy_word: Policy::new(Mode::Unweighted, 16, 1, 1).unwrap().to_bytes(),
    };
    let sig = slh_dsa::sign_pure(&sk, &msg, None);
    let p = prove_l0_slot(&preprocess_slh_l0().unwrap(), &pk, &msg, &sig, 0).unwrap();
    let p = decode_l0(&p.to_bytes()).unwrap();
    verify_slh_l0(&pk, &msg, &p).unwrap();
    println!("L0 verified");
    let air = QuorumFoldAir::new().unwrap();
    let cache = air.preprocess().unwrap();
    let mut slots = [Slot::default(); 4];
    slots[0] = Slot::active(1, roster.path(&encode_hash(key_id(&pk))).unwrap());
    let (group, a) = air
        .prove_group(&cache, &stmt, [&p; 4], &[(pk, msg); 4], &slots, 0)
        .unwrap();
    let a = decode_l1a(&a.to_bytes()).unwrap();
    println!("L1a active");
    let (empty, b) = air
        .prove_group(
            &cache,
            &stmt,
            [&p; 4],
            &[(pk, msg); 4],
            &[Slot::default(); 4],
            1,
        )
        .unwrap();
    drop(cache);
    println!("L1a empty");
    let parent = QuorumL1bAir::<4>::new().unwrap();
    let proof = parent
        .prove(
            &parent.preprocess().unwrap(),
            &stmt,
            [&a, &b, &b, &b],
            &[group, empty, empty, empty],
        )
        .unwrap();
    verify_l1b::<4>(&stmt, &proof).unwrap();
    println!("L1b verified");
    let context = proof_context(&proof).unwrap();
    let inner = L1Transcript::<4>::replay(&context, proof.nonce, &stmt).unwrap();
    inner.outer_air([1; 32]).unwrap().witness(&proof).unwrap();
}

#[test]
fn solidity_binding_vectors() {
    fn check<const M: usize>(nonzero: bool) {
        let ext = |v| Fp4([fp(v), fp(v + 1), fp(v + 2), fp(v + 3)]);
        let mut roots = vec![[Fp::ZERO; 6]; 8];
        if nonzero {
            for (tree, digest) in roots
                .iter_mut()
                .enumerate()
                .take(if M == 4 { 7 } else { 8 })
            {
                *digest = core::array::from_fn(|lane| fp((6 * tree + lane + 1) as u64));
            }
        }
        roots[1] = l1b_key::<M>().unwrap().root.unwrap();
        let inner = L1Transcript::<M> {
            roots,
            ood: (1..=307).map(ext).collect(),
            z: ext(3),
            rho: ext(11),
            linear: ext(17),
            eta: ext(23),
            beta: (31..35).map(ext).collect(),
            poly: (1..=129).map(ext).collect(),
            draws: (0..49)
                .map(|i| (i * 713_993 + 12345) % (M * 1048576))
                .collect(),
            public: [Fp::ZERO; 12],
        };
        let air = inner.outer_air([0; 32]).unwrap();
        let (odd, q) = air.binding(ext(123));
        let words = core::iter::once(odd)
            .chain(q)
            .flat_map(Fp4::to_be_bytes)
            .collect::<Vec<_>>();
        let hash = pq_hash::keccak256(&words);
        use std::fmt::Write;
        let mut hex = String::new();
        for b in hash {
            write!(hex, "{b:02x}").unwrap();
        }
        assert!(
            include_str!("../../../../../contracts/test/QuorumFp4Verifier.t.sol").contains(&hex)
        );
    }
    for nonzero in [false, true] {
        check::<4>(nonzero);
        check::<16>(nonzero);
        check::<32>(nonzero);
    }
}

#[test]
fn solidity_identity_vectors() {
    fn check<const M: usize>() {
        let ext = |v| Fp4([fp(v), fp(v + 1), fp(v + 2), fp(v + 3)]);
        let values = (1..=307).map(ext).collect::<Vec<_>>();
        let mut residuals = Vec::new();
        QuorumL1bAir::<M>::new().unwrap().eval_constraints(
            Frame {
                x: ext(3),
                current: &values[..259],
                next: &values[267..],
                public: &[],
                challenges: [ext(11), ext(17)],
                public_eval: ext(31),
            },
            |v| residuals.push(v),
        );
        let compose = |terms: &[Fp4]| {
            terms
                .iter()
                .rev()
                .fold(Fp4::ZERO, |v, &term| v * ext(23) + term)
        };
        let mut zn = ext(3);
        for _ in 0..(M * L1B_PERIOD).ilog2() {
            zn = zn * zn;
        }
        let rhs = values[259..267]
            .iter()
            .rev()
            .fold(Fp4::ZERO, |v, &term| v * zn + term)
            * (zn - Fp4::ONE);
        for v in [compose(&residuals[..253]), rhs, compose(&residuals)] {
            let hex = v.to_be_bytes().map(|b| format!("{b:02x}")).concat();
            assert!(
                include_str!("../../../../../contracts/test/QuorumFp4Verifier.t.sol")
                    .contains(&hex)
            );
        }
    }
    check::<16>();
    check::<32>();
}
