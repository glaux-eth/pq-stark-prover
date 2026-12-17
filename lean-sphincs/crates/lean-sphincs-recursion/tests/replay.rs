use lean_sphincs_air::prove_lean_sphincs_l0;
use lean_sphincs_recursion::*;
use pq_field::Fp;
use stark_core::Error;

#[allow(dead_code)]
#[path = "../../lean-sphincs-air/tests/common/mod.rs"]
mod common;

#[test]
fn real_proofs_and_mutations() {
    // Keep the large witness allocations sequential.
    for (profile, pad, record) in [
        (Profile::Initial, DomainPad::Keccak256, common::VALID[0]),
        (Profile::Recursive, DomainPad::Shake256, &common::shake()),
    ] {
        let (pk, msg, sig) = common::split(record);
        let st = L0Statement {
            pk: *pk,
            msg: *msg,
            pad,
        };
        let mut proof = match profile {
            Profile::Initial => prove_lean_sphincs_l0(pk, msg, sig, pad).unwrap(),
            Profile::Recursive => st.prove_recursive(sig).unwrap(),
        };
        let replay = |s: &L0Statement, p: &_| match profile {
            Profile::Initial => LeanSphincsL0Transcript::replay(s, p),
            Profile::Recursive => LeanSphincsL0Transcript::replay_profile(profile, s, p),
        };
        let t = replay(&st, &proof).unwrap();
        let other = if profile == Profile::Initial {
            Profile::Recursive
        } else {
            Profile::Initial
        };
        assert_eq!(st.verify_profile(other, &proof), Err(Error::Shape));
        if profile == Profile::Recursive {
            check_schedule(&L1a::new(pad).unwrap(), &proof, &st);
        }
        assert_eq!(t.betas.len(), 4);
        assert_eq!(t.draws.len(), profile.params().queries);
        assert_ne!(t.challenges[0], t.challenges[1]);
        assert_eq!(proof.ood.len(), 5362);
        for (d, q) in t.draws.iter().zip(&proof.queries) {
            assert_eq!(d.reconstruct(18).unwrap() & 0x3ffff, d.index);
            let i = d.index as usize;
            assert!(
                q.main
                    .path
                    .verify(proof.main, 1 << 18, (i % 8) * 32768 + i / 8, &q.main.row)
            );
        }
        let mut bad = st;
        bad.pad = if pad == DomainPad::Keccak256 {
            DomainPad::Shake256
        } else {
            DomainPad::Keccak256
        };
        assert!(replay(&bad, &proof).is_err());
        bad = st;
        bad.pk[39] ^= 1;
        assert!(replay(&bad, &proof).is_err());
        bad = st;
        bad.msg[39] ^= 1;
        assert!(replay(&bad, &proof).is_err());
        let root = proof.fri.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.fri.push(root);
        let last = proof.ood.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.ood.push(last);
        let last = proof.queries.last_mut().unwrap().fri.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.queries.last_mut().unwrap().fri.push(last);
        let v = proof.queries[0].main.row.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.queries[0].main.row.push(v);
        let path = proof.queries[1].fri[2].path.siblings.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.queries[1].fri[2].path.siblings.push(path);
        proof.queries[0].main.row[0] += Fp::ONE;
        assert!(replay(&st, &proof).is_err());
    }
}

fn check_schedule(air: &L1a, proof: &lean_sphincs_air::LeanSphincsProof, statement: &L0Statement) {
    use pq_field::Fp3;
    use stark_core::{Air, Frame, root};
    let children = core::array::from_fn(|_| proof.clone());
    let public = statement.public_words().repeat(4);
    let main = air.witness_words(&children, &public).unwrap();
    let challenges = [[31, 2, 7], [73, 59, 61]].map(|a| Fp3(a.map(Fp::from)));
    let aux = air.auxiliary(&main, &public, challenges).unwrap();
    let public_eval = air.public_eval(&public, challenges);
    let g = root(L1a::ROWS);
    let mut x = Fp::ONE;
    let get = |i: usize, r: usize| {
        if i < L1a::MAIN_COLS {
            Fp3::from_base(main[i][r])
        } else if i < L1a::MAIN_COLS + L1a::PREP_COLS {
            Fp3::from_base(air.fixed_rows()[r % L1a::PERIOD][i - L1a::MAIN_COLS])
        } else {
            aux[i - L1a::MAIN_COLS - L1a::PREP_COLS][r]
        }
    };
    for r in 0..L1a::ROWS {
        let current: [_; L1a::MAIN_COLS + L1a::PREP_COLS + L1a::AUX_COLS] =
            core::array::from_fn(|i| get(i, r));
        let next: [_; L1a::NEXT_COLS.len()] =
            core::array::from_fn(|j| get(L1a::NEXT_COLS[j], (r + 1) % L1a::ROWS));
        let mut count = 0;
        air.eval_constraints(
            Frame {
                x: Fp3::from_base(x),
                current: &current,
                next: &next,
                public: &public,
                public_eval,
                challenges,
            },
            |v| {
                assert_eq!(v, Fp3::ZERO, "row {r}, residual {count}");
                count += 1;
            },
        );
        assert_eq!(count, L1a::NUM_CONSTRAINTS);
        x *= g;
    }
}
