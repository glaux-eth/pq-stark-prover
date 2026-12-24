#![forbid(unsafe_code)]
use lean_sphincs_recursion::*;
use pq_field::{Fp, Fp3};
use pq_hash::keccak256;
use stark_core::{Air, Columns, Frame, Proof, root};
use std::{fs, time::Instant};

#[allow(dead_code)]
#[path = "../../lean-sphincs-air/tests/common/mod.rs"]
mod common;

fn main() {
    let (pk, msg, sig) = common::split(common::VALID[0]);
    let pad = DomainPad::Keccak256;
    let st = L0Statement {
        pk: *pk,
        msg: *msg,
        pad,
    };
    let public = st.public_words().repeat(4);
    let path = std::env::args_os().nth(1).expect("checkpoint path");
    let b = L1b::<4>::new(pad, &L1a::key(pad)).unwrap();
    let main: Columns<Fp> = if std::env::args().nth(2).as_deref() == Some("--resume") {
        let bytes = fs::read(path).unwrap();
        assert_eq!(bytes.len(), L1b::<4>::MAIN_COLS * L1b::<4>::ROWS * 8);
        bytes
            .as_chunks::<{ 8 * L1b::<4>::ROWS }>()
            .0
            .iter()
            .map(|c| {
                c.as_chunks::<8>()
                    .0
                    .iter()
                    .map(|w| Fp::from_canonical_checked(u64::from_be_bytes(*w)).unwrap())
                    .collect()
            })
            .collect()
    } else {
        let start = Instant::now();
        let p = st.prove_recursive(sig).unwrap();
        eprintln!("L0 {:?} {} B", start.elapsed(), p.to_bytes().len());
        st.verify_profile(Profile::Recursive, &p).unwrap();
        let start = Instant::now();
        let a = L1a::new(pad).unwrap();
        let main = a
            .witness_words(&core::array::from_fn(|_| p.clone()), &public)
            .unwrap();
        let cache = a.preprocess().unwrap();
        let key = cache.key();
        let q = stark_core::prove(&a, &cache, &public, main).unwrap();
        eprintln!("L1a {:?} {} B", start.elapsed(), q.to_bytes().len());
        drop(cache);
        stark_core::verify(&a, &key, &public, &q).unwrap();
        let start = Instant::now();
        let main = b
            .witness_words(&core::array::from_fn(|_| q.clone()), &public.repeat(4))
            .unwrap();
        eprintln!("L1b witness {:?}", start.elapsed());
        fs::write(
            path,
            main.iter()
                .flatten()
                .flat_map(|x| x.to_be_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        main
    };
    let public = public.repeat(4);
    let start = Instant::now();
    let cache = b.preprocess_single().unwrap();
    let key = cache.key();
    assert_eq!(key.root, SingleSlot::child_key().unwrap().root);
    let proof = stark_core::prove(&b, &cache, &public, main).unwrap();
    eprintln!("L1b {:?} {} B", start.elapsed(), proof.to_bytes().len());
    drop(cache);
    stark_core::verify(&b, &key, &public, &proof).unwrap();

    let batch = BatchStatement {
        pad,
        pairs: &[(*pk, *msg)],
    };
    check_child(&proof, &public);
    let start = Instant::now();
    let wrap = LeanSphincsWrapAir::new(&batch).unwrap();
    let outer = wrap.prove(&proof).unwrap();
    eprintln!("L2 {:?} nonce {}", start.elapsed(), outer.nonce);
    let wire = wrap.to_evm_wire(&outer).unwrap();
    let decoded = wrap.from_evm_wire(&wire).unwrap();
    assert_eq!(outer.to_bytes(), decoded.to_bytes());
    assert_eq!(wrap.to_evm_wire(&decoded).unwrap(), wire);
    eprintln!(
        "wire {} B, hash {:02x?}, header {:02x?}",
        wire.len(),
        keccak256(&wire),
        wrap.header()
    );
    fs::write(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../quorum/vectors/quorum/leansphincs-l2-c16.bin"
        ),
        wire,
    )
    .unwrap();
}

// Exercise the recursion constraints independently of the native precheck.
// A change to the last word of the 55-word fixed leaf affects its path.
fn check_child(proof: &Proof<pq_hash::Poseidon2W12>, public: &[Fp]) {
    let slot = SingleSlot::new().unwrap();
    let accepts = |child| {
        let main = slot
            .witness_words(core::array::from_ref(child), public)
            .unwrap();
        let challenges = [[31, 7, 3], [71, 9, 13]].map(|x| Fp3(x.map(Fp::from)));
        let aux = slot.auxiliary(&main, public, challenges).unwrap();
        let public_eval = slot.public_eval(public, challenges);
        let mut x = Fp::ONE;
        for row in 0..SingleSlot::ROWS {
            let at = |i: usize, r: usize| match i {
                0..177 => Fp3::from_base(main[i][r]),
                177..233 => Fp3::from_base(slot.fixed_rows()[r][i - 177]),
                _ => aux[i - 233][r],
            };
            let current: [_; 240] = core::array::from_fn(|i| at(i, row));
            let next: [_; 30] = core::array::from_fn(|i| {
                at(SingleSlot::NEXT_COLS[i], (row + 1) % SingleSlot::ROWS)
            });
            let mut ok = true;
            slot.eval_constraints(
                Frame {
                    x: Fp3::from_base(x),
                    current: &current,
                    next: &next,
                    public,
                    challenges,
                    public_eval,
                },
                |v| ok &= v == Fp3::ZERO,
            );
            if !ok {
                return false;
            }
            x *= root(SingleSlot::ROWS);
        }
        true
    };
    assert!(accepts(proof));
    let mut changed = proof.clone();
    changed.queries[0].fixed.as_mut().unwrap().row[54] += Fp::ONE;
    assert!(!accepts(&changed));
}
