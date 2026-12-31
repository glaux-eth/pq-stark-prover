//! End-to-end distinct-key `C16` `ML-DSA-65` (`SCHEME_ID = 0x04`) recursive STARK
//! fixture generator (`L0 -> L1a -> L1b -> L2 -> K384 EVM multiproof wire`).
//!
//! Zero `--repeat` across active signers: enrolls 7 distinct FIPS 204 `ML-DSA-65`
//! keypairs (or `max(7, K)` when `--signers K` is passed), signs `domainHash || actionHash`
//! with `K` (default 4, up to 16) distinct secret keys, proves `K` distinct L0 STARK
//! proofs, folds them through `L1a`, `L1b<4>`, and `MlDsa65WrapAir` (`L2`), checks
//! L2 trace constraints directly against a mutated fixed opening, round-trips the
//! EVM wire, and writes `quorum/vectors/quorum/mldsa65-l2-c16.bin`.

#![forbid(unsafe_code)]

use ml_dsa_65::{keygen, sign, verify};
use ml_dsa_65_recursion::*;
use pq_field::{Fp, Fp3};
use pq_hash::keccak256;
use stark_core::{Air, Columns, Frame, Proof, root};
use std::{
    env, fs,
    path::{Path, PathBuf},
    time::Instant,
};

pub const CANONICAL_DOMAIN_SEED: &[u8] = b"glaux.mldsa65.quorum.domain.v1";
pub const CANONICAL_ACTION_SEED: &[u8] = b"glaux.mldsa65.quorum.c16.distinct.action.v1";

fn parse_args() -> (PathBuf, bool, usize) {
    let mut checkpoint = PathBuf::from("target/mldsa65-c16.l1b.trace");
    let mut resume = false;
    let mut signers = 4usize;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--resume" => resume = true,
            "--signers" => {
                let val = args.next().expect("--signers requires an integer 1..=16");
                signers = val.parse().expect("valid signer count");
                assert!((1..=16).contains(&signers), "signers must be in 1..=16");
            }
            path => checkpoint = PathBuf::from(path),
        }
    }
    (checkpoint, resume, signers)
}

fn deterministic_seed(member_ordinal: usize) -> [u8; 32] {
    let mut preimage = Vec::from(b"glaux.mldsa65.c16.member.seed.v1".as_slice());
    preimage.extend_from_slice(&(member_ordinal as u64).to_be_bytes());
    keccak256(&preimage)
}

fn main() {
    let (checkpoint, resume, active_signers) = parse_args();
    let roster_len = active_signers.clamp(7, 16);

    let domain_hash = keccak256(CANONICAL_DOMAIN_SEED);
    let action_hash = keccak256(CANONICAL_ACTION_SEED);
    let msg = signing_message(&domain_hash, &action_hash);

    // 1. Generate `roster_len` distinct FIPS 204 ML-DSA-65 keypairs.
    let mut keypairs = Vec::with_capacity(roster_len);
    let mut members = Vec::with_capacity(roster_len);
    for idx in 0..roster_len {
        let seed = deterministic_seed(idx + 1);
        let (pk, sk) = keygen(&seed);
        members.push(MlDsaMember::new(pk, 1));
        keypairs.push((pk, sk));
    }
    let roster = MlDsaRoster::new(&members).expect("valid distinct ML-DSA-65 roster");
    let policy =
        Policy::new(Mode::Unweighted, 16, active_signers as u32, 1).expect("valid C16 policy");
    let policy_word = policy.to_bytes();

    let statement = QuorumStatement::new(
        roster.poseidon_root_bytes(),
        roster.erc8569_root(),
        domain_hash,
        action_hash,
        policy_word,
    );

    // Select `active_signers` distinct enrolled members in ascending roster index order
    // (taking indices 0, 2, 4, 6 when roster_len == 7 and active_signers == 4 to exercise
    // non-adjacent depth-7 Merkle inclusion paths with both occupied and empty siblings).
    let chosen_indices: Vec<u8> = if roster_len == 7 && active_signers == 4 {
        vec![0, 2, 4, 6]
    } else {
        (0..active_signers as u8).collect()
    };

    // Map each chosen roster member back to its distinct secret key and produce a real signature.
    let mut raw_approvals = Vec::with_capacity(active_signers);
    let mut signer_materials = Vec::with_capacity(active_signers);
    for &r_idx in &chosen_indices {
        let (id_bytes, member) = roster.member_at(r_idx).expect("enrolled member");
        let (_, sk) = keypairs
            .iter()
            .find(|(pk, _)| pk == &*member.public_key)
            .expect("matching generated keypair");
        let sig = sign(sk, &msg, b"").expect("deterministic FIPS 204 ML-DSA-65 signature");
        assert!(verify(&*member.public_key, &msg, b"", &sig));
        let p_path = roster.poseidon_path(id_bytes).unwrap();
        let k_path = roster.keccak_path(id_bytes).unwrap();
        raw_approvals.push(QuorumApproval::from_raw(
            r_idx,
            *member.public_key,
            member.weight,
            p_path,
            k_path,
            sig,
        ));
        signer_materials.push((
            r_idx,
            *member.public_key,
            member.weight,
            p_path,
            k_path,
            sig,
        ));
    }

    // Verify pairwise distinct keys and pairwise distinct signatures.
    for i in 0..signer_materials.len() {
        for j in (i + 1)..signer_materials.len() {
            assert_ne!(
                signer_materials[i].1, signer_materials[j].1,
                "distinct public keys"
            );
            assert_ne!(
                signer_materials[i].5, signer_materials[j].5,
                "distinct signatures"
            );
        }
    }

    let cert_raw = QuorumBridgeVerifier::build_and_verify(statement, &raw_approvals)
        .expect("valid raw quorum certificate");
    let padded_l1b_public = cert_raw.padded_l1b_public_words().unwrap();
    let wire_records = cert_raw.wire_records();

    eprintln!(
        "Roster: {} distinct ML-DSA-65 members, proving {} distinct signers (indices {:?})",
        roster.len(),
        active_signers,
        chosen_indices
    );
    eprintln!("ERC-8569 rosterRoot: 0x{}", hex_str(&roster.erc8569_root()));
    eprintln!("domainHash:          0x{}", hex_str(&domain_hash));
    eprintln!("actionHash:          0x{}", hex_str(&action_hash));
    eprintln!(
        "ERC-8569 actionDig:  0x{}",
        hex_str(&statement.erc8569_action_digest())
    );
    eprintln!("policyWord:          0x{}", hex_str(&policy_word));
    eprintln!("C16 Johnson union:   {:.12} bits", single_l2_union_bits());

    // L1b needs only the L1a verifier key. When proving L1a below, that key comes
    // from the prover's own preprocessing rather than from a second commitment.
    let (l1b_air, l1b_main): (L1b<4>, Columns<Fp>) = if resume {
        let l1b_air = L1b::<4>::new(&L1a::key().unwrap()).unwrap();
        let bytes = fs::read(&checkpoint).expect("checkpoint file");
        assert_eq!(bytes.len(), L1b::<4>::MAIN_COLS * L1b::<4>::ROWS * 8);
        let main = bytes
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
            .collect();
        (l1b_air, main)
    } else {
        // 2. Prove `active_signers` DISTINCT L0 STARK proofs (zero --repeat among active signers).
        let mut l0_proofs = Vec::with_capacity(active_signers);
        let mut proof_approvals = Vec::with_capacity(active_signers);
        for (k, &(r_idx, ref pk, weight, p_path, k_path, ref sig)) in
            signer_materials.iter().enumerate()
        {
            let start = Instant::now();
            let binding =
                SignerBinding::bind(&statement, r_idx, pk, weight, p_path, k_path).unwrap();
            let proof = binding.prove_l0(sig).expect("valid L0 STARK proof");
            binding.l0_statement.verify(&proof).unwrap();
            eprintln!(
                "L0[{}/{}] (roster idx {}) {:?} {} B",
                k + 1,
                active_signers,
                r_idx,
                start.elapsed(),
                proof.to_bytes().len()
            );
            proof_approvals.push(QuorumApproval::from_l0_proof(
                r_idx,
                *pk,
                weight,
                p_path,
                k_path,
                proof.clone(),
            ));
            l0_proofs.push(proof);
        }

        // Re-verify the bridge certificate over the real L0 STARK proofs (including transcript replay).
        let cert_l0 = QuorumBridgeVerifier::build_and_verify(statement, &proof_approvals)
            .expect("valid L0-proof quorum certificate");
        assert_eq!(cert_l0.certificate_digest, cert_raw.certificate_digest);

        // 3. Prove the distinct active L1a 4-slot groups, plus a single repeat-last padded L1a
        // group over `[last_l0; 4]` whenever `active_groups < 4` and the padded group's public
        // words differ from the last active group's public words.
        let l1a_air = L1a::new().unwrap();
        let start_prep = Instant::now();
        let l1a_cache = l1a_air.preprocess().unwrap();
        let l1a_key = l1a_cache.key();
        eprintln!("L1a preprocess {:?}", start_prep.elapsed());
        let l1b_air = L1b::<4>::new(&l1a_key).unwrap();

        let active_groups = active_signers.div_ceil(L1A_SLOT_COUNT);
        let last_l0 = l0_proofs.last().unwrap().clone();
        let mut active_l1a_proofs = Vec::with_capacity(active_groups);
        let mut active_l1a_publics = Vec::with_capacity(active_groups);

        for (g, group) in cert_l0.groups.iter().enumerate().take(active_groups) {
            let start = Instant::now();
            let group_public = &group.l1a_public_words;
            let children: [MlDsa65L0Proof; 4] = core::array::from_fn(|slot| {
                let idx = g * L1A_SLOT_COUNT + slot;
                l0_proofs
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| last_l0.clone())
            });
            let main = l1a_air.witness_words(&children, group_public).unwrap();
            let q = stark_core::prove(&l1a_air, &l1a_cache, group_public, main).unwrap();
            stark_core::verify(&l1a_air, &l1a_key, group_public, &q).unwrap();
            eprintln!(
                "L1a[{}/{}] {:?} {} B",
                g + 1,
                active_groups,
                start.elapsed(),
                q.to_bytes().len()
            );
            active_l1a_proofs.push(q);
            active_l1a_publics.push(*group_public);
        }

        let padded_l1a: Option<(Proof<pq_hash::Poseidon2W12>, [Fp; L1A_PUBLIC_INPUTS_LEN])> =
            if active_groups < 4 {
                let padded_group_public = &padded_l1b_public[active_groups * L1A_PUBLIC_INPUTS_LEN
                    ..(active_groups + 1) * L1A_PUBLIC_INPUTS_LEN];
                let padded_group_array: [Fp; L1A_PUBLIC_INPUTS_LEN] = padded_group_public
                    .try_into()
                    .expect("L1a group public length");
                if *active_l1a_publics.last().unwrap() == padded_group_array {
                    Some((
                        active_l1a_proofs.last().unwrap().clone(),
                        padded_group_array,
                    ))
                } else {
                    let start = Instant::now();
                    let children: [MlDsa65L0Proof; 4] = core::array::from_fn(|_| last_l0.clone());
                    let main = l1a_air
                        .witness_words(&children, padded_group_public)
                        .unwrap();
                    let q =
                        stark_core::prove(&l1a_air, &l1a_cache, padded_group_public, main).unwrap();
                    stark_core::verify(&l1a_air, &l1a_key, padded_group_public, &q).unwrap();
                    eprintln!("L1a[pad] {:?} {} B", start.elapsed(), q.to_bytes().len());
                    Some((q, padded_group_array))
                }
            } else {
                None
            };
        drop(l1a_cache);

        let l1a_children: [Proof<pq_hash::Poseidon2W12>; 4] = core::array::from_fn(|g| {
            active_l1a_proofs
                .get(g)
                .cloned()
                .unwrap_or_else(|| padded_l1a.as_ref().unwrap().0.clone())
        });
        let l1a_child_publics: [[Fp; L1A_PUBLIC_INPUTS_LEN]; 4] = core::array::from_fn(|g| {
            active_l1a_publics
                .get(g)
                .copied()
                .unwrap_or_else(|| padded_l1a.as_ref().unwrap().1)
        });

        for (g, (child_proof, child_public)) in l1a_children
            .iter()
            .zip(l1a_child_publics.iter())
            .enumerate()
        {
            let expected_public =
                &padded_l1b_public[g * L1A_PUBLIC_INPUTS_LEN..(g + 1) * L1A_PUBLIC_INPUTS_LEN];
            assert_eq!(
                child_public.as_slice(),
                expected_public,
                "L1a child {g} public words mismatch padded L1b public slice"
            );
            stark_core::verify(&l1a_air, &l1a_key, expected_public, child_proof).unwrap_or_else(
                |err| {
                    panic!(
                        "L1a child {g} failed verification against padded L1b public slice: {err:?}"
                    )
                },
            );
        }
        drop(l1a_air);

        let start = Instant::now();
        let main = l1b_air
            .witness_words(&l1a_children, &padded_l1b_public)
            .unwrap();
        eprintln!("L1b witness {:?}", start.elapsed());
        if let Some(parent) = checkpoint.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(
            &checkpoint,
            main.iter()
                .flatten()
                .flat_map(|x| x.to_be_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        (l1b_air, main)
    };

    // 4. Prove L1b<4> with Poseidon2-W12 transcript for SingleSlot L2.
    let start = Instant::now();
    let l1b_cache = l1b_air.preprocess_single().unwrap();
    let l1b_single_key = l1b_cache.key();
    assert_eq!(l1b_single_key.root, SingleSlot::child_key().unwrap().root);
    let l1b_proof = stark_core::prove(&l1b_air, &l1b_cache, &padded_l1b_public, l1b_main).unwrap();
    eprintln!("L1b {:?} {} B", start.elapsed(), l1b_proof.to_bytes().len());
    drop(l1b_cache);
    stark_core::verify(&l1b_air, &l1b_single_key, &padded_l1b_public, &l1b_proof).unwrap();

    // 5. Direct constraint check on SingleSlot L2 (positive + tampered fixed-leaf negative).
    check_child(&l1b_proof, &padded_l1b_public);

    // 6. Prove MlDsa65WrapAir L2 over K384 and serialize EVM multiproof wire.
    let start = Instant::now();
    let wrap = MlDsa65WrapAir::new(
        roster.erc8569_root(),
        domain_hash,
        action_hash,
        policy_word,
        &wire_records,
    )
    .unwrap();
    let outer = wrap.prove(&l1b_proof).unwrap();
    eprintln!("L2 {:?} nonce {}", start.elapsed(), outer.nonce);

    let wire = wrap.to_evm_wire(&outer).unwrap();
    let decoded = wrap.from_evm_wire(&wire).unwrap();
    assert_eq!(outer.to_bytes(), decoded.to_bytes());
    assert_eq!(wrap.to_evm_wire(&decoded).unwrap(), wire);

    let out_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../quorum/vectors/quorum/mldsa65-l2-c16.bin");
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&out_path, &wire).unwrap();
    eprintln!(
        "Wrote {} ({} B, keccak256 = 0x{})",
        out_path.display(),
        wire.len(),
        hex_str(&keccak256(&wire))
    );
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn check_child(proof: &Proof<pq_hash::Poseidon2W12>, public: &[Fp]) {
    let slot = SingleSlot::new().unwrap();
    let accepts = |child: &Proof<pq_hash::Poseidon2W12>| {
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
