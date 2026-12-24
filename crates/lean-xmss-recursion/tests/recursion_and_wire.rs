//! Unit, formal degree/count, VM-equivalence, `--check` codegen parity, and negative tampering
//! tests for `crates/lean-xmss-recursion`.

#![forbid(unsafe_code)]

use air::Field;
use core::ops::{Add, Mul, Sub};
use lean_xmss_air::Instance;
use lean_xmss_poseidon::{GoldilocksPoseidon2W12, keygen_window, message_words};
use lean_xmss_recursion::{
    CAPACITY, L0Program, LeanXmssL0Air, LeanXmssL1Air, LeanXmssL2Air, LeanXmssRoster, Policy,
    ProverContext, QuorumStatement, RECORD_BYTES, SignerRecord, TREE_HEIGHT, WireError,
    codegen::{
        BASE_INPUTS, SPLIT, WIDTH, compile_l2_program, render_solidity, write_or_check_solidity,
    },
    decode_quorum_wire,
    engine::{Engine, L1_FIXED_WIDTH, L1Spec, L2_FIXED_WIDTH, L2Spec},
    program_id, reconstruct_public_words, soundness_summary, statement_hash, verify_quorum_wire,
    wire::{L2_OOD_LEN, prove_quorum},
};
use pq_field::{Fp, Fp4, P};
use pq_hash::keccak256;
use stark_core::{Air, Error as StarkError, Frame};
use std::path::Path;

#[derive(Clone, Copy, Default)]
struct Degree(usize);

impl Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}

impl Add for Degree {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}

impl Sub for Degree {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Mul for Degree {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}

fn check_air_degree_and_count<A: Air<Fp4>>(air: &A) {
    let width = A::MAIN_COLS + A::PREP_COLS + A::AUX_COLS;
    let current = vec![Degree(1); width];
    let next = vec![Degree(1); A::NEXT_COLS.len()];
    let public = vec![Fp::ONE; A::PUBLIC_INPUTS_LEN];
    let mut count = 0usize;
    let mut max_deg = 0usize;
    air.eval_constraints(
        Frame {
            x: Degree(1),
            current: &current,
            next: &next,
            public: &public,
            challenges: [Degree(0); 2],
            public_eval: Degree(0),
        },
        |d| {
            count += 1;
            max_deg = max_deg.max(d.0);
        },
    );
    assert_eq!(count, A::NUM_CONSTRAINTS);
    assert_eq!(max_deg, A::MAX_DEGREE);
}

#[test]
fn formal_degree_and_soundness_bounds() {
    check_air_degree_and_count(&LeanXmssL0Air);
    let zero_digest = [Fp::ZERO; 6];
    let l1 = LeanXmssL1Air::new(zero_digest, zero_digest, None).unwrap();
    check_air_degree_and_count(&l1);
    let l2 = LeanXmssL2Air::new(
        zero_digest,
        zero_digest,
        zero_digest,
        zero_digest,
        [0x11; 32],
    )
    .unwrap();
    check_air_degree_and_count(&l2);
    assert_eq!(l2.public_inputs_hash(), Some([0x11; 32]));
    assert!(l1.alu_lane_lengths().into_iter().all(|n| n < 8_192));
    assert!(
        l2.engine()
            .alu_lane_lengths()
            .into_iter()
            .all(|n| n < 16_384)
    );

    let s = soundness_summary();
    assert!(s.l0.proven_johnson_bits >= 134.0);
    assert!(s.l1.proven_johnson_bits >= 134.0);
    assert!(s.l2.proven_johnson_bits >= 129.5);
    assert!(
        s.union_johnson_bits >= 128.0,
        "3-layer Johnson bound {:.2} < 128 bits",
        s.union_johnson_bits
    );
}

#[test]
fn l0_poseidon2w12_prove_verify_and_tamper() {
    let program = L0Program::new().expect("L0 program");
    let seed = [0x42; 32];
    let msg = keccak256(b"l0.poseidon2w12.test");
    let (pk, mut sk) =
        keygen_window::<GoldilocksPoseidon2W12>(&seed, TREE_HEIGHT, 8, 1).expect("window keygen");
    let sig = sk.sign(8, &msg).expect("sign");
    let instance = Instance::new(&pk, &msg, sig.epoch).expect("instance");
    let proof = program.prove(&instance, &sig).expect("L0 prove");
    program.verify(&instance, &proof).expect("L0 verify");

    // Wrong message fails closed.
    let bad_msg_inst = Instance::new(&pk, &[0x99; 32], sig.epoch).expect("bad msg instance");
    assert!(program.verify(&bad_msg_inst, &proof).is_err());

    // Wrong epoch fails closed.
    let bad_epoch_inst = Instance::new(&pk, &msg, sig.epoch + 1).expect("bad epoch instance");
    assert!(program.verify(&bad_epoch_inst, &proof).is_err());

    // OOD tampering fails closed.
    let mut bad_ood = proof.clone();
    bad_ood.ood[0] += Fp4::ONE;
    assert_eq!(
        program.verify(&instance, &bad_ood),
        Err(StarkError::Constraint)
    );

    // Merkle row tampering fails closed.
    let mut bad_merkle = proof;
    bad_merkle.queries[0].main.row[0] += Fp::ONE;
    assert_eq!(
        program.verify(&instance, &bad_merkle),
        Err(StarkError::Merkle)
    );
}

#[test]
fn wire_policy_roster_and_canonical_packing_negatives() {
    assert_eq!(program_id(), keccak256(b"glaux.quorum.leanxmss.l2.v1"));

    // Policy rejects zero threshold, >16 threshold, zero epoch, weight mode, reserved bits.
    assert_eq!(Policy::count_mode(0, 1), Err(WireError::InvalidPolicy));
    assert_eq!(Policy::count_mode(17, 1), Err(WireError::InvalidPolicy));
    assert_eq!(Policy::count_mode(1, 0), Err(WireError::InvalidPolicy));
    let valid_policy = Policy::count_mode(2, 5).unwrap().to_be_bytes();
    for (byte_idx, bad_val) in [(0, 2u8), (1, 1), (2, 8), (3, 64), (4, 1), (20, 1), (31, 1)] {
        let mut p = valid_policy;
        p[byte_idx] = bad_val;
        assert_eq!(Policy::from_be_bytes(p), Err(WireError::InvalidPolicy));
    }

    // Build 3 distinct H=32 keys.
    let keys: Vec<_> = (0..3u8)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0] = i + 1;
            keygen_window::<GoldilocksPoseidon2W12>(&seed, TREE_HEIGHT, 0, 1).unwrap()
        })
        .collect();
    let members = vec![(2u8, keys[0].0), (9u8, keys[1].0), (120u8, keys[2].0)];

    // Duplicate public key in roster is rejected even at distinct indices.
    assert_eq!(
        LeanXmssRoster::new(&[(0, keys[0].0), (1, keys[0].0)]).unwrap_err(),
        WireError::DuplicatePublicKey
    );
    // Out-of-range index >= 128 rejected.
    assert_eq!(
        LeanXmssRoster::new(&[(128, keys[0].0)]).unwrap_err(),
        WireError::RosterIndexOutOfRange
    );

    let roster = LeanXmssRoster::new(&members).unwrap();
    let action_digest = keccak256(b"action.canonical.limbs");
    let stmt = QuorumStatement {
        roster_root: roster.root(),
        action_digest,
        policy: valid_policy,
    };

    let rec0 = SignerRecord {
        index: 2,
        pk_bytes: keys[0].0.to_bytes().try_into().unwrap(),
        siblings: roster.open(2).unwrap(),
        epoch: 0,
    };
    let rec1 = SignerRecord {
        index: 9,
        pk_bytes: keys[1].0.to_bytes().try_into().unwrap(),
        siblings: roster.open(9).unwrap(),
        epoch: 1,
    };
    let (sh, words) = reconstruct_public_words(&stmt, &[rec0, rec1]).unwrap();
    assert_eq!(sh, statement_hash(&stmt, &[rec0, rec1]));

    // Verify canonical little-endian 4x56 + 1x32 action_digest packing in every slot.
    let expected_msg = message_words(&action_digest);
    for slot in 0..CAPACITY {
        assert_eq!(&words[slot * 15 + 7..slot * 15 + 12], &expected_msg);
    }

    // Zero roster root rejected.
    let mut zero_root_stmt = stmt;
    zero_root_stmt.roster_root = [0u8; 32];
    assert_eq!(
        reconstruct_public_words(&zero_root_stmt, &[rec0, rec1]),
        Err(WireError::ZeroRosterRoot)
    );

    // Record count != threshold rejected.
    assert_eq!(
        reconstruct_public_words(&stmt, &[rec0]),
        Err(WireError::RecordCountMismatch)
    );

    // Unordered or duplicate index rejected.
    assert_eq!(
        reconstruct_public_words(&stmt, &[rec1, rec0]),
        Err(WireError::RosterOrderNotStrictlyAscending)
    );
    assert_eq!(
        reconstruct_public_words(&stmt, &[rec0, rec0]),
        Err(WireError::RosterOrderNotStrictlyAscending)
    );

    // Aliased index >= 128 rejected.
    let mut aliased = rec1;
    aliased.index = 128 + 9;
    assert_eq!(
        reconstruct_public_words(&stmt, &[rec0, aliased]),
        Err(WireError::RosterIndexOutOfRange)
    );

    // Non-canonical Goldilocks limb (>= P) in pk_bytes rejected before Merkle/STARK.
    let mut non_canon = rec1;
    non_canon.pk_bytes[..8].copy_from_slice(&P.to_be_bytes());
    assert_eq!(
        reconstruct_public_words(&stmt, &[rec0, non_canon]),
        Err(WireError::NonCanonicalPublicKey)
    );

    // Tampered sibling rejected.
    let mut bad_sib = rec1;
    bad_sib.siblings[3][0] ^= 0x01;
    assert_eq!(
        reconstruct_public_words(&stmt, &[rec0, bad_sib]),
        Err(WireError::RosterMerkleMismatch)
    );
}

#[test]
fn compiled_vm_matches_native_l2_constraints() {
    let d = [
        Fp::from(7u32),
        Fp::ONE,
        Fp::from(3u32),
        Fp::ZERO,
        Fp::ONE,
        Fp::from(9u32),
    ];
    let air = LeanXmssL2Air::new(d, d, d, d, [0xab; 32]).unwrap();
    let prog = compile_l2_program(&air);

    let inputs: [Fp4; BASE_INPUTS] = core::array::from_fn(|i| {
        Fp4(core::array::from_fn(|j| {
            Fp::from(((i * 13 + j * 29 + 5) % 65521) as u32)
        }))
    });
    let mut expected = Vec::with_capacity(LeanXmssL2Air::NUM_CONSTRAINTS);
    air.eval_constraints(
        Frame {
            x: inputs[L2_OOD_LEN],
            current: &inputs[..WIDTH],
            next: &inputs[SPLIT..L2_OOD_LEN],
            public: &[],
            challenges: [inputs[L2_OOD_LEN + 1], inputs[L2_OOD_LEN + 2]],
            public_eval: inputs[L2_OOD_LEN + 3],
        },
        |v| expected.push(v),
    );
    let actual = prog.execute(&inputs);
    assert_eq!(actual, expected);

    // Ensure Engine types stay exercised without warnings.
    let _ = core::mem::size_of::<Engine<16, L1_FIXED_WIDTH, L1Spec>>();
    let _ = core::mem::size_of::<Engine<1, L2_FIXED_WIDTH, L2Spec>>();
}

#[test]
#[ignore = "full L1 (131,072 rows) + L2 (22-bit grind) prover (runs in release CI via --include-ignored)"]
fn end_to_end_k2_quorum_prove_verify_and_tamper() {
    let ctx = ProverContext::new().expect("ProverContext");
    let action_digest = keccak256(b"glaux.quorum.leanxmss.l2.k2.test");
    let policy = Policy::count_mode(2, 1).unwrap().to_be_bytes();

    let (pk0, mut sk0) =
        keygen_window::<GoldilocksPoseidon2W12>(&[0x31; 32], TREE_HEIGHT, 0, 1).unwrap();
    let (pk1, mut sk1) =
        keygen_window::<GoldilocksPoseidon2W12>(&[0x32; 32], TREE_HEIGHT, 4, 1).unwrap();
    let sig0 = sk0.sign(0, &action_digest).unwrap();
    let sig1 = sk1.sign(5, &action_digest).unwrap();

    let roster = LeanXmssRoster::new(&[(5, pk0), (61, pk1)]).unwrap();
    let rec0 = SignerRecord {
        index: 5,
        pk_bytes: pk0.to_bytes().try_into().unwrap(),
        siblings: roster.open(5).unwrap(),
        epoch: sig0.epoch,
    };
    let rec1 = SignerRecord {
        index: 61,
        pk_bytes: pk1.to_bytes().try_into().unwrap(),
        siblings: roster.open(61).unwrap(),
        epoch: sig1.epoch,
    };
    let stmt = QuorumStatement {
        roster_root: roster.root(),
        action_digest,
        policy,
    };

    let (_l0s, _l1, _l2, wire) =
        prove_quorum(&ctx, &stmt, &[(rec0, sig0), (rec1, sig1)]).expect("k=2 prove_quorum");
    verify_quorum_wire(&ctx, &stmt, &wire).expect("k=2 verify_quorum_wire");

    // Wrong action digest must fail closed.
    let mut bad_stmt = stmt;
    bad_stmt.action_digest[31] ^= 0x80;
    assert!(verify_quorum_wire(&ctx, &bad_stmt, &wire).is_err());

    // Tampered K320 proof byte must fail closed.
    let mut bad_wire = wire;
    let flip = bad_wire.len() - 9;
    bad_wire[flip] ^= 0x01;
    assert!(verify_quorum_wire(&ctx, &stmt, &bad_wire).is_err());
}

#[test]
fn codegen_determinism_and_c16_fixture_verification() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap();
    let eval_path = root.join("quorum/examples/lean-xmss-stark-l2/LeanXmssL2AirEval.sol");
    let fixture_path = root.join("quorum/vectors/quorum/lean-xmss-l2-c16.bin");

    let ctx = ProverContext::new().expect("ProverContext");
    let s1 = render_solidity(&ctx);
    let s2 = render_solidity(&ctx);
    assert_eq!(s1, s2, "codegen output must be strictly deterministic");

    write_or_check_solidity(&ctx, &eval_path, true)
        .expect("LeanXmssL2AirEval.sol must match `generate_c16` codegen (--check)");

    assert!(
        fixture_path.exists(),
        "missing committed C16 fixture: {}",
        fixture_path.display()
    );
    let wire = std::fs::read(&fixture_path).expect("read C16 fixture");
    assert!(wire.len() > CAPACITY * RECORD_BYTES);

    // Reconstruct roster_root from record 0's authenticated Merkle path and verify end-to-end.
    let rec0 = SignerRecord::from_bytes(wire[..RECORD_BYTES].try_into().unwrap());
    let roster_root = lean_xmss_recursion::wire::compute_roster_root(
        usize::from(rec0.index),
        &rec0.pk_bytes,
        &rec0.siblings,
    );
    let action_digest = keccak256(b"glaux.quorum.leanxmss.l2.c16.action.v1");
    let policy = Policy::count_mode(CAPACITY as u32, 1)
        .unwrap()
        .to_be_bytes();
    let stmt = QuorumStatement {
        roster_root,
        action_digest,
        policy,
    };
    verify_quorum_wire(&ctx, &stmt, &wire).expect("valid C16 fixture must verify");

    // Negative checks on the real C16 fixture:
    // 1. Trailing byte rejected.
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(verify_quorum_wire(&ctx, &stmt, &trailing).is_err());

    // 2. Wrong action_digest rejected.
    let mut bad_action = stmt;
    bad_action.action_digest[0] ^= 0x01;
    assert!(verify_quorum_wire(&ctx, &bad_action, &wire).is_err());

    // 3. Wrong policy epoch rejected.
    let mut bad_policy = stmt;
    bad_policy.policy = Policy::count_mode(CAPACITY as u32, 2)
        .unwrap()
        .to_be_bytes();
    assert!(verify_quorum_wire(&ctx, &bad_policy, &wire).is_err());

    // 4. Bit-flip in signer epoch rejected (changes public inputs + statement_hash).
    let mut bad_epoch_wire = wire.clone();
    bad_epoch_wire[RECORD_BYTES - 1] ^= 0x01;
    assert!(verify_quorum_wire(&ctx, &stmt, &bad_epoch_wire).is_err());

    // 5. Bit-flip in L2 OOD region rejected.
    let mut bad_ood_wire = wire.clone();
    bad_ood_wire[CAPACITY * RECORD_BYTES + 200] ^= 0x01;
    assert!(verify_quorum_wire(&ctx, &stmt, &bad_ood_wire).is_err());

    // 6. Bit-flip in K320 multiproof suffix rejected.
    let mut bad_merkle_wire = wire.clone();
    let last = bad_merkle_wire.len() - 17;
    bad_merkle_wire[last] ^= 0x01;
    assert!(
        decode_quorum_wire(&ctx, &stmt, &bad_merkle_wire).is_err(),
        "tampered K320 multiproof byte must fail closed"
    );
}
