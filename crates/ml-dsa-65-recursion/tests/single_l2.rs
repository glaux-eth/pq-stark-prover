//! Recursive L1a/L1b/L2 geometry, Johnson soundness budget, `MlDsa65L2AirEval.sol`
//! codegen parity, and EVM multiproof wire framing / negative tests.

#![forbid(unsafe_code)]

use ml_dsa_65::{keygen, sign, verify};
use ml_dsa_65_recursion::*;
use pq_hash::keccak256;
use stark_core::{Air, ood_len};

#[path = "../examples/codegen.rs"]
mod codegen;

const CANONICAL_DOMAIN_SEED: &[u8] = b"glaux.mldsa65.quorum.domain.v1";
const CANONICAL_ACTION_SEED: &[u8] = b"glaux.mldsa65.quorum.c16.distinct.action.v1";

fn deterministic_seed(member_ordinal: usize) -> [u8; 32] {
    let mut preimage = Vec::from(b"glaux.mldsa65.c16.member.seed.v1".as_slice());
    preimage.extend_from_slice(&(member_ordinal as u64).to_be_bytes());
    keccak256(&preimage)
}

#[test]
fn recursion_geometry_soundness_and_codegen_parity() {
    let l1a_budget = L1a::geometry().unwrap();
    assert!(l1a_budget.schedule_rows < L1A_PERIOD);
    assert!(l1a_budget.lane_rows.iter().all(|&n| n < L1A_PERIOD));

    let l1b_budget = L1b::<4>::geometry().unwrap();
    assert!(l1b_budget.schedule_rows < L1B_PERIOD);
    assert!(l1b_budget.lane_rows.iter().all(|&n| n < L1B_PERIOD));

    let slot = SingleSlot::new().unwrap();
    let l2_budget = slot.budget();
    assert!(l2_budget.schedule_rows < SingleSlot::PERIOD);
    assert!(l2_budget.lane_rows.iter().all(|&n| n < SingleSlot::PERIOD));
    assert_eq!(l2_budget.query_bits, 21);
    assert_eq!(ood_len::<MlDsa65WrapAir>(), 277);
    assert_eq!(
        SingleSlot::child_key().unwrap().root,
        L1b::<4>::key().unwrap().root
    );

    let union = single_l2_union_bits();
    assert!(
        union > 100.0,
        "expected > 100-bit Johnson union, got {union}"
    );

    assert!(
        codegen::generate()
            == include_str!("../../../quorum/examples/mldsa65-stark-l2/MlDsa65L2AirEval.sol"),
        "MlDsa65L2AirEval.sol does not match codegen::generate(); run `cargo run --release --offline -p ml-dsa-65-recursion --example codegen`"
    );
}

#[test]
fn wrap_air_header_framing_and_policy_guards() {
    let members: Vec<MlDsaMember> = (1..=4usize)
        .map(|i| {
            let (pk, _) = keygen(&deterministic_seed(i));
            MlDsaMember::new(pk, 1)
        })
        .collect();
    let roster = MlDsaRoster::new(&members).unwrap();
    let root = roster.erc8569_root();
    let dom = keccak256(CANONICAL_DOMAIN_SEED);
    let act = keccak256(CANONICAL_ACTION_SEED);
    let policy = Policy::new(Mode::Unweighted, 16, 2, 1).unwrap().to_bytes();

    let records: Vec<WireSignerRecord> = (0..4u8)
        .map(|idx| {
            let (id_bytes, m) = roster.member_at(idx).unwrap();
            WireSignerRecord {
                path: roster.keccak_path(id_bytes).unwrap(),
                weight: m.weight,
                key_id: decode_hash(id_bytes).unwrap(),
            }
        })
        .collect();

    let two = MlDsa65WrapAir::new(root, dom, act, policy, &records[..2]).unwrap();
    let four = MlDsa65WrapAir::new(root, dom, act, policy, &records).unwrap();
    assert_ne!(two.public_inputs_hash(), four.public_inputs_hash());
    assert_eq!(two.header()[0], SCHEME_ID_ML_DSA_65);
    assert_eq!(two.header()[1], MLDSA_PURE_MODE);
    assert_eq!(two.header()[34], 2);
    assert_eq!(four.header()[34], 4);
    assert_eq!(
        four.public_inputs_hash(),
        Some(keccak256(&four.header()[..four.header().len() - 48]))
    );

    // Reject empty, under-threshold, duplicate, out-of-order, zero-root, and non-C16 policy.
    assert!(MlDsa65WrapAir::new(root, dom, act, policy, &[]).is_err());
    assert!(MlDsa65WrapAir::new(root, dom, act, policy, &records[..1]).is_err());
    assert!(MlDsa65WrapAir::new(root, dom, act, policy, &[records[0], records[0]]).is_err());
    assert!(MlDsa65WrapAir::new(root, dom, act, policy, &[records[1], records[0]]).is_err());
    assert!(MlDsa65WrapAir::new([0; 32], dom, act, policy, &records[..2]).is_err());
    let c64 = Policy::new(Mode::Unweighted, 64, 2, 1).unwrap().to_bytes();
    assert!(MlDsa65WrapAir::new(root, dom, act, c64, &records[..2]).is_err());
}

#[test]
fn verified_evm_roundtrip_and_wire_mutations() {
    let domain_hash = keccak256(CANONICAL_DOMAIN_SEED);
    let action_hash = keccak256(CANONICAL_ACTION_SEED);
    let msg = signing_message(&domain_hash, &action_hash);

    let mut keypairs = Vec::with_capacity(7);
    let mut members = Vec::with_capacity(7);
    for idx in 0..7 {
        let (pk, sk) = keygen(&deterministic_seed(idx + 1));
        members.push(MlDsaMember::new(pk, 1));
        keypairs.push((pk, sk));
    }
    let roster = MlDsaRoster::new(&members).unwrap();
    let policy_word = Policy::new(Mode::Unweighted, 16, 4, 1).unwrap().to_bytes();

    let chosen = [0u8, 2, 4, 6];
    let mut records = Vec::with_capacity(4);
    for &idx in &chosen {
        let (id_bytes, m) = roster.member_at(idx).unwrap();
        let (_, sk) = keypairs
            .iter()
            .find(|(pk, _)| pk == &*m.public_key)
            .unwrap();
        let sig = sign(sk, &msg, b"").unwrap();
        assert!(verify(&*m.public_key, &msg, b"", &sig));
        records.push(WireSignerRecord {
            path: roster.keccak_path(id_bytes).unwrap(),
            weight: m.weight,
            key_id: decode_hash(id_bytes).unwrap(),
        });
    }

    let wrap = MlDsa65WrapAir::new(
        roster.erc8569_root(),
        domain_hash,
        action_hash,
        policy_word,
        &records,
    )
    .unwrap();

    let mut wire = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../quorum/vectors/quorum/mldsa65-l2-c16.bin"
    ))
    .expect("quorum/vectors/quorum/mldsa65-l2-c16.bin missing: run `cargo run --release --offline -p ml-dsa-65-recursion --example c16_mldsa65` first");

    let proof = wrap.from_evm_wire(&wire).unwrap();
    assert_eq!(wrap.to_evm_wire(&proof).unwrap(), wire);

    let end = 163 + 4 * 277;
    let p_start = wrap.header().len(); // end + 32 + 48
    for offset in [
        0,
        1,
        2,
        34,
        35,
        67,
        99,
        131,
        163,
        164,
        168,
        216,
        163 + 277,
        end,
        end + 32,
        p_start,
        p_start + 48,
        p_start + 96,
        p_start + 144,
        p_start + 6792,
        p_start + 7320,
        wire.len() - 1,
    ] {
        wire[offset] ^= 0x01;
        assert!(
            wrap.from_evm_wire(&wire).is_err(),
            "accepted wire bit-flip at byte {offset}"
        );
        wire[offset] ^= 0x01;
    }

    assert!(wrap.from_evm_wire(&wire[..wire.len() - 1]).is_err());
    wire.push(0);
    assert!(wrap.from_evm_wire(&wire).is_err());
    wire.pop();

    // Noncanonical Goldilocks limb (>= P) in OOD opening rejected.
    wire[p_start + 144..p_start + 152].copy_from_slice(&pq_field::P.to_be_bytes());
    assert!(wrap.from_evm_wire(&wire).is_err());
}
