#![forbid(unsafe_code)]
use lean_sphincs_recursion::*;
use pq_hash::keccak256;
use stark_core::{Air, Error, ood_len};

#[allow(dead_code)]
#[path = "../../lean-sphincs-air/tests/common/mod.rs"]
mod common;

#[path = "../examples/codegen.rs"]
mod codegen;

#[test]
fn generated_solidity_matches_air() {
    assert!(
        codegen::generate()
            == include_str!(
                "../../../../quorum/examples/leansphincs-stark-l2/LeanSphincsL2AirEval.sol"
            )
    );
    let slot = SingleSlot::new().unwrap();
    let budget = slot.budget();
    assert_eq!(budget.schedule_rows, 5728);
    assert_eq!(budget.lane_rows, [6427, 6489]);
    assert_eq!(budget.query_bits, 21);
    assert_eq!(ood_len::<LeanSphincsWrapAir>(), 277);
    assert_eq!(
        SingleSlot::child_key().unwrap().root,
        L1b::<4>::key(DomainPad::Keccak256).unwrap().root
    );
    assert!((single_l2_union_bits() - 101.815091603348).abs() < 1e-10);
}

fn air(pairs: &[Pair]) -> Result<LeanSphincsWrapAir, Error> {
    LeanSphincsWrapAir::new(&BatchStatement {
        pad: DomainPad::Keccak256,
        pairs,
    })
}

#[test]
fn canonical_batches() {
    let mut pairs: [Pair; 16] = core::array::from_fn(|i| ([i as u8; 40], [0xa5; 40]));
    let one = air(&pairs[..1]).unwrap();
    let full = air(&pairs).unwrap();
    assert_ne!(one.public_inputs_hash(), full.public_inputs_hash());
    assert_eq!(one.public_words(), &full.public_words()[..14].repeat(16));
    assert_eq!(full.header()[34], 16);
    assert_eq!(full.header()[130], 16);
    assert_eq!(
        full.public_inputs_hash(),
        Some(keccak256(&full.header()[..full.header().len() - 48]))
    );
    assert!(air(&[]).is_err());
    assert!(air(&[pairs[0]; 17]).is_err());
    assert!(air(&[pairs[0]; 2]).is_err());
    assert!(air(&[pairs[1], pairs[0]]).is_err());
    pairs[15].1[0] ^= 1;
    assert!(air(&pairs).is_err());
    assert!(
        LeanSphincsWrapAir::new(&BatchStatement {
            pad: DomainPad::Shake256,
            pairs: &pairs[..1]
        })
        .is_err()
    );
}

#[test]
fn verified_evm_roundtrip() {
    let (pk, msg, sig) = common::split(common::VALID[0]);
    let st = L0Statement {
        pk: *pk,
        msg: *msg,
        pad: DomainPad::Keccak256,
    };
    let wrap = air(&[(*pk, *msg)]).unwrap();
    assert_eq!(wrap.public_words(), st.public_words().repeat(16));
    assert!(lean_sphincs_core::verify(pk, msg, sig));
    let mut wire = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../quorum/vectors/quorum/leansphincs-l2-c16.bin"
    ))
    .unwrap();
    assert_eq!(wire.len(), 138483);
    assert_eq!(
        keccak256(&wire),
        [
            0x12, 0xf5, 0x65, 0x78, 0xd4, 0x9d, 0x2d, 0xda, 0xa7, 0x35, 0x9d, 0xdc, 0x4d, 0xb2,
            0xe3, 0xf1, 0x18, 0x81, 0xdf, 0xb6, 0xfe, 0xeb, 0xe6, 0x7a, 0xf1, 0x80, 0xa1, 0x01,
            0x41, 0x37, 0x87, 0xfa
        ]
    );
    let proof = wrap.from_evm_wire(&wire).unwrap();
    assert_eq!(wrap.to_evm_wire(&proof).unwrap(), wire);
    let at = wrap.header().len();
    for i in [
        0,
        1,
        2,
        34,
        35,
        67,
        99,
        130,
        131,
        171,
        203,
        at,
        at + 48,
        at + 96,
        at + 144,
        at + 6792,
        at + 7328,
        wire.len() - 1,
    ] {
        wire[i] ^= 1;
        assert!(
            wrap.from_evm_wire(&wire).is_err(),
            "accepted mutation at {i}"
        );
        wire[i] ^= 1;
    }
    assert!(wrap.from_evm_wire(&wire[..wire.len() - 1]).is_err());
    wire.push(0);
    assert!(wrap.from_evm_wire(&wire).is_err());
    wire.pop();
    wire[at + 144..at + 152].copy_from_slice(&pq_field::P.to_be_bytes());
    assert!(wrap.from_evm_wire(&wire).is_err());
}
