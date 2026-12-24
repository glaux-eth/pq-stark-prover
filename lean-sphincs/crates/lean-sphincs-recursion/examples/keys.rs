#![forbid(unsafe_code)]
use lean_sphincs_recursion::*;
fn main() {
    let pad = DomainPad::Keccak256;
    let b = L1b::<4>::new(pad, &L1a::key(pad)).unwrap();
    let key = b.preprocess_single().unwrap().key();
    assert_eq!(key.root, SingleSlot::child_key().unwrap().root);
    let slot = SingleSlot::new().unwrap();
    eprintln!("{:?}", slot.budget());
    let key = slot.preprocess().unwrap().key();
    assert_eq!(key.root, Some(L2_FIXED_ROOT));
    eprintln!("C16 Johnson union {:.12} bits", single_l2_union_bits());
}
