//! Poseidon2-W12 roster and the recursive quorum AIRs.
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate self as quorum_air;
pub mod encoding;
pub mod fold;
pub mod fp4;
pub mod l0;
pub mod l1a;
pub mod l1b;
pub mod roster;
pub mod security;
pub mod wrap;

mod recursion;

pub use encoding::{DigestBytes, Word};
pub use l1a::QuorumFoldAir;
pub use l1b::QuorumL1bAir;

fn leaf_domain(layer: quorum_zk::Layer, tree: usize) -> stark_core::Result<quorum_zk::LeafDomain> {
    leaf_domain_ext::<pq_field::Fp3>(layer, tree)
}
fn leaf_domain_ext<E: stark_core::ExtField>(
    layer: quorum_zk::Layer,
    tree: usize,
) -> stark_core::Result<quorum_zk::LeafDomain> {
    use quorum_zk::Tree::*;
    let oracle = match tree {
        0 => Main,
        2 => Auxiliary,
        3 => Quotient,
        4.. => Fri((tree - 4) as u8),
        _ => return Err(stark_core::Error::Shape),
    };
    quorum_zk::LeafDomain::new_ext::<E>(layer, oracle).map_err(|_| stark_core::Error::Shape)
}
fn prefix(
    salt: Option<[u8; 32]>,
    width: usize,
    draw: u64,
    depth: usize,
    rotation: usize,
) -> stark_core::Result<[pq_field::Fp; 6]> {
    use pq_field::Fp;
    let mask = (1 << depth) - 1;
    let index = ((draw & mask) >> rotation | (draw << (depth - rotation))) & mask;
    let mut data = [Fp::ZERO; 6];
    data[0] = Fp::from(index as u32);
    data[1] = Fp::from(width as u32);
    for (dst, &v) in data[2..]
        .iter_mut()
        .zip(salt.ok_or(stark_core::Error::Shape)?.as_chunks::<8>().0)
    {
        *dst = Fp::from_be_bytes_checked(v).ok_or(stark_core::Error::Shape)?;
    }
    Ok(data)
}
