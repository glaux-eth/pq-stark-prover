//! Base-16 WOTS+ chains and big-endian checksum.
use super::*;

pub fn digits(m: Node) -> [u8; LEN] {
    let mut d = [0; LEN];
    let mut sum = 0usize;
    for (i, x) in d[..LEN1].iter_mut().enumerate() {
        *x = (m[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 15;
        sum += 15 - *x as usize;
    }
    for i in 0..LEN2 {
        d[LEN1 + i] = ((sum >> (8 - 4 * i)) & 15) as u8
    }
    d
}
fn chain(h: &mut Hashes, mut addr: AdrsC, mut node: Node, steps: core::ops::Range<u8>) -> Node {
    for step in steps {
        addr.set_hash(step as u32);
        node = h.tweak(addr, &[node])
    }
    node
}
pub(super) fn derive(
    h: &mut Hashes,
    seed: Node,
    l: usize,
    t: u64,
    leaf: usize,
    steps: [u8; LEN],
) -> [Node; LEN] {
    core::array::from_fn(|i| {
        let mut addr = AdrsC::new(l, t, WOTS_PRF, leaf);
        addr.set_chain(i as u32);
        let secret = h.tweak(addr, &[seed]);
        let mut addr = AdrsC::new(l, t, WOTS_HASH, leaf);
        addr.set_chain(i as u32);
        chain(h, addr, secret, 0..steps[i])
    })
}
pub(super) fn sign(
    h: &mut Hashes,
    seed: Node,
    l: usize,
    t: u64,
    leaf: usize,
    m: Node,
) -> [Node; LEN] {
    derive(h, seed, l, t, leaf, digits(m))
}
pub(super) fn recover(
    h: &mut Hashes,
    l: usize,
    t: u64,
    leaf: usize,
    chains: [Node; LEN],
    digits: [u8; LEN],
) -> [Node; LEN] {
    core::array::from_fn(|i| {
        let mut addr = AdrsC::new(l, t, WOTS_HASH, leaf);
        addr.set_chain(i as u32);
        chain(h, addr, chains[i], digits[i]..15)
    })
}
