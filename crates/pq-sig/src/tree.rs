use super::*;
use alloc::{vec, vec::Vec};

pub(super) struct Location {
    pub fors: [usize; FORS_K],
    pub tree: u64,
    pub leaf: usize,
}
impl Location {
    pub fn extract(out: [Fp; 4]) -> Self {
        // Five little-endian 12-bit indices per 60-bit lane.
        let words = out.map(|x| x.as_u64() & ((1 << 60) - 1));
        let fors = core::array::from_fn(|i| ((words[i / 5] >> (12 * (i % 5))) & 4095) as usize);
        let rest = (words[2] >> 48) as u128 | ((words[3] as u128) << 12);
        let tree = rest as u64 & ((1 << 54) - 1);
        let leaf = ((rest >> 54) & 511) as usize;
        Self { fors, tree, leaf }
    }
    pub fn base(&self, layer: usize) -> Address {
        Address {
            layer,
            keypair: self.leaf,
            tree: self.tree,
        }
    }
    pub fn ascend(&mut self) {
        self.leaf = self.tree as usize & 511;
        self.tree >>= H_PRIME;
    }
}

/// Heap order with root at index one. Siblings differ only in the low bit.
pub(super) struct Tree(Vec<Node>);
impl Tree {
    pub fn root(&self) -> Node {
        self.0[1]
    }
    pub fn path<const N: usize>(&self, index: usize) -> [Node; N] {
        let first = self.0.len() / 2;
        debug_assert_eq!(first, 1 << N);
        core::array::from_fn(|i| self.0[((first + index) >> i) ^ 1])
    }
    fn build(
        h: &mut Hashes,
        depth: usize,
        mut leaf: impl FnMut(&mut Hashes, usize) -> Node,
        parent: impl Fn(usize, usize) -> Node,
    ) -> Self {
        let size = 1 << depth;
        let mut nodes = vec![[Fp::ZERO; 2]; 2 * size];
        for i in 0..size {
            nodes[size + i] = leaf(h, i);
        }
        for height in 1..=depth {
            let width = size >> height;
            for j in 0..width {
                let i = width + j;
                nodes[i] = h.h(parent(height, j), nodes[2 * i], nodes[2 * i + 1]);
            }
        }
        Self(nodes)
    }
    pub fn fors(h: &mut Hashes, secret: Node, base: Address, i: usize) -> Self {
        Self::build(
            h,
            FORS_A,
            |h, j| {
                let sk = h.f(base.fors_prf(i, j), secret);
                h.f(base.fors(i, 0, j), sk)
            },
            |height, j| base.fors(i, height, j),
        )
    }
    pub fn hypertree(h: &mut Hashes, secret: Node, layer: usize, tree: u64) -> Self {
        let base = Address {
            layer,
            keypair: 0,
            tree,
        };
        Self::build(
            h,
            H_PRIME,
            |h, keypair| {
                let addr = Address { keypair, ..base };
                let tips: [Node; WOTS_LEN] = core::array::from_fn(|i| {
                    let sk = h.f(addr.wots_prf(i), secret);
                    h.chain(addr, i, sk, 0..W - 1)
                });
                h.tl(addr.wots_pk(), &tips)
            },
            |height, j| base.tree_node(height, j),
        )
    }
}

impl Hashes {
    pub fn open(
        &mut self,
        mut x: Node,
        mut index: usize,
        path: &[Node],
        parent: impl Fn(usize, usize) -> Node,
    ) -> Node {
        for (i, &other) in path.iter().enumerate() {
            let (left, right) = if index & 1 == 0 {
                (x, other)
            } else {
                (other, x)
            };
            index >>= 1;
            x = self.h(parent(i + 1, index), left, right);
        }
        x
    }
}
