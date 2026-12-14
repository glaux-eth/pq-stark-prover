use super::*;
use pq_hash::{keccak256, poseidon2::permute};

const Z: Fp = Fp::ZERO;
const H_MSG: u32 = 7;

/// Domain, layer, keypair and tree are fixed for a WOTS key.
#[derive(Clone, Copy)]
pub(super) struct Address {
    pub layer: usize,
    pub keypair: usize,
    pub tree: u64,
}

impl Address {
    fn pack(self, tag: u64, chain: usize, step: usize) -> Node {
        debug_assert!(tag < 16 && self.layer < D && self.keypair < 512 && self.tree < 1 << 54);
        debug_assert!(chain <= 65535 && step <= 65535);
        let word = (tag << 56)
            | ((self.layer as u64) << 48)
            | ((self.keypair as u64) << 32)
            | ((chain as u64) << 16)
            | step as u64;
        [
            Fp::from_canonical_checked(word).unwrap(),
            Fp::from_canonical_checked(self.tree).unwrap(),
        ]
    }
    pub fn wots_pk(self) -> Node {
        self.pack(1, 0, 0)
    }
    pub fn tree_node(self, height: usize, index: usize) -> Node {
        Self {
            keypair: index,
            ..self
        }
        .pack(2, 0, height)
    }
    pub fn fors(self, tree: usize, height: usize, index: usize) -> Node {
        self.pack(3, tree, (height << FORS_A) | index)
    }
    pub fn fors_roots(self) -> Node {
        self.pack(4, 0, 0)
    }
    pub fn wots_prf(self, chain: usize) -> Node {
        self.pack(5, chain, 0)
    }
    pub fn fors_prf(self, tree: usize, index: usize) -> Node {
        self.pack(6, tree, index)
    }
}

/// Derive a canonical pair by rejecting out-of-range Keccak prefixes.
pub(super) fn derive_node(domain: u8, seed: &[u8; 32], msg: &[u8], attempt: u64) -> Node {
    let mut input = [0u8; 73];
    input[0] = domain;
    input[1..33].copy_from_slice(seed);
    input[33..33 + msg.len()].copy_from_slice(msg);
    let at = 33 + msg.len();
    for retry in attempt.. {
        input[at..at + 8].copy_from_slice(&retry.to_be_bytes());
        let hash = keccak256(&input[..at + 8]);
        if let Some(node) = pq_field::Fp2::from_be_bytes_checked(hash[..16].try_into().unwrap()) {
            return node.0;
        }
    }
    unreachable!()
}

pub(super) struct Hashes {
    seed: Node,
    pub count: usize,
    pub inputs: Option<alloc::vec::Vec<[Fp; 8]>>,
}

impl Hashes {
    pub fn new(seed: Node) -> Self {
        Self {
            seed,
            count: 0,
            inputs: None,
        }
    }
    fn permute(&mut self, state: [Fp; 8]) -> [Fp; 8] {
        self.count += 1;
        if let Some(inputs) = &mut self.inputs {
            inputs.push(state);
        }
        permute(state)
    }
    pub fn f(&mut self, adrs: Node, x: Node) -> Node {
        self.h(adrs, x, [Z; 2])
    }
    pub fn h(&mut self, [a, b]: Node, [x, y]: Node, [u, v]: Node) -> Node {
        let [s, t] = self.seed;
        let [lo, hi, ..] = self.permute([s, t, a, b, x, y, u, v]);
        [lo, hi]
    }
    fn sponge(&mut self, capacity: [Fp; 4], input: &[Fp]) -> [Fp; 4] {
        let mut state = [Z; 8];
        state[4..].copy_from_slice(&capacity);
        for chunk in input.chunks(4) {
            for (lane, &value) in state.iter_mut().zip(chunk) {
                *lane += value;
            }
            state = self.permute(state);
        }
        state[..4].try_into().unwrap()
    }
    pub fn tl(&mut self, [a, b]: Node, inputs: &[Node]) -> Node {
        let [x, y, ..] = self.sponge([self.seed[0], self.seed[1], a, b], inputs.as_flattened());
        [x, y]
    }
    pub fn message(&mut self, r: Node, root: Node, msg: &[u8; 32]) -> Location {
        let mut input = [Z; 14];
        input[..6].copy_from_slice([r, self.seed, root].as_flattened());
        for (limb, bytes) in input[6..].iter_mut().zip(msg.as_chunks::<4>().0.iter()) {
            *limb = Fp::from(u32::from_be_bytes(*bytes));
        }
        let out = self.sponge([Fp::from(H_MSG), Z, Z, Z], &input);
        Location::extract(out)
    }
    pub fn digits(&mut self, base: Address, node: Node, counter: Fp) -> Option<[usize; WOTS_LEN]> {
        // Chain 65535 is reserved for WOTS+C message compression.
        let digest = self.h(base.pack(0, 65535, 0), node, [counter, Z]);
        let digits = core::array::from_fn(|i| {
            ((digest[i / 16].as_u64() >> (60 - 4 * (i % 16))) & 15) as usize
        });
        (digits.iter().sum::<usize>() == WOTS_TARGET_SUM).then_some(digits)
    }
    pub fn chain(
        &mut self,
        base: Address,
        i: usize,
        mut x: Node,
        steps: core::ops::Range<usize>,
    ) -> Node {
        for j in steps {
            x = self.f(base.pack(0, i, j), x);
        }
        x
    }
}
