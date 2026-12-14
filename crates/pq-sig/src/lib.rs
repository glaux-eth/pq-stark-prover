//! Experimental deterministic P2SPX-C-GL8-128s signatures.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

mod hashes;
mod tree;
mod wire;

use hashes::{Address, Hashes, derive_node};
use pq_field::Fp;
use tree::{Location, Tree};
pub use wire::{DecodeError, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};

pub const N_ELEMS: usize = 2;
pub const H: usize = 63;
pub const D: usize = 7;
pub const H_PRIME: usize = H / D;
pub const W: usize = 16;
pub const WOTS_LEN: usize = 32;
pub const WOTS_TARGET_SUM: usize = 240;
pub const FORS_K: usize = 14;
pub const FORS_A: usize = 12;
const TREES: usize = FORS_K - 1;
pub const VERIFY_PERMUTATIONS: usize = 2042;
type Node = [Fp; N_ELEMS];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey {
    pub seed: Node,
    pub root: Node,
}

pub struct KeyPair {
    pub public_key: PublicKey,
    seed: [u8; 32],
    secret: Node,
    top: Tree,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    r: Node,
    fors_sk: [Node; TREES],
    fors_auth: [[Node; FORS_A]; TREES],
    layers: [Layer; D],
}

#[derive(Clone, Default, Debug, Eq, PartialEq)]
struct Layer {
    counter: Fp,
    wots: [Node; WOTS_LEN],
    auth: [Node; H_PRIME],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifyError {
    ForsConstraint,
    WotsSum,
    RootMismatch,
}

pub fn keygen_from_seed(seed: [u8; 32]) -> KeyPair {
    let secret = derive_node(0, &seed, &[], 0);
    let public_seed = derive_node(1, &seed, &[], 0);
    let top = Tree::hypertree(&mut Hashes::new(public_seed), secret, D - 1, 0);
    let public_key = PublicKey {
        seed: public_seed,
        root: top.root(),
    };
    KeyPair {
        public_key,
        seed,
        secret,
        top,
    }
}

impl KeyPair {
    pub fn sign(&self, msg: &[u8; 32]) -> Signature {
        let mut h = Hashes::new(self.public_key.seed);
        let (r, mut loc) = (0u64..)
            .find_map(|attempt| {
                let r = derive_node(2, &self.seed, msg, attempt);
                let loc = h.message(r, self.public_key.root, msg);
                (loc.fors[TREES] == 0).then_some((r, loc))
            })
            .unwrap();
        let base = loc.base(0);
        let mut sig = Signature {
            r,
            fors_sk: Default::default(),
            fors_auth: Default::default(),
            layers: core::array::from_fn(|_| Layer::default()),
        };
        let roots: [Node; TREES] = core::array::from_fn(|i| {
            let index = loc.fors[i];
            let tree = Tree::fors(&mut h, self.secret, base, i);
            sig.fors_sk[i] = h.f(base.fors_prf(i, index), self.secret);
            sig.fors_auth[i] = tree.path(index);
            tree.root()
        });
        let mut node = h.tl(base.fors_roots(), &roots);
        for (l, layer) in sig.layers.iter_mut().enumerate() {
            let base = loc.base(l);
            let (counter, digits) = (0u64..)
                .find_map(|n| {
                    let counter = Fp::from_canonical_checked(n).unwrap();
                    h.digits(base, node, counter).map(|d| (counter, d))
                })
                .unwrap();
            layer.counter = counter;
            layer.wots = core::array::from_fn(|i| {
                let sk = h.f(base.wots_prf(i), self.secret);
                h.chain(base, i, sk, 0..digits[i])
            });
            let subtree;
            let tree = if l == D - 1 {
                &self.top
            } else {
                subtree = Tree::hypertree(&mut h, self.secret, l, loc.tree);
                &subtree
            };
            layer.auth = tree.path(loc.leaf);
            node = tree.root();
            loc.ascend();
        }
        sig
    }
}

pub fn verify(pk: &PublicKey, msg: &[u8; 32], sig: &Signature) -> Result<(), VerifyError> {
    verify_counting(pk, msg, sig).0
}

/// Count actual permutation calls, including the prefix executed on failure.
pub fn verify_counting(
    pk: &PublicKey,
    msg: &[u8; 32],
    sig: &Signature,
) -> (Result<(), VerifyError>, usize) {
    let mut h = Hashes::new(pk.seed);
    let result = verify_inner(&mut h, pk, msg, sig);
    if result.is_ok() {
        assert_eq!(h.count, VERIFY_PERMUTATIONS);
    }
    (result, h.count)
}

fn verify_inner(
    h: &mut Hashes,
    pk: &PublicKey,
    msg: &[u8; 32],
    sig: &Signature,
) -> Result<(), VerifyError> {
    let mut loc = h.message(sig.r, pk.root, msg);
    if loc.fors[TREES] != 0 {
        return Err(VerifyError::ForsConstraint);
    }
    let base = loc.base(0);
    let roots: [Node; TREES] = core::array::from_fn(|i| {
        let index = loc.fors[i];
        let leaf = h.f(base.fors(i, 0, index), sig.fors_sk[i]);
        h.open(leaf, index, &sig.fors_auth[i], |height, j| {
            base.fors(i, height, j)
        })
    });
    let mut node = h.tl(base.fors_roots(), &roots);
    for (l, layer) in sig.layers.iter().enumerate() {
        let base = loc.base(l);
        let digits = h
            .digits(base, node, layer.counter)
            .ok_or(VerifyError::WotsSum)?;
        let tips: [Node; WOTS_LEN] =
            core::array::from_fn(|i| h.chain(base, i, layer.wots[i], digits[i]..W - 1));
        let leaf = h.tl(base.wots_pk(), &tips);
        node = h.open(leaf, loc.leaf, &layer.auth, |height, j| {
            base.tree_node(height, j)
        });
        loc.ascend();
    }
    if node != pk.root {
        return Err(VerifyError::RootMismatch);
    }
    Ok(())
}

/// Record the exact P8 inputs for AIR witness generation, in reference order.
pub fn verification_inputs(
    pk: &PublicKey,
    msg: &[u8; 32],
    sig: &Signature,
) -> Result<alloc::vec::Vec<[Fp; 8]>, VerifyError> {
    let mut h = Hashes::new(pk.seed);
    h.inputs = Some(alloc::vec::Vec::with_capacity(VERIFY_PERMUTATIONS));
    verify_inner(&mut h, pk, msg, sig)?;
    Ok(h.inputs.unwrap())
}
