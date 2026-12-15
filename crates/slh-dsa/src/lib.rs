//! Pure FIPS 205 SLH-DSA-SHA2-128s. Callers supply independently sampled seeds.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{vec, vec::Vec};
pub mod adrs;
mod fors;
pub mod sha256;
pub mod wots;
mod xmss;
use adrs::*;
use sha256::{compress, pk_seed_midstate};
pub const N: usize = 16;
pub const H: usize = 63;
pub const D: usize = 7;
pub const HP: usize = H / D;
pub const A: usize = 12;
pub const K: usize = 14;
pub const W: usize = 16;
pub const LEN1: usize = 32;
pub const LEN2: usize = 3;
pub const LEN: usize = LEN1 + LEN2;
pub const PK_LEN: usize = 32;
pub const SK_LEN: usize = 64;
pub const SIG_LEN: usize = N * (1 + K * (1 + A) + D * (LEN + HP));
pub type Node = [u8; N];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub seed: Node,
    pub root: Node,
}
impl PublicKey {
    pub fn from_bytes(b: &[u8; 32]) -> Self {
        Self {
            seed: b[..N].try_into().unwrap(),
            root: b[N..].try_into().unwrap(),
        }
    }
    pub fn to_bytes(self) -> [u8; 32] {
        [self.seed, self.root].as_flattened().try_into().unwrap()
    }
}
pub struct SecretKey {
    seed: Node,
    prf: Node,
    pk: PublicKey,
}
impl SecretKey {
    pub fn from_bytes(b: &[u8; 64]) -> Self {
        Self {
            seed: b[..16].try_into().unwrap(),
            prf: b[16..32].try_into().unwrap(),
            pk: PublicKey::from_bytes(b[32..].try_into().unwrap()),
        }
    }
    pub fn to_bytes(&self) -> [u8; 64] {
        [self.seed, self.prf, self.pk.seed, self.pk.root]
            .as_flattened()
            .try_into()
            .unwrap()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(pub [u8; SIG_LEN]);
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    Context,
}
impl Signature {
    pub fn as_bytes(&self) -> &[u8; SIG_LEN] {
        &self.0
    }
    pub fn from_bytes(s: &[u8]) -> Result<Self, Error> {
        Ok(Self(s.try_into().map_err(|_| Error::Length)?))
    }
}
pub struct LayerTrace {
    pub tree: u64,
    pub leaf: usize,
    pub message: Node,
    pub digits: [u8; LEN],
    pub chains: [Node; LEN],
    pub tips: [Node; LEN],
    pub auth: [Node; HP],
}
pub struct SlhVerifyTrace {
    /// Actual compression inputs in verification order, excluding AIR padding.
    pub blocks: Vec<[u8; 64]>,
    pub midstate: [u32; 8],
    pub digest: [u8; 30],
    pub indices: [usize; K],
    pub fors: [[Node; A + 1]; K],
    pub layers: Vec<LayerTrace>,
}

struct Hashes {
    mid: [u32; 8],
    record: Option<Vec<[u8; 64]>>,
}
impl Hashes {
    fn new(seed: &Node) -> Self {
        Self {
            mid: pk_seed_midstate(seed),
            record: None,
        }
    }
    /// One compression for F, H and PRF. T_l streams additional full blocks.
    fn tweak(&mut self, addr: AdrsC, input: &[Node]) -> Node {
        let mut state = self.mid;
        let mut block = [0; 64];
        block[..22].copy_from_slice(&addr.0);
        let data = input.as_flattened();
        let len = 22 + data.len();
        let count = (len + 9).div_ceil(64);
        for i in 0..count {
            let start = if i == 0 { 22 } else { 0 };
            let pos = 64 * i + start - 22;
            let n = (64 - start).min(data.len().saturating_sub(pos));
            if n != 0 {
                block[start..start + n].copy_from_slice(&data[pos..pos + n])
            }
            if len / 64 == i {
                block[len % 64] = 128
            }
            if i + 1 == count {
                block[56..].copy_from_slice(&(8 * (64 + len) as u64).to_be_bytes())
            }
            compress(&mut state, &block);
            if let Some(log) = &mut self.record {
                log.push(block)
            }
            block = [0; 64];
        }
        sha256::bytes(state)[..N].try_into().unwrap()
    }
    fn parent(&mut self, mut addr: AdrsC, height: usize, idx: usize, nodes: [Node; 2]) -> Node {
        addr.set_tree_height(height as u32);
        addr.set_tree_index(idx as u32);
        self.tweak(addr, &nodes)
    }
    fn climb(&mut self, addr: AdrsC, mut idx: usize, mut node: Node, path: &[Node]) -> Node {
        for (h, &sibling) in path.iter().enumerate() {
            let pair = if idx & 1 == 0 {
                [node, sibling]
            } else {
                [sibling, node]
            };
            idx >>= 1;
            node = self.parent(addr, h + 1, idx, pair);
        }
        node
    }
}
/// Compute one subtree and optionally collect a leaf's authentication path.
fn subtree(
    h: &mut Hashes,
    addr: AdrsC,
    offset: usize,
    target: usize,
    path: &mut [Node],
    leaf: impl Fn(&mut Hashes, usize) -> Node,
) -> Node {
    let mut nodes: Vec<_> = (0..1 << path.len()).map(|i| leaf(h, offset + i)).collect();
    for (level, sibling) in path.iter_mut().enumerate() {
        *sibling = nodes[(target >> level) ^ 1];
        for i in 0..nodes.len() / 2 {
            nodes[i] = h.parent(
                addr,
                level + 1,
                (offset >> (level + 1)) + i,
                [nodes[2 * i], nodes[2 * i + 1]],
            );
        }
        nodes.truncate(nodes.len() / 2);
    }
    nodes[0]
}
pub fn keygen_internal(sk_seed: Node, sk_prf: Node, pk_seed: Node) -> (PublicKey, SecretKey) {
    let root = xmss::tree(
        &mut Hashes::new(&pk_seed),
        sk_seed,
        D - 1,
        0,
        0,
        &mut [[0; N]; HP],
    );
    let pk = PublicKey {
        seed: pk_seed,
        root,
    };
    (
        pk,
        SecretKey {
            seed: sk_seed,
            prf: sk_prf,
            pk,
        },
    )
}
fn prefix(msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    let mut data = vec![0, u8::try_from(ctx.len()).map_err(|_| Error::Context)?];
    data.extend(ctx);
    data.extend(msg);
    Ok(data)
}
fn parse(d: &[u8; 30]) -> ([usize; K], u64, usize) {
    let indices = core::array::from_fn(|i| {
        let j = i * 3 / 2;
        let x = u16::from_be_bytes([d[j], d[j + 1]]);
        ((x >> if i % 2 == 0 { 4 } else { 0 }) & 4095) as usize
    });
    let tree = u64::from_be_bytes(d[20..28].try_into().unwrap()) & ((1 << 54) - 1);
    (
        indices,
        tree,
        u16::from_be_bytes([d[28], d[29]]) as usize & 511,
    )
}
fn randomizer(key: Node, rand: Node, m: &[u8]) -> Node {
    let pad = |x| {
        let mut b = [x; 64];
        for (v, k) in b.iter_mut().zip(key) {
            *v ^= k
        }
        b
    };
    let inner = sha256::hash(&[&pad(0x36), &rand, m], &mut Vec::new());
    sha256::hash(&[&pad(0x5c), &inner], &mut Vec::new())[..16]
        .try_into()
        .unwrap()
}
pub fn sign_pure(sk: &SecretKey, msg: &[u8; 32], opt_rand: Option<Node>) -> Signature {
    sign_with_ctx(sk, msg, b"", opt_rand).unwrap()
}
pub fn sign_with_ctx(
    sk: &SecretKey,
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<Node>,
) -> Result<Signature, Error> {
    let m = prefix(msg, ctx)?;
    let r = randomizer(sk.prf, opt_rand.unwrap_or(sk.pk.seed), &m);
    let d = sha256::h_msg_sha2_128s(&r, &sk.pk.to_bytes(), &m, &mut Vec::new());
    let (indices, mut tree, mut leaf) = parse(&d);
    let mut h = Hashes::new(&sk.pk.seed);
    let mut sig = vec![r];
    let mut node = fors::sign(&mut h, sk.seed, tree, leaf, indices, &mut sig);
    for layer in 0..D {
        sig.extend(wots::sign(&mut h, sk.seed, layer, tree, leaf, node));
        let mut path = [[0; N]; HP];
        node = xmss::tree(&mut h, sk.seed, layer, tree, leaf, &mut path);
        sig.extend(path);
        leaf = tree as usize & 511;
        tree >>= HP;
    }
    Signature::from_bytes(sig.as_flattened())
}
pub fn verify_pure(pk: &PublicKey, msg: &[u8; 32], sig: &Signature) -> bool {
    verify_with_ctx(pk, msg, b"", sig.as_bytes())
}
pub fn verify_with_ctx(pk: &PublicKey, msg: &[u8], ctx: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(sig) = Signature::from_bytes(sig_bytes) else {
        return false;
    };
    prefix(msg, ctx).is_ok_and(|m| verify(pk, &m, &sig, false).is_some())
}
pub fn trace_verify_pure(
    pk: &PublicKey,
    msg: &[u8; 32],
    sig: &Signature,
) -> Option<SlhVerifyTrace> {
    verify(pk, &prefix(msg, b"").ok()?, sig, true)
}
fn verify(pk: &PublicKey, m: &[u8], sig: &Signature, record: bool) -> Option<SlhVerifyTrace> {
    let (nodes, _) = sig.0.as_chunks::<N>();
    let mut blocks = vec![sha256::seed_block(&pk.seed)];
    let digest = sha256::h_msg_sha2_128s(&nodes[0], &pk.to_bytes(), m, &mut blocks);
    let (indices, mut tree, mut leaf) = parse(&digest);
    let mut h = Hashes::new(&pk.seed);
    h.record = record.then_some(blocks);
    let (paths, ht) = nodes[1..].split_at(K * (A + 1));
    let fors = paths.as_chunks::<{ A + 1 }>().0.try_into().unwrap();
    let mut node = fors::recover(&mut h, tree, leaf, indices, &fors);
    let mut layers = Vec::new();
    for (layer, chunk) in ht.as_chunks::<{ LEN + HP }>().0.iter().enumerate() {
        let message = node;
        let digits = wots::digits(message);
        let chains = chunk[..LEN].try_into().unwrap();
        let auth: [Node; HP] = chunk[LEN..].try_into().unwrap();
        let tips = wots::recover(&mut h, layer, tree, leaf, chains, digits);
        let key = h.tweak(AdrsC::new(layer, tree, WOTS_PK, leaf), &tips);
        node = h.climb(AdrsC::new(layer, tree, TREE, 0), leaf, key, &auth);
        if record {
            layers.push(LayerTrace {
                tree,
                leaf,
                message,
                digits,
                chains,
                tips,
                auth,
            })
        }
        leaf = tree as usize & 511;
        tree >>= HP;
    }
    (node == pk.root).then(|| SlhVerifyTrace {
        blocks: h.record.unwrap_or_default(),
        midstate: h.mid,
        digest,
        indices,
        fors,
        layers,
    })
}
