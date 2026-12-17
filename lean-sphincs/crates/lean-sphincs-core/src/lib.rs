//! Experimental leanSPHINCS verification following ethereum/lean-sphincs d06a1ad1.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;
pub mod keccak;
pub use keccak::DomainPad;
use keccak::{Block, State};

pub const SCHEME_ID_LEAN_SPHINCS: u8 = 2;
pub const N: usize = 20;
pub const LAYERS: [usize; 3] = [5, 5, 20];
pub const K: usize = 17;
pub const A: usize = 10;
pub const V: usize = 40;
pub const W: usize = 16;
pub const T: usize = 375;
pub const MSG_LEN: usize = 40;
pub const PK_LEN: usize = 40;
pub const SEED_LEN: usize = 32;
pub const SIG_LEN: usize = 6772;
pub const CONTEXT: &[u8; 18] = b"leanSPHINCS:160-v1";
pub const FRAME: &[u8; 20] = b"\x00\x12leanSPHINCS:160-v1";
pub const VERIFY_HASHES: usize = 900;
pub const VERIFY_PERMUTATIONS: usize = 920;
const FORS_BYTES: usize = K * (A + 1) * N;
const _: () = assert!(
    SIG_LEN
        == N + FORS_BYTES + LAYERS.len() * (4 + V * N) + (LAYERS[0] + LAYERS[1] + LAYERS[2]) * N
);

type Node = [u8; N];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallTag {
    MessageDigest,
    ForsTree,
    ForsRoots,
    Encoding,
    WotsChain,
    WotsPublicKey,
    Hypertree,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permutation {
    pub tag: CallTag,
    /// Zero starts a fresh sponge. Later blocks preserve all 25 lanes.
    pub block_index: usize,
    pub block: Block,
    pub pre_xor: State,
    pub input: State,
    pub output: State,
}

#[derive(Debug)]
pub struct LeanSphincsTrace {
    pub permutations: Vec<Permutation>,
}

#[derive(Clone, Copy)]
struct Position {
    layer: u8,
    tree: u32,
    leaf: u32,
}

impl Position {
    fn new(index: u32, layer: usize) -> Self {
        let height = LAYERS[layer];
        Self {
            layer: layer as u8,
            tree: index >> height,
            leaf: index & ((1 << height) - 1),
        }
    }

    /// FIPS 205 compressed address, with the key pair cleared for TREE.
    fn address(self, tag: CallTag, word2: usize, word3: usize) -> [u8; 22] {
        let mut a = [0; 22];
        a[0] = self.layer;
        a[1..9].copy_from_slice(&u64::from(self.tree).to_be_bytes());
        a[9] = match tag {
            CallTag::WotsChain => 0,
            CallTag::WotsPublicKey => 1,
            CallTag::Hypertree => 2,
            CallTag::ForsTree => 3,
            CallTag::ForsRoots => 4,
            CallTag::Encoding => 7,
            CallTag::MessageDigest => unreachable!(),
        };
        if tag != CallTag::Hypertree {
            a[10..14].copy_from_slice(&self.leaf.to_be_bytes());
        }
        a[14..18].copy_from_slice(&(word2 as u32).to_be_bytes());
        a[18..].copy_from_slice(&(word3 as u32).to_be_bytes());
        a
    }
}

struct Verifier<'a, F> {
    prefix: &'a Node,
    pad: DomainPad,
    record: F,
}

impl<F: FnMut(Permutation)> Verifier<'_, F> {
    fn hash(&mut self, tag: CallTag, data: &[u8]) -> [u8; 32] {
        let mut state = [0; 25];
        for (block_index, block) in keccak::padded_blocks(data, self.pad).enumerate() {
            let pre_xor = state;
            keccak::absorb(&mut state, &block);
            let input = state;
            keccak::keccak_f1600(&mut state);
            (self.record)(Permutation {
                tag,
                block_index,
                block,
                pre_xor,
                input,
                output: state,
            });
        }
        keccak::digest(&state)
    }

    fn th(&mut self, pos: Position, tag: CallTag, w2: usize, w3: usize, data: &[u8]) -> Node {
        let mut buf = [0; N + 22 + V * N];
        let len = N + 22 + data.len();
        buf[..N].copy_from_slice(self.prefix);
        buf[N..N + 22].copy_from_slice(&pos.address(tag, w2, w3));
        buf[N + 22..len].copy_from_slice(data);
        *self.hash(tag, &buf[..len]).first_chunk().unwrap()
    }

    fn climb(
        &mut self,
        pos: Position,
        tag: CallTag,
        mut value: Node,
        mut index: usize,
        path: &[u8],
    ) -> Node {
        for (level, sibling) in path.as_chunks::<N>().0.iter().enumerate() {
            let mut pair = [0; 2 * N];
            let (left, right) = if index & 1 == 0 {
                (&value, sibling)
            } else {
                (sibling, &value)
            };
            pair[..N].copy_from_slice(left);
            pair[N..].copy_from_slice(right);
            index >>= 1;
            value = self.th(pos, tag, level + 1, index, &pair);
        }
        value
    }

    fn fors(&mut self, pos: Position, digest: &[u8; 32], sig: &[u8]) -> Node {
        let mut roots = [[0; N]; K];
        for (c, opening) in sig.as_chunks::<{ (A + 1) * N }>().0.iter().enumerate() {
            let s = (c * A..(c + 1) * A).fold(0, |v, i| {
                (v << 1) | usize::from((digest[i / 8] >> (7 - i % 8)) & 1)
            });
            // Shifting this global index during climb includes the tree offset at every height.
            let index = (c << A) | s;
            let leaf = self.th(pos, CallTag::ForsTree, 0, index, &opening[..N]);
            roots[c] = self.climb(pos, CallTag::ForsTree, leaf, index, &opening[N..]);
        }
        self.th(pos, CallTag::ForsRoots, 0, 0, roots.as_flattened())
    }

    fn wots(&mut self, pos: Position, message: Node, sig: &[u8]) -> Option<Node> {
        let mut encoded = [0; N + 4];
        encoded[..N].copy_from_slice(&message);
        encoded[N..].copy_from_slice(&sig[..4]);
        let hash = self.th(pos, CallTag::Encoding, 0, 0, &encoded);
        let digits: [usize; V] =
            core::array::from_fn(|i| usize::from((hash[i / 2] >> (4 * (1 - i % 2))) & 15));
        if digits.iter().sum::<usize>() != T {
            return None;
        }
        let mut ends = [[0; N]; V];
        for (i, &start) in sig[4..].as_chunks::<N>().0.iter().enumerate() {
            let mut value = start;
            for step in digits[i]..W - 1 {
                value = self.th(pos, CallTag::WotsChain, i, step, &value);
            }
            ends[i] = value;
        }
        Some(self.th(pos, CallTag::WotsPublicKey, 0, 0, ends.as_flattened()))
    }
}

fn check(
    pk: &[u8; PK_LEN],
    msg: &[u8; MSG_LEN],
    sig: &[u8; SIG_LEN],
    pad: DomainPad,
    record: impl FnMut(Permutation),
) -> Option<()> {
    let mut v = Verifier {
        prefix: pk.first_chunk().unwrap(),
        pad,
        record,
    };
    let mut framed = [0; N + PK_LEN + FRAME.len() + MSG_LEN];
    framed[..N].copy_from_slice(&sig[..N]);
    framed[N..N + PK_LEN].copy_from_slice(pk);
    framed[N + PK_LEN..N + PK_LEN + FRAME.len()].copy_from_slice(FRAME);
    framed[N + PK_LEN + FRAME.len()..].copy_from_slice(msg);
    let digest = v.hash(CallTag::MessageDigest, &framed);
    const MD: usize = (K * A).div_ceil(8);
    let tree = u32::from_be_bytes(*digest[MD..].first_chunk().unwrap()) & ((1 << 25) - 1);
    let mut index = (tree << 5) | u32::from(digest[MD + 4] & 31);
    let mut at = N + FORS_BYTES;
    let mut value = v.fors(Position::new(index, 0), &digest, &sig[N..at]);
    for (layer, height) in LAYERS.into_iter().enumerate() {
        let pos = Position::new(index, layer);
        value = v.wots(pos, value, &sig[at..at + 4 + V * N])?;
        at += 4 + V * N;
        value = v.climb(
            pos,
            CallTag::Hypertree,
            value,
            pos.leaf as usize,
            &sig[at..at + height * N],
        );
        at += height * N;
        index = pos.tree;
    }
    (value == pk[N..]).then_some(())
}

/// Allocation-free verification with the pinned profile.
pub fn verify(pk: &[u8; PK_LEN], msg: &[u8; MSG_LEN], sig: &[u8; SIG_LEN]) -> bool {
    verify_with_pad(pk, msg, sig, DomainPad::default())
}

pub fn verify_with_pad(
    pk: &[u8; PK_LEN],
    msg: &[u8; MSG_LEN],
    sig: &[u8; SIG_LEN],
    pad: DomainPad,
) -> bool {
    check(pk, msg, sig, pad, |_| {}).is_some()
}

pub fn verify_with_trace(
    pk: &[u8; PK_LEN],
    msg: &[u8; MSG_LEN],
    sig: &[u8; SIG_LEN],
) -> Option<LeanSphincsTrace> {
    verify_with_trace_and_pad(pk, msg, sig, DomainPad::default())
}

pub fn verify_with_trace_and_pad(
    pk: &[u8; PK_LEN],
    msg: &[u8; MSG_LEN],
    sig: &[u8; SIG_LEN],
    pad: DomainPad,
) -> Option<LeanSphincsTrace> {
    let mut permutations = Vec::with_capacity(VERIFY_PERMUTATIONS);
    check(pk, msg, sig, pad, |p| permutations.push(p))?;
    Some(LeanSphincsTrace { permutations })
}
