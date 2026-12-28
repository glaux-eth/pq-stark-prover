//! Keccak-256 leanSPHINCS-160 signing with SHAKE256 secret expansion.

use lean_sphincs_core::{
    A, DomainPad, FRAME, K, LAYERS, MSG_LEN, N, PK_LEN, SEED_LEN, SIG_LEN, T, V, W,
    keccak::{RATE, absorb, hash256, keccak_f1600, padded_blocks},
};

use super::{Allocation, Error, Message, Profile, Signature};

type Node = [u8; N];

const PRF_PREFIX_LEN: usize = SEED_LEN + N + FRAME.len();
const PRF_INPUT_LEN: usize = PRF_PREFIX_LEN + MSG_LEN + size_of::<u32>();
pub(super) const MAX_HEDGE_LEN: usize = RATE - 1 - PRF_INPUT_LEN;

fn hash(data: &[u8]) -> [u8; 32] {
    hash256(data, DomainPad::Keccak256)
}

// Secret expansion can span multiple rate blocks.
fn shake(data: &[u8], len: usize) -> Vec<u8> {
    let mut state = [0; 25];
    for block in padded_blocks(data, DomainPad::Shake256) {
        absorb(&mut state, &block);
        keccak_f1600(&mut state);
    }
    let mut output = vec![0; len];
    for (i, block) in output.chunks_mut(RATE).enumerate() {
        if i > 0 {
            keccak_f1600(&mut state);
        }
        for (lane, chunk) in state.iter().zip(block.chunks_mut(8)) {
            chunk.copy_from_slice(&lane.to_le_bytes()[..chunk.len()]);
        }
    }
    output
}

type Levels = Vec<Vec<Node>>;

fn node(b: &[u8]) -> Node {
    b[..N].try_into().unwrap()
}

#[derive(Clone, Copy)]
struct Address {
    layer: usize,
    tree: usize,
    leaf: usize,
}

impl Address {
    fn at(i: usize, layer: usize) -> Self {
        let e = i >> LAYERS[..layer].iter().sum::<usize>();
        Self {
            layer,
            tree: e >> LAYERS[layer],
            leaf: e % (1 << LAYERS[layer]),
        }
    }

    // ADRSc encodes the layer and type in one byte each. All integers are big-endian.
    fn adrs(self, t: u8, a: usize, b: usize) -> [u8; 22] {
        let mut out = [0; 22];
        out[0] = self.layer as u8;
        out[1..9].copy_from_slice(&(self.tree as u64).to_be_bytes());
        out[9] = t;
        for (w, x) in out[10..].chunks_mut(4).zip([self.leaf, a, b]) {
            w.copy_from_slice(&(x as u32).to_be_bytes());
        }
        out
    }

    fn tree_node(self, p: &Node, z: usize, i: usize, x: &[u8]) -> Node {
        th(p, Self { leaf: 0, ..self }.adrs(2, z, i), x)
    }

    fn fors(self, p: &Node, c: usize, z: usize, i: usize, x: &[u8]) -> Node {
        th(p, self.adrs(3, z, (c << (A - z)) + i), x)
    }

    fn chain(self, p: &Node, i: usize, mut x: Node, range: std::ops::Range<usize>) -> Node {
        for j in range {
            x = th(p, self.adrs(0, i, j), &x);
        }
        x
    }

    fn digits(self, p: &Node, m: &Node, c: &[u8]) -> [usize; V] {
        let h = th(p, self.adrs(7, 0, 0), &[m.as_slice(), c].concat());
        std::array::from_fn(|i| ((h[i / 2] >> (4 - 4 * (i % 2))) & 15) as usize)
    }
}

fn th(p: &Node, a: [u8; 22], x: &[u8]) -> Node {
    if x.len() > 40 {
        return node(&hash(&[p.as_slice(), &a, x].concat()));
    }
    let mut buf = [0; 3 * N + 22];
    buf[..20].copy_from_slice(p);
    buf[20..42].copy_from_slice(&a);
    buf[42..42 + x.len()].copy_from_slice(x);
    node(&hash(&buf[..42 + x.len()]))
}

fn secrets(p: &Node, s: &[u8; 32], a: [u8; 22], n: usize) -> Vec<Node> {
    shake(&[p.as_slice(), &a, s].concat(), N * n)
        .as_chunks::<N>()
        .0
        .to_vec()
}

fn merkle(leaves: Vec<Node>, f: impl Fn(usize, usize, &[u8]) -> Node) -> Levels {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let next = levels
            .last()
            .unwrap()
            .as_chunks::<2>()
            .0
            .iter()
            .enumerate()
            .map(|(i, pair)| f(levels.len(), i, pair.as_flattened()))
            .collect();
        levels.push(next);
    }
    levels
}

fn path(levels: &Levels, i: usize, sig: &mut Vec<u8>) -> Node {
    for (z, l) in levels[..levels.len() - 1].iter().enumerate() {
        sig.extend(l[(i >> z) ^ 1]);
    }
    levels.last().unwrap()[0]
}

fn wots_tree(p: &Node, s: &[u8; 32], a: Address, h: usize) -> Levels {
    let leaves = (0..1 << h)
        .map(|leaf| {
            let b = Address { leaf, ..a };
            let mut ends = secrets(p, s, b.adrs(5, 0, 0), V);
            for (i, x) in ends.iter_mut().enumerate() {
                *x = b.chain(p, i, *x, 0..W - 1);
            }
            th(p, b.adrs(1, 0, 0), ends.as_flattened())
        })
        .collect();
    merkle(leaves, |z, i, x| a.tree_node(p, z, i, x))
}

pub(super) struct Selection {
    pub allocation: Allocation,
    indices: [usize; K],
}

pub(super) struct Key {
    seed: [u8; 32],
    p: Node,
    root: Node,
    prf: [u8; 32],
    kept: Levels,
    surrogates: Vec<Node>,
}

impl Key {
    pub(super) fn generate(seed: [u8; SEED_LEN], profile: Profile) -> Self {
        let b = profile.top_height();
        let o = shake(
            &[
                b"leanSPHINCS".as_slice(),
                &[0; 8],
                &[b as u8],
                &Address::at(0, 0).adrs(9, 0, 0),
                &seed,
            ]
            .concat(),
            N + SEED_LEN,
        );
        let (p, prf) = (node(&o), o[N..].try_into().unwrap());
        let a = Address::at(0, 2);
        let kept = wots_tree(&p, &seed, a, b);
        let surrogates = secrets(&p, &seed, a.adrs(8, 0, 0), LAYERS[2] - b);
        let mut root = kept[b][0];
        for (i, x) in surrogates.iter().enumerate() {
            root = a.tree_node(&p, b + i + 1, 0, [root, *x].as_flattened());
        }
        Self {
            seed,
            p,
            prf,
            root,
            kept,
            surrogates,
        }
    }

    pub(super) fn public_key(&self) -> [u8; PK_LEN] {
        let mut pk = [0; PK_LEN];
        pk[..N].copy_from_slice(&self.p);
        pk[N..].copy_from_slice(&self.root);
        pk
    }

    pub(super) fn select(
        &self,
        message: &Message,
        hedge: &[u8],
        accept: impl Fn(usize) -> bool,
    ) -> Result<Selection, Error> {
        // Keccak256(prf || P || FRAME || hedge || message || be32(i))[:20].
        let mut prf_buf = [0; RATE - 1];
        let prf_input = &mut prf_buf[..PRF_INPUT_LEN + hedge.len()];
        let message_start = PRF_PREFIX_LEN + hedge.len();
        let counter_start = message_start + MSG_LEN;
        prf_input[..SEED_LEN].copy_from_slice(&self.prf);
        prf_input[SEED_LEN..SEED_LEN + N].copy_from_slice(&self.p);
        prf_input[SEED_LEN + N..PRF_PREFIX_LEN].copy_from_slice(FRAME);
        prf_input[PRF_PREFIX_LEN..message_start].copy_from_slice(hedge);
        prf_input[message_start..counter_start].copy_from_slice(message);

        let mut input = [0; N + PK_LEN + FRAME.len() + MSG_LEN];
        let suffix = &mut input[N..];
        suffix[..PK_LEN].copy_from_slice(&self.public_key());
        suffix[PK_LEN..PK_LEN + FRAME.len()].copy_from_slice(FRAME);
        suffix[PK_LEN + FRAME.len()..].copy_from_slice(message);

        for i in 0..=u32::MAX {
            prf_input[counter_start..].copy_from_slice(&i.to_be_bytes());
            let randomizer = node(&hash(prf_input));
            input[..N].copy_from_slice(&randomizer);
            let d = hash(&input);
            // After 22 FORS bytes, the tree and leaf fields use 25 and 5 bits.
            let tree = u32::from_be_bytes(d[22..26].try_into().unwrap()) & 0x1ff_ffff;
            let index = ((tree as usize) << 5) | usize::from(d[26] & 31);
            if accept(index) {
                let indices = std::array::from_fn(|i| {
                    let j = i * A / 8;
                    (u16::from_be_bytes([d[j], d[j + 1]]) as usize >> (16 - A - i * A % 8))
                        & ((1 << A) - 1)
                });
                return Ok(Selection {
                    allocation: Allocation {
                        randomizer,
                        index,
                        attempts: u64::from(i) + 1,
                    },
                    indices,
                });
            }
        }
        Err(Error::RandomizerExhausted)
    }

    pub(super) fn build(&self, q: &Selection) -> Result<Signature, Error> {
        let p = &self.p;
        let a = Address::at(q.allocation.index, 0);
        let mut sig = Vec::with_capacity(SIG_LEN);
        sig.extend(q.allocation.randomizer);
        let mut roots = Vec::new();
        for (c, i) in q.indices.into_iter().enumerate() {
            let sk = secrets(p, &self.seed, a.adrs(6, 0, c << A), 1 << A);
            sig.extend(sk[i]);
            let f = |z, j, x: &[u8]| a.fors(p, c, z, j, x);
            let levels = merkle(sk.iter().enumerate().map(|(j, x)| f(0, j, x)).collect(), f);
            roots.extend(path(&levels, i, &mut sig));
        }
        let mut value = th(p, a.adrs(4, 0, 0), &roots);
        for (layer, height) in LAYERS.into_iter().enumerate() {
            let a = Address::at(q.allocation.index, layer);
            let (counter, digits) = (0..=u32::MAX)
                .find_map(|c| {
                    let d = a.digits(p, &value, &c.to_be_bytes());
                    (d.iter().sum::<usize>() == T).then_some((c, d))
                })
                .ok_or(Error::WotsExhausted)?;
            sig.extend(counter.to_be_bytes());
            for (i, x) in secrets(p, &self.seed, a.adrs(5, 0, 0), V)
                .into_iter()
                .enumerate()
            {
                sig.extend(a.chain(p, i, x, 0..digits[i]));
            }
            if layer + 1 < LAYERS.len() {
                value = path(&wots_tree(p, &self.seed, a, height), a.leaf, &mut sig);
            } else {
                path(&self.kept, a.leaf, &mut sig);
                sig.extend_from_slice(self.surrogates.as_flattened());
            }
        }
        sig.try_into().map_err(|_| Error::VerificationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cap, Layout, ReplicaSet};
    use std::{cell::Cell, sync::Arc};

    #[test]
    fn failed_verification_releases_nothing_and_preserves_occupancy() {
        let layout = Layout::new(Profile::Standard, Cap::One, 1).unwrap();
        let mut keys = ReplicaSet::new([0; 32], layout);
        Arc::get_mut(&mut keys.key).unwrap().root[0] ^= 1;
        let mut signer = keys.take(0).unwrap();
        assert_eq!(signer.sign(&[0; 40]), Err(Error::VerificationFailed));
        assert_eq!(signer.occupied_slots(), 0);
        assert!(signer.cache.is_empty());
    }

    #[test]
    fn randomizer_prf_appends_the_big_endian_attempt_counter() {
        let key = Key::generate([0; 32], Profile::Standard);
        let message = [7; MSG_LEN];
        for counter in [0u32, 1, 0x0102] {
            let tested = Cell::new(0);
            let selection = key
                .select(&message, &[], |_| {
                    let current = tested.get();
                    tested.set(current + 1);
                    current == counter
                })
                .unwrap();
            let preimage = [
                &key.prf[..],
                &key.p,
                FRAME,
                &message,
                &counter.to_be_bytes(),
            ]
            .concat();
            assert_eq!(preimage.len(), 116);
            assert_eq!(selection.allocation.randomizer, node(&hash(&preimage)));
            assert_eq!(selection.allocation.attempts, u64::from(counter) + 1);
        }
    }

    #[test]
    fn hedged_randomizer_prf_inserts_entropy_before_the_message() {
        let key = Key::generate([0; 32], Profile::Standard);
        let message = [7; MSG_LEN];
        let hedge = [0x5a; 19];
        for len in [1, 3, 5, 16, 19] {
            let rho = &hedge[..len];
            let selection = key.select(&message, rho, |_| true).unwrap();
            let preimage = [&key.prf[..], &key.p, FRAME, rho, &message, &[0; 4]].concat();
            assert_eq!(preimage.len(), 116 + len);
            assert_eq!(selection.allocation.randomizer, node(&hash(&preimage)));
            assert_eq!(selection.allocation.attempts, 1);
        }
    }
}
