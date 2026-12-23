// SPDX-License-Identifier: MIT
//! WOTS+C (base-16, 40 chains, exact digit sum 375) and Merkle tree primitives
//! shared by the EXPERIMENTAL / PROTOTYPE / NON-NIST Calendar-SHRINCS fast path
//! and its stateless `leanSPHINCS-160` fallback path.

use crate::keccak::{HashCounter, keccak256, keccak256_counted, shake256};

/// Truncated 160-bit (20-byte) hash node used throughout Calendar-SHRINCS and `leanSPHINCS-160`.
pub type Node = [u8; 20];

/// WOTS+C proof length: 4-byte big-endian counter + 40 × 20-byte chain values.
pub const WOTS_PROOF_LEN: usize = 804;

/// Target sum of the 40 base-16 WOTS+C digits (`40 * 15 - 375 = 225` verification steps).
pub const WOTS_DIGIT_SUM: u16 = 375;

/// Truncate Ethereum Keccak-256 to its leading 20 bytes (160 bits).
pub fn hash20(data: &[u8]) -> Node {
    keccak256(data)[..20].try_into().unwrap()
}

/// Instrumented 160-bit truncated Ethereum Keccak-256.
pub fn hash20_counted(data: &[u8], counter: &mut HashCounter) -> Node {
    keccak256_counted(data, counter)[..20].try_into().unwrap()
}

/// Addressing context (`P || ADRSc`) for a Merkle / WOTS+C subtree.
#[derive(Clone, Copy, Debug)]
pub struct Tree<'a> {
    pub p: &'a Node,
    pub layer: u8,
    pub tree: u64,
}

/// Full binary Merkle tree levels (`levels[0]` = leaves, `levels.last()` = `[root]`).
pub type Levels = Vec<Vec<Node>>;

/// Extract the Merkle root from a built level hierarchy.
pub fn root(levels: &Levels) -> Node {
    levels.last().unwrap()[0]
}

/// Append the authentication path for leaf `i` to `out`.
pub fn path(levels: &Levels, mut i: usize, out: &mut Vec<u8>) {
    for row in &levels[..levels.len() - 1] {
        out.extend(row[i ^ 1]);
        i >>= 1;
    }
}

/// Climb a Merkle authentication path of `20 * height` bytes from `node` at `index`.
pub fn climb(
    mut node: Node,
    mut index: usize,
    auth_path: &[u8],
    mut parent_fn: impl FnMut(u32, u32, &Node, &Node) -> Node,
) -> Node {
    assert_eq!(auth_path.len() % 20, 0);
    for (z, &sibling) in auth_path.as_chunks::<20>().0.iter().enumerate() {
        let right = index & 1;
        index >>= 1;
        node = if right == 0 {
            parent_fn((z + 1) as u32, index as u32, &node, &sibling)
        } else {
            parent_fn((z + 1) as u32, index as u32, &sibling, &node)
        };
    }
    node
}

/// Build a full binary Merkle tree bottom-up from a power-of-two leaf vector.
pub fn merkle(leaves: Vec<Node>, mut node: impl FnMut(u32, u32, &Node, &Node) -> Node) -> Levels {
    assert!(leaves.len().is_power_of_two());
    let mut rows = vec![leaves];
    while rows.last().unwrap().len() > 1 {
        let next = rows
            .last()
            .unwrap()
            .as_chunks::<2>()
            .0
            .iter()
            .enumerate()
            .map(|(i, x)| node(rows.len() as u32, i as u32, &x[0], &x[1]))
            .collect();
        rows.push(next);
    }
    rows
}

impl Tree<'_> {
    /// Encode 42-byte `P || ADRSc` prefix with big-endian fields.
    pub fn prefix(self, typ: u8, leaf: u32, a: u32, b: u32) -> [u8; 42] {
        let mut buf = [0u8; 42];
        buf[..20].copy_from_slice(self.p);
        buf[20] = self.layer;
        buf[21..29].copy_from_slice(&self.tree.to_be_bytes());
        buf[29] = typ;
        buf[30..34].copy_from_slice(&leaf.to_be_bytes());
        buf[34..38].copy_from_slice(&a.to_be_bytes());
        buf[38..].copy_from_slice(&b.to_be_bytes());
        buf
    }

    /// Uninstrumented Merkle parent hash (`82 B` input -> 1 Keccak-f[1600] permutation).
    pub fn parent(self, z: u32, i: u32, l: &Node, r: &Node) -> Node {
        let mut input = [0u8; 82];
        input[..42].copy_from_slice(&self.prefix(2, 0, z, i));
        input[42..62].copy_from_slice(l);
        input[62..].copy_from_slice(r);
        hash20(&input)
    }

    /// Instrumented Merkle parent hash.
    pub fn parent_counted(
        self,
        z: u32,
        i: u32,
        l: &Node,
        r: &Node,
        counter: &mut HashCounter,
    ) -> Node {
        let mut input = [0u8; 82];
        input[..42].copy_from_slice(&self.prefix(2, 0, z, i));
        input[42..62].copy_from_slice(l);
        input[62..].copy_from_slice(r);
        hash20_counted(&input, counter)
    }

    /// Build a subtree of `2^height` WOTS+C public-key leaves (fixture generation only).
    pub fn levels(self, seed: &[u8; 32], height: u32) -> Levels {
        let leaves = (0..1 << height)
            .map(|i| self.public_leaf(seed, i))
            .collect();
        merkle(leaves, |z, i, l, r| self.parent(z, i, l, r))
    }

    /// Compute the 40 base-16 WOTS+C digits for `(leaf, msg, counter)`.
    pub fn wots_digits(self, leaf: u32, msg: &[u8], counter: u32) -> [u8; 40] {
        let mut buf = [0u8; 78];
        let total = 42 + msg.len() + 4;
        debug_assert!(total <= buf.len());
        buf[..42].copy_from_slice(&self.prefix(7, leaf, 0, 0));
        buf[42..42 + msg.len()].copy_from_slice(msg);
        buf[42 + msg.len()..total].copy_from_slice(&counter.to_be_bytes());
        let h = keccak256(&buf[..total]);
        std::array::from_fn(|i| {
            if i % 2 == 0 {
                h[i / 2] >> 4
            } else {
                h[i / 2] & 15
            }
        })
    }

    /// Instrumented variant of [`Self::wots_digits`].
    pub fn wots_digits_counted(
        self,
        leaf: u32,
        msg: &[u8],
        counter: u32,
        hash_counter: &mut HashCounter,
    ) -> [u8; 40] {
        let mut buf = [0u8; 78];
        let total = 42 + msg.len() + 4;
        debug_assert!(total <= buf.len());
        buf[..42].copy_from_slice(&self.prefix(7, leaf, 0, 0));
        buf[42..42 + msg.len()].copy_from_slice(msg);
        buf[42 + msg.len()..total].copy_from_slice(&counter.to_be_bytes());
        let h = keccak256_counted(&buf[..total], hash_counter);
        std::array::from_fn(|i| {
            if i % 2 == 0 {
                h[i / 2] >> 4
            } else {
                h[i / 2] & 15
            }
        })
    }

    /// Sum of the 40 base-16 WOTS+C digits for `(leaf, msg, counter)`.
    pub fn wots_digit_sum(self, leaf: u32, msg: &[u8], counter: u32) -> u16 {
        self.wots_digits(leaf, msg, counter)
            .iter()
            .map(|&x| u16::from(x))
            .sum()
    }

    fn chains(self, seed: &[u8; 32], leaf: u32, lengths: &[u8; 40]) -> [u8; 800] {
        let mut values = [0u8; 800];
        let mut seed_in = [0u8; 74];
        seed_in[..42].copy_from_slice(&self.prefix(5, leaf, 0, 0));
        seed_in[42..].copy_from_slice(seed);
        shake256(&seed_in, &mut values);

        let mut buf = [0u8; 62];
        buf[..42].copy_from_slice(&self.prefix(0, leaf, 0, 0));
        for (i, v) in values.as_chunks_mut::<20>().0.iter_mut().enumerate() {
            buf[37] = i as u8;
            buf[42..].copy_from_slice(v);
            for j in 0..lengths[i] {
                buf[41] = j;
                let next = hash20(&buf);
                buf[42..].copy_from_slice(&next);
            }
            v.copy_from_slice(&buf[42..]);
        }
        values
    }

    fn public_leaf(self, seed: &[u8; 32], leaf: u32) -> Node {
        let mut buf = [0u8; 842];
        buf[..42].copy_from_slice(&self.prefix(1, leaf, 0, 0));
        buf[42..].copy_from_slice(&self.chains(seed, leaf, &[15; 40]));
        hash20(&buf)
    }

    /// Uninstrumented WOTS+C verification: requires exact digit sum `== 375`, then hashes
    /// the remaining `600 - 375 = 225` chain steps and compresses the 40 tips into a 20-byte leaf.
    pub fn verify_wots(self, leaf: u32, msg: &[u8], proof: &[u8]) -> Option<Node> {
        if proof.len() != WOTS_PROOF_LEN {
            return None;
        }
        let counter = u32::from_be_bytes(proof[..4].try_into().unwrap());
        let digits = self.wots_digits(leaf, msg, counter);
        if digits.iter().map(|&x| u16::from(x)).sum::<u16>() != WOTS_DIGIT_SUM {
            return None;
        }
        let mut buf = [0u8; 62];
        buf[..42].copy_from_slice(&self.prefix(0, leaf, 0, 0));
        let mut pk = [0u8; 842];
        pk[..42].copy_from_slice(&self.prefix(1, leaf, 0, 0));
        for (i, &start) in digits.iter().enumerate() {
            buf[37] = i as u8;
            let mut x: Node = proof[4 + i * 20..4 + (i + 1) * 20].try_into().unwrap();
            for j in start..15 {
                buf[41] = j;
                buf[42..].copy_from_slice(&x);
                x = hash20(&buf);
            }
            pk[42 + i * 20..42 + (i + 1) * 20].copy_from_slice(&x);
        }
        Some(hash20(&pk))
    }

    /// Instrumented WOTS+C verification recording exact Keccak-f[1600] permutations
    /// (1 digit hash + 225 chain steps + 7 WOTS_PK compression blocks = 233 permutations).
    pub fn verify_wots_counted(
        self,
        leaf: u32,
        msg: &[u8],
        proof: &[u8],
        hash_counter: &mut HashCounter,
    ) -> Option<Node> {
        if proof.len() != WOTS_PROOF_LEN {
            return None;
        }
        let counter = u32::from_be_bytes(proof[..4].try_into().unwrap());
        let digits = self.wots_digits_counted(leaf, msg, counter, hash_counter);
        if digits.iter().map(|&x| u16::from(x)).sum::<u16>() != WOTS_DIGIT_SUM {
            return None;
        }
        let mut buf = [0u8; 62];
        buf[..42].copy_from_slice(&self.prefix(0, leaf, 0, 0));
        let mut pk = [0u8; 842];
        pk[..42].copy_from_slice(&self.prefix(1, leaf, 0, 0));
        for (i, &start) in digits.iter().enumerate() {
            buf[37] = i as u8;
            let mut x: Node = proof[4 + i * 20..4 + (i + 1) * 20].try_into().unwrap();
            for j in start..15 {
                buf[41] = j;
                buf[42..].copy_from_slice(&x);
                x = hash20_counted(&buf, hash_counter);
            }
            pk[42 + i * 20..42 + (i + 1) * 20].copy_from_slice(&x);
        }
        Some(hash20_counted(&pk, hash_counter))
    }

    /// Sign with an explicit counter (used to build adversarial wrong-sum WOTS+C test vectors).
    pub fn sign_wots_with_counter(
        self,
        seed: &[u8; 32],
        leaf: u32,
        msg: &[u8],
        counter: u32,
        out: &mut Vec<u8>,
    ) {
        let digits = self.wots_digits(leaf, msg, counter);
        out.extend(counter.to_be_bytes());
        out.extend(self.chains(seed, leaf, &digits));
    }

    /// Search for the least WOTS+C counter with digit sum `== 375` and sign (fixture generation).
    pub fn sign_wots(
        self,
        seed: &[u8; 32],
        leaf: u32,
        msg: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), &'static str> {
        let mut input = [0u8; 78];
        let total = 42 + msg.len() + 4;
        debug_assert!(total <= input.len());
        input[..42].copy_from_slice(&self.prefix(7, leaf, 0, 0));
        input[42..42 + msg.len()].copy_from_slice(msg);
        for c in 0..=u32::MAX {
            input[42 + msg.len()..total].copy_from_slice(&c.to_be_bytes());
            let h = keccak256(&input[..total]);
            let digits: [u8; 40] = std::array::from_fn(|i| {
                if i % 2 == 0 {
                    h[i / 2] >> 4
                } else {
                    h[i / 2] & 15
                }
            });
            if digits.iter().map(|&x| u16::from(x)).sum::<u16>() == WOTS_DIGIT_SUM {
                out.extend(c.to_be_bytes());
                out.extend(self.chains(seed, leaf, &digits));
                return Ok(());
            }
        }
        Err("WOTS+C counter search exhausted")
    }
}
