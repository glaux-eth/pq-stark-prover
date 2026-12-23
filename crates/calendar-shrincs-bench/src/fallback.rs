// SPDX-License-Identifier: MIT
//! Stateless `leanSPHINCS-160` fallback verifier and fixture signer (`ethereum/lean-sphincs@b8baf1b`,
//! standard profile, `40 B` public key, `6,772 B` raw proof) used inside the
//! EXPERIMENTAL / PROTOTYPE / NON-NIST Calendar-SHRINCS fallback envelope (`0x02`).
//!
//! Verification performs zero heap allocations on the hot path and instruments exact
//! Keccak-f[1600] permutations (`920` permutations across `900` Keccak-256 calls, `0` SHAKE256).

use crate::{
    keccak::{HashCounter, keccak256, keccak256_counted, shake256},
    tree::{Levels, Node, Tree, WOTS_PROOF_LEN, climb, hash20, hash20_counted, merkle, path, root},
};

/// `leanSPHINCS-160` wire framing prefix (`20 B`: `0x00 || 0x12 || "leanSPHINCS:160-v1"`).
pub const FRAME: &[u8; 20] = b"\x00\x12leanSPHINCS:160-v1";

/// Domain tag prepended to the 32-byte digest (`"CALSHR01" || digest` = 40-byte message).
pub const CALENDAR_MSG_TAG: &[u8; 8] = b"CALSHR01";

/// Raw `leanSPHINCS-160` public key length (`20 B p || 20 B root`).
pub const FALLBACK_PK_LEN: usize = 40;

/// Raw `leanSPHINCS-160` inner proof length (`20 B r + 3,740 B FORS + 3,012 B hypertree`).
pub const FALLBACK_PROOF_LEN: usize = 6_772;

/// Active index bound for the standard `leanSPHINCS-160` profile (`10 + 5 + 5 = 20` active bits).
pub const STANDARD_PROFILE_LIMIT: u32 = 1 << 20;

/// Detailed phase-level Keccak-f[1600] permutation breakdown of an accepted `leanSPHINCS-160` proof.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FallbackProofCounts {
    pub counter: HashCounter,
    pub h_msg_perms: usize,
    pub fors_leaf_and_merkle_perms: usize,
    pub fors_roots_perms: usize,
    pub hypertree_wots_perms: usize,
    pub hypertree_merkle_perms: usize,
}

/// Deterministic `leanSPHINCS-160` fixture signer (benchmark / test vector generation ONLY).
pub struct FallbackSigner {
    seed: [u8; 32],
    prf: [u8; 32],
    p: Node,
    root: Node,
    top: Levels,
    siblings: [u8; 200],
}

impl FallbackSigner {
    /// Derive a `leanSPHINCS-160` standard-profile keypair from a 32-byte seed.
    pub fn new(seed: [u8; 32]) -> Self {
        let mut tag = [0u8; 20];
        tag[..11].copy_from_slice(b"leanSPHINCS");
        tag[19] = 10;
        let prefix = Tree {
            p: &tag,
            layer: 0,
            tree: 0,
        }
        .prefix(9, 0, 0, 0);
        let mut seed_in = [0u8; 74];
        seed_in[..42].copy_from_slice(&prefix);
        seed_in[42..].copy_from_slice(&seed);
        let mut keys = [0u8; 52];
        shake256(&seed_in, &mut keys);
        let p: Node = keys[..20].try_into().unwrap();
        let prf: [u8; 32] = keys[20..].try_into().unwrap();
        assert_ne!(p, [0u8; 20], "derived public seed must be nonzero");
        assert_ne!(prf, [0u8; 32], "derived prf key must be nonzero");

        let tree = Tree {
            p: &p,
            layer: 2,
            tree: 0,
        };
        let top = tree.levels(&seed, 10);
        let mut sib_in = [0u8; 74];
        sib_in[..42].copy_from_slice(&tree.prefix(8, 0, 0, 0));
        sib_in[42..].copy_from_slice(&seed);
        let mut siblings = [0u8; 200];
        shake256(&sib_in, &mut siblings);

        let mut cur = root(&top);
        for (i, s) in siblings.as_chunks::<20>().0.iter().enumerate() {
            cur = tree.parent(11 + i as u32, 0, &cur, s);
        }
        assert_ne!(cur, [0u8; 20], "derived fallback root must be nonzero");
        Self {
            seed,
            prf,
            p,
            root: cur,
            top,
            siblings,
        }
    }

    /// Encoded 40-byte public key (`p || root`).
    pub fn pk(&self) -> [u8; FALLBACK_PK_LEN] {
        let mut pk = [0u8; FALLBACK_PK_LEN];
        pk[..20].copy_from_slice(&self.p);
        pk[20..].copy_from_slice(&self.root);
        pk
    }

    fn fors(&self, index: u32, digest: &[u8; 32], out: &mut Vec<u8>) -> Node {
        let tree = Tree {
            p: &self.p,
            layer: 0,
            tree: u64::from(index >> 5),
        };
        let leaf = index & 31;
        let mut roots_buf = [0u8; 382];
        roots_buf[..42].copy_from_slice(&tree.prefix(4, leaf, 0, 0));

        let mut seed_in = [0u8; 74];
        let mut leaf_in = [0u8; 62];
        let mut parent_in = [0u8; 82];

        for c in 0..17usize {
            let at = c * 10;
            let selected = (at..at + 10).fold(0usize, |x, i| {
                x * 2 + usize::from((digest[i / 8] >> (7 - i % 8)) & 1)
            });
            let start = (c as u32) << 10;
            let mut secrets = vec![0u8; 20_480];
            seed_in[..42].copy_from_slice(&tree.prefix(6, leaf, 0, start));
            seed_in[42..].copy_from_slice(&self.seed);
            shake256(&seed_in, &mut secrets);
            let sk = secrets.as_chunks::<20>().0;
            let leaves = sk
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    leaf_in[..42].copy_from_slice(&tree.prefix(3, leaf, 0, start + i as u32));
                    leaf_in[42..].copy_from_slice(v);
                    hash20(&leaf_in)
                })
                .collect();
            let levels = merkle(leaves, |z, i, l, r| {
                parent_in[..42].copy_from_slice(&tree.prefix(3, leaf, z, (start >> z) + i));
                parent_in[42..62].copy_from_slice(l);
                parent_in[62..].copy_from_slice(r);
                hash20(&parent_in)
            });
            let tree_root = root(&levels);
            roots_buf[42 + c * 20..42 + (c + 1) * 20].copy_from_slice(&tree_root);
            out.extend(sk[selected]);
            path(&levels, selected, out);
        }
        hash20(&roots_buf)
    }

    /// Generate a deterministic 6,772-byte `leanSPHINCS-160` proof for `digest` (fixture only).
    pub fn sign(&self, digest: &[u8; 32], out: &mut Vec<u8>) -> Result<(), &'static str> {
        let mut prf_in = [0u8; 112];
        prf_in[..32].copy_from_slice(&self.prf);
        prf_in[32..52].copy_from_slice(&self.p);
        prf_in[52..72].copy_from_slice(FRAME);
        prf_in[72..80].copy_from_slice(CALENDAR_MSG_TAG);
        prf_in[80..112].copy_from_slice(digest);
        let mut r = hash20(&prf_in);

        let pk = self.pk();
        let mut msg_in = [0u8; 120];
        msg_in[20..60].copy_from_slice(&pk);
        msg_in[60..80].copy_from_slice(FRAME);
        msg_in[80..88].copy_from_slice(CALENDAR_MSG_TAG);
        msg_in[88..120].copy_from_slice(digest);

        for _ in 0..=u32::MAX {
            msg_in[..20].copy_from_slice(&r);
            let d = keccak256(&msg_in);
            let mut index = ((u32::from_be_bytes(d[22..26].try_into().unwrap()) & 0x1ff_ffff) << 5)
                | u32::from(d[26] & 31);
            if index < STANDARD_PROFILE_LIMIT {
                out.extend(r);
                let mut m = self.fors(index, &d, out);
                for layer in 0..2u8 {
                    let leaf = index & 31;
                    index >>= 5;
                    let tree = Tree {
                        p: &self.p,
                        layer,
                        tree: u64::from(index),
                    };
                    tree.sign_wots(&self.seed, leaf, &m, out)?;
                    let levels = tree.levels(&self.seed, 5);
                    path(&levels, leaf as usize, out);
                    m = root(&levels);
                }
                Tree {
                    p: &self.p,
                    layer: 2,
                    tree: 0,
                }
                .sign_wots(&self.seed, index, &m, out)?;
                path(&self.top, index as usize, out);
                out.extend(self.siblings);
                return Ok(());
            }
            for b in r.iter_mut().rev() {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    break;
                }
            }
        }
        Err("randomizer search exhausted")
    }
}

/// Uninstrumented `leanSPHINCS-160` verification over `FRAME || "CALSHR01" || digest`
/// (zero heap allocations, enforces `STANDARD_PROFILE_LIMIT` matching on-chain `classOf`).
pub fn verify_proof(pk: &[u8], digest: &[u8; 32], proof: &[u8]) -> bool {
    if pk.len() != FALLBACK_PK_LEN || proof.len() != FALLBACK_PROOF_LEN {
        return false;
    }
    let p: Node = pk[..20].try_into().unwrap();
    let pk_root: Node = pk[20..40].try_into().unwrap();
    if p == [0u8; 20] || pk_root == [0u8; 20] {
        return false;
    }
    let mut msg_in = [0u8; 120];
    msg_in[..20].copy_from_slice(&proof[..20]);
    msg_in[20..60].copy_from_slice(pk);
    msg_in[60..80].copy_from_slice(FRAME);
    msg_in[80..88].copy_from_slice(CALENDAR_MSG_TAG);
    msg_in[88..120].copy_from_slice(digest);

    let d = keccak256(&msg_in);
    let mut index = ((u32::from_be_bytes(d[22..26].try_into().unwrap()) & 0x1ff_ffff) << 5)
        | u32::from(d[26] & 31);
    if index >= STANDARD_PROFILE_LIMIT {
        return false;
    }

    let fors_tree = Tree {
        p: &p,
        layer: 0,
        tree: u64::from(index >> 5),
    };
    let fors_leaf = index & 31;
    let mut roots_buf = [0u8; 382];
    roots_buf[..42].copy_from_slice(&fors_tree.prefix(4, fors_leaf, 0, 0));

    let mut leaf_in = [0u8; 62];
    let mut parent_in = [0u8; 82];

    for c in 0..17usize {
        let at = c * 10;
        let selected = (at..at + 10).fold(0usize, |x, i| {
            x * 2 + usize::from((d[i / 8] >> (7 - i % 8)) & 1)
        });
        let start = (c as u32) << 10;
        let opening = &proof[20 + c * 220..20 + (c + 1) * 220];
        leaf_in[..42].copy_from_slice(&fors_tree.prefix(3, fors_leaf, 0, start + selected as u32));
        leaf_in[42..].copy_from_slice(&opening[..20]);
        let leaf_node = hash20(&leaf_in);
        let tree_root = climb(leaf_node, selected, &opening[20..], |z, i, l, r| {
            parent_in[..42].copy_from_slice(&fors_tree.prefix(3, fors_leaf, z, (start >> z) + i));
            parent_in[42..62].copy_from_slice(l);
            parent_in[62..].copy_from_slice(r);
            hash20(&parent_in)
        });
        roots_buf[42 + c * 20..42 + (c + 1) * 20].copy_from_slice(&tree_root);
    }

    let mut node = hash20(&roots_buf);
    let mut pos = 3_760usize;
    for (layer, height) in [(0u8, 5usize), (1u8, 5usize), (2u8, 20usize)] {
        let mask = (1u32 << height) - 1;
        let leaf = index & mask;
        index >>= height;
        let tree = Tree {
            p: &p,
            layer,
            tree: u64::from(index),
        };
        let Some(wots_pk) = tree.verify_wots(leaf, &node, &proof[pos..pos + WOTS_PROOF_LEN]) else {
            return false;
        };
        pos += WOTS_PROOF_LEN;
        node = climb(
            wots_pk,
            leaf as usize,
            &proof[pos..pos + 20 * height],
            |z, i, l, r| tree.parent(z, i, l, r),
        );
        pos += 20 * height;
    }
    pos == FALLBACK_PROOF_LEN && node == pk_root
}

/// Instrumented `leanSPHINCS-160` verification returning exact Keccak-f[1600] counts
/// (`920` permutations across `900` Keccak-256 calls) on acceptance.
pub fn verify_proof_counted(
    pk: &[u8],
    digest: &[u8; 32],
    proof: &[u8],
) -> Option<FallbackProofCounts> {
    if pk.len() != FALLBACK_PK_LEN || proof.len() != FALLBACK_PROOF_LEN {
        return None;
    }
    let p: Node = pk[..20].try_into().unwrap();
    let pk_root: Node = pk[20..40].try_into().unwrap();
    if p == [0u8; 20] || pk_root == [0u8; 20] {
        return None;
    }

    let mut counts = FallbackProofCounts::default();

    let mut msg_in = [0u8; 120];
    msg_in[..20].copy_from_slice(&proof[..20]);
    msg_in[20..60].copy_from_slice(pk);
    msg_in[60..80].copy_from_slice(FRAME);
    msg_in[80..88].copy_from_slice(CALENDAR_MSG_TAG);
    msg_in[88..120].copy_from_slice(digest);

    let before = counts.counter.total_perms();
    let d = keccak256_counted(&msg_in, &mut counts.counter);
    counts.h_msg_perms = counts.counter.total_perms() - before;

    let mut index = ((u32::from_be_bytes(d[22..26].try_into().unwrap()) & 0x1ff_ffff) << 5)
        | u32::from(d[26] & 31);
    if index >= STANDARD_PROFILE_LIMIT {
        return None;
    }

    let fors_tree = Tree {
        p: &p,
        layer: 0,
        tree: u64::from(index >> 5),
    };
    let fors_leaf = index & 31;
    let mut roots_buf = [0u8; 382];
    roots_buf[..42].copy_from_slice(&fors_tree.prefix(4, fors_leaf, 0, 0));

    let mut leaf_in = [0u8; 62];
    let mut parent_in = [0u8; 82];

    let before_fors = counts.counter.total_perms();
    for c in 0..17usize {
        let at = c * 10;
        let selected = (at..at + 10).fold(0usize, |x, i| {
            x * 2 + usize::from((d[i / 8] >> (7 - i % 8)) & 1)
        });
        let start = (c as u32) << 10;
        let opening = &proof[20 + c * 220..20 + (c + 1) * 220];
        leaf_in[..42].copy_from_slice(&fors_tree.prefix(3, fors_leaf, 0, start + selected as u32));
        leaf_in[42..].copy_from_slice(&opening[..20]);
        let leaf_node = hash20_counted(&leaf_in, &mut counts.counter);
        let tree_root = climb(leaf_node, selected, &opening[20..], |z, i, l, r| {
            parent_in[..42].copy_from_slice(&fors_tree.prefix(3, fors_leaf, z, (start >> z) + i));
            parent_in[42..62].copy_from_slice(l);
            parent_in[62..].copy_from_slice(r);
            hash20_counted(&parent_in, &mut counts.counter)
        });
        roots_buf[42 + c * 20..42 + (c + 1) * 20].copy_from_slice(&tree_root);
    }
    counts.fors_leaf_and_merkle_perms = counts.counter.total_perms() - before_fors;

    let before_roots = counts.counter.total_perms();
    let mut node = hash20_counted(&roots_buf, &mut counts.counter);
    counts.fors_roots_perms = counts.counter.total_perms() - before_roots;

    let mut pos = 3_760usize;
    for (layer, height) in [(0u8, 5usize), (1u8, 5usize), (2u8, 20usize)] {
        let mask = (1u32 << height) - 1;
        let leaf = index & mask;
        index >>= height;
        let tree = Tree {
            p: &p,
            layer,
            tree: u64::from(index),
        };
        let before_wots = counts.counter.total_perms();
        let wots_pk = tree.verify_wots_counted(
            leaf,
            &node,
            &proof[pos..pos + WOTS_PROOF_LEN],
            &mut counts.counter,
        )?;
        counts.hypertree_wots_perms += counts.counter.total_perms() - before_wots;
        pos += WOTS_PROOF_LEN;

        let before_climb = counts.counter.total_perms();
        node = climb(
            wots_pk,
            leaf as usize,
            &proof[pos..pos + 20 * height],
            |z, i, l, r| tree.parent_counted(z, i, l, r, &mut counts.counter),
        );
        counts.hypertree_merkle_perms += counts.counter.total_perms() - before_climb;
        pos += 20 * height;
    }

    if pos == FALLBACK_PROOF_LEN && node == pk_root {
        Some(counts)
    } else {
        None
    }
}
