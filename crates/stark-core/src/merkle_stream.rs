//! Two-pass binary Merkle commitments. The generator is borrowed for one pass
//! at a time and must reproduce the same leaves in both passes.
//! All indices refer to physical leaf order, after any protocol mapping.
//!
//! The first pass fills whole chunks. The tree retains every level from the
//! roots of equal leaf groups upwards, and the second pass regenerates only
//! the touched groups. A group is a full chunk unless the caller trades memory
//! for a shorter second pass with [`StreamingMerkleTree::commit_grouped`].

use crate::{Error, Hash, Opening, Result, fft, multiproof};
use alloc::{boxed::Box, vec::Vec};
use core::mem::{size_of, size_of_val};
use pq_field::Fp;
use pq_hash::GenericMerkleProof;

/// Levels from the group roots through the global root, stored bottom up.
pub struct StreamingMerkleTree<H: Hash> {
    size: usize,
    chunk: usize,
    group: usize,
    upper: Box<[H::Digest]>,
}

/// Leaves below which a subtree is hashed on the calling thread.
const MIN_THREADED: usize = 4096;

/// Read siblings before overwriting the first half with the next level. The
/// visitor receives the height of each level above the leaves.
fn reduce<H: Hash>(
    mut level: &mut [H::Digest],
    mut visit: impl FnMut(usize, &[H::Digest]),
) -> H::Digest {
    let mut height = 0;
    while level.len() > 1 {
        visit(height, level);
        let half = level.len() / 2;
        for i in 0..half {
            level[i] = H::hash_pair(level[2 * i], level[2 * i + 1]);
        }
        level = &mut level[..half];
        height += 1;
    }
    level[0]
}

/// Reduce a subtree in place. For each `(slot, leaf)`, append the siblings of
/// that local leaf to `paths[slot]`, bottom up.
fn subtree<H: Hash>(
    level: &mut [H::Digest],
    leaves: &[(usize, usize)],
    paths: &mut [GenericMerkleProof<H>],
) -> H::Digest {
    #[cfg(feature = "std")]
    if level.len() >= MIN_THREADED {
        let count = (1 << fft::workers().ilog2()).min(level.len() / 1024);
        if count > 1 {
            return split_subtree::<H>(level, count, leaves, paths);
        }
    }
    reduce::<H>(level, |height, level| {
        for &(slot, leaf) in leaves {
            paths[slot].siblings.push(level[(leaf >> height) ^ 1]);
        }
    })
}

/// Reduce `count` independent power-of-two blocks on their own threads, each
/// collecting the siblings inside it, then combine the block roots.
#[cfg(feature = "std")]
fn split_subtree<H: Hash>(
    level: &mut [H::Digest],
    count: usize,
    leaves: &[(usize, usize)],
    paths: &mut [GenericMerkleProof<H>],
) -> H::Digest {
    let block = level.len() / count;
    let found: Vec<Vec<(usize, H::Digest)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = level
            .chunks_mut(block)
            .enumerate()
            .map(|(i, part)| {
                scope.spawn(move || {
                    let mut found = Vec::new();
                    reduce::<H>(part, |height, level| {
                        for &(slot, leaf) in leaves {
                            if leaf / block == i {
                                found.push((slot, level[((leaf % block) >> height) ^ 1]));
                            }
                        }
                    });
                    found
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("Merkle worker panicked"))
            .collect()
    });
    for (slot, sibling) in found.into_iter().flatten() {
        paths[slot].siblings.push(sibling);
    }
    for i in 1..count {
        level[i] = level[i * block];
    }
    reduce::<H>(&mut level[..count], |height, level| {
        for &(slot, leaf) in leaves {
            paths[slot]
                .siblings
                .push(level[((leaf / block) >> height) ^ 1]);
        }
    })
}

/// Run on worker threads only when the hashing outweighs the spawns.
fn split<T: Send>(out: &mut [T], threaded: bool, run: impl Fn(usize, &mut [T]) + Sync) {
    if threaded {
        fft::chunks(out, run);
    } else {
        run(0, out);
    }
}

/// Append the root of each `group` consecutive leaves.
fn group_roots<H: Hash>(leaves: &[H::Digest], group: usize, roots: &mut Vec<H::Digest>) {
    let start = roots.len();
    roots.resize(start + leaves.len() / group, leaves[0]);
    let threaded = leaves.len() >= MIN_THREADED;
    split(&mut roots[start..], threaded, |base, part| {
        let mut scratch = Vec::with_capacity(group);
        for (root, leaves) in part
            .iter_mut()
            .zip(leaves[base * group..].chunks_exact(group))
        {
            scratch.clear();
            scratch.extend_from_slice(leaves);
            *root = reduce::<H>(&mut scratch, |_, _| {});
        }
    });
}

/// Append all levels above the bottom level in `nodes`.
fn upper_levels<H: Hash>(nodes: &mut Vec<H::Digest>) {
    let mut start = 0;
    while nodes.len() - start > 1 {
        let end = nodes.len();
        let half = (end - start) / 2;
        let filler = nodes[start];
        nodes.resize(end + half, filler);
        let (below, next) = nodes.split_at_mut(end);
        let level = &below[start..];
        split(next, level.len() >= MIN_THREADED, |base, part| {
            for (d, pair) in part.iter_mut().zip(level[2 * base..].as_chunks::<2>().0) {
                *d = H::hash_pair(pair[0], pair[1]);
            }
        });
        start = end;
    }
}

impl<H: Hash> StreamingMerkleTree<H> {
    /// Commit to a nonzero power of two rows, in increasing index order.
    /// Zero chunk bits retains the full tree. log2(size) retains just the root.
    pub fn commit<R: AsRef<[Fp]>>(
        size: usize,
        chunk_bits: u32,
        mut row: impl FnMut(usize) -> R,
    ) -> Result<Self> {
        Self::commit_from_hashes(size, chunk_bits, |i| H::hash_leaf(row(i).as_ref()))
    }

    /// Commit to prehashed leaves, e.g. when the caller binds salts and indices.
    pub fn commit_from_hashes(
        size: usize,
        chunk_bits: u32,
        mut leaf: impl FnMut(usize) -> H::Digest,
    ) -> Result<Self> {
        Self::commit_from_chunks(size, chunk_bits, |start, buf| {
            buf.extend((start..start + (1 << chunk_bits)).map(&mut leaf));
            Ok(())
        })
    }

    /// Append exactly one chunk's digests to the empty, reusable buffer at
    /// each physical start index. Allows bulk generators such as coset FFTs.
    pub fn commit_from_chunks(
        size: usize,
        chunk_bits: u32,
        fill: impl FnMut(usize, &mut Vec<H::Digest>) -> Result<()>,
    ) -> Result<Self> {
        Self::commit_grouped(size, chunk_bits, chunk_bits, fill)
    }

    /// Like `commit_from_chunks`, but also retain the levels inside each chunk
    /// down to the roots of `2^group_bits` leaves. Openings then regenerate
    /// groups instead of chunks. Roots and paths do not depend on either size.
    pub fn commit_grouped(
        size: usize,
        chunk_bits: u32,
        group_bits: u32,
        mut fill: impl FnMut(usize, &mut Vec<H::Digest>) -> Result<()>,
    ) -> Result<Self> {
        if !size.is_power_of_two() || chunk_bits > size.ilog2() || group_bits > chunk_bits {
            return Err(Error::Parameters);
        }
        // Keep both the byte accounting and allocation sizes representable.
        size.checked_add(size - 1)
            .and_then(|nodes| nodes.checked_mul(size_of::<H::Digest>()))
            .filter(|&bytes| bytes <= isize::MAX as usize)
            .ok_or(Error::Parameters)?;

        let chunk = 1usize << chunk_bits;
        let group = 1usize << group_bits;
        let count = size / group;
        let mut upper = Vec::with_capacity(count + (count - 1));
        let mut buf = Vec::with_capacity(chunk);
        for start in (0..size).step_by(chunk) {
            buf.clear();
            fill(start, &mut buf)?;
            if buf.len() != chunk {
                return Err(Error::Shape);
            }
            if group == chunk {
                upper.push(subtree::<H>(&mut buf, &[], &mut []));
            } else {
                group_roots::<H>(&buf, group, &mut upper);
            }
        }
        upper_levels::<H>(&mut upper);
        Ok(Self {
            size,
            chunk,
            group,
            upper: upper.into_boxed_slice(),
        })
    }

    pub fn root(&self) -> H::Digest {
        self.upper[self.upper.len() - 1]
    }

    /// Leaves regenerated together when opening any index among them.
    pub fn group_len(&self) -> usize {
        self.group
    }

    /// Exact heap payload of retained digests, excluding allocator metadata.
    pub fn retained_bytes(&self) -> usize {
        size_of_val(&*self.upper)
    }

    /// Digest payload of all levels of the corresponding in-memory tree.
    pub fn full_tree_bytes(&self) -> usize {
        (self.size + (self.size - 1)) * size_of::<H::Digest>()
    }

    /// Digest scratch space for one pass, excluding queries and outputs.
    pub fn scratch_bytes(&self) -> usize {
        self.chunk * size_of::<H::Digest>()
    }

    /// Return the bottom-up path for a single leaf.
    pub fn open<R: AsRef<[Fp]>>(
        &self,
        index: usize,
        row: impl FnMut(usize) -> R,
    ) -> Result<GenericMerkleProof<H>> {
        self.open_many(&[index], row)?.pop().ok_or(Error::Shape)
    }

    /// Return paths in request order, including repeated indices.
    pub fn open_many<R: AsRef<[Fp]>>(
        &self,
        indices: &[usize],
        mut row: impl FnMut(usize) -> R,
    ) -> Result<Vec<GenericMerkleProof<H>>> {
        self.open_hashes(indices, |i| H::hash_leaf(row(i).as_ref()))
    }

    /// Rebuild each touched group once, in ascending order, with prehashed
    /// leaves. Reject a changed group before returning any paths.
    pub fn open_hashes(
        &self,
        indices: &[usize],
        mut leaf: impl FnMut(usize) -> H::Digest,
    ) -> Result<Vec<GenericMerkleProof<H>>> {
        self.open_chunks(indices, |start, buf, _| {
            buf.extend((start..start + self.group).map(&mut leaf));
            Ok(())
        })
    }

    /// Like `commit_from_chunks`, once per touched group of `group_len()`
    /// leaves, in ascending order. The last argument gives slots into
    /// `indices` for capturing payloads during regeneration.
    pub fn open_chunks(
        &self,
        indices: &[usize],
        mut fill: impl FnMut(usize, &mut Vec<H::Digest>, &[usize]) -> Result<()>,
    ) -> Result<Vec<GenericMerkleProof<H>>> {
        if indices.is_empty() || indices.iter().any(|&i| i >= self.size) {
            return Err(Error::Shape);
        }
        let mut slots: Vec<_> = (0..indices.len()).collect();
        slots.sort_unstable_by_key(|&slot| indices[slot]);
        let group_id = |slot: usize| indices[slot] / self.group;
        let mut paths: Vec<_> = indices
            .iter()
            .map(|_| GenericMerkleProof {
                siblings: Vec::with_capacity(self.size.ilog2() as usize),
            })
            .collect();
        let mut buf = Vec::with_capacity(self.group);
        for touched in slots.chunk_by(|&a, &b| group_id(a) == group_id(b)) {
            let id = group_id(touched[0]);
            let start = id * self.group;
            buf.clear();
            fill(start, &mut buf, touched)?;
            if buf.len() != self.group {
                return Err(Error::Shape);
            }
            let leaves: Vec<_> = touched
                .iter()
                .map(|&slot| (slot, indices[slot] - start))
                .collect();
            if subtree::<H>(&mut buf, &leaves, &mut paths) != self.upper[id] {
                return Err(Error::Merkle);
            }
            let mut upper = &self.upper[..];
            let mut node = id;
            while upper.len() > 1 {
                let sibling = upper[node ^ 1];
                for &slot in touched {
                    paths[slot].siblings.push(sibling);
                }
                // A subtree with m nodes on its bottom level has 2m - 1 nodes.
                upper = &upper[upper.len().div_ceil(2)..];
                node >>= 1;
            }
        }
        Ok(paths)
    }

    /// Encode one unsalted tree's payload, without a proof header or indices.
    /// Queried rows must have a common width. Repeats contribute one row.
    pub fn multiproof<R: AsRef<[Fp]>>(
        &self,
        indices: &[usize],
        mut row: impl FnMut(usize) -> R,
    ) -> Result<Vec<u8>> {
        let mut ids = indices.to_vec();
        ids.sort_unstable();
        ids.dedup();
        let mut rows = Vec::with_capacity(ids.len());
        let paths = self.open_hashes(&ids, |i| {
            let values = row(i);
            let values = values.as_ref();
            if ids.get(rows.len()) == Some(&i) {
                rows.push(values.to_vec());
            }
            H::hash_leaf(values)
        })?;
        if rows.windows(2).any(|w| w[0].len() != w[1].len()) {
            return Err(Error::Shape);
        }
        let openings: Vec<_> = rows
            .into_iter()
            .zip(paths)
            .map(|(row, path)| Opening { row, path })
            .collect();
        let mut out = Vec::new();
        multiproof::encode_layer(
            self.size.ilog2(),
            ids.into_iter().zip(&openings).collect(),
            &mut out,
        );
        Ok(out)
    }
}

// Exercise every split explicitly, whatever the core count of the host.
#[cfg(feature = "std")]
#[test]
fn split_subtrees_match_full_tree() {
    use pq_hash::{GenericMerkleTree, K384, Poseidon2W12};

    fn check<H: Hash>() {
        let n = 1usize << 10;
        let hashes: Vec<_> = (0..n as u32)
            .map(|i| H::hash_leaf(&[Fp::from(i)]))
            .collect();
        let full = GenericMerkleTree::<H>::from_hashes(hashes.clone()).unwrap();
        // Request order, repeats, siblings and both sides of block boundaries.
        let ids = [n - 1, 0, 1, 511, 512, 511, 127, 128, 700, 0];
        let leaves: Vec<_> = ids.into_iter().enumerate().collect();
        let empty = || -> Vec<GenericMerkleProof<H>> {
            ids.iter()
                .map(|_| GenericMerkleProof {
                    siblings: Vec::new(),
                })
                .collect()
        };
        let compare = |root: H::Digest, paths: &[GenericMerkleProof<H>]| {
            assert_eq!(root, full.root());
            for (&i, path) in ids.iter().zip(paths) {
                assert_eq!(path.siblings, full.open(i).unwrap().siblings);
            }
        };
        let mut paths = empty();
        let root = subtree::<H>(&mut hashes.clone(), &leaves, &mut paths);
        compare(root, &paths);
        for count in [1, 2, 4, 8, 16, 64] {
            let mut paths = empty();
            let root = split_subtree::<H>(&mut hashes.clone(), count, &leaves, &mut paths);
            compare(root, &paths);
        }
    }
    check::<K384>();
    check::<Poseidon2W12>();
}
