//! Two-pass binary Merkle commitments. The generator is borrowed for one pass
//! at a time and must reproduce the same leaves in both passes.
//! All indices refer to physical leaf order, after any protocol mapping.

use crate::{Error, Hash, Opening, Result, multiproof};
use alloc::{boxed::Box, vec::Vec};
use core::mem::{size_of, size_of_val};
use pq_field::Fp;
use pq_hash::GenericMerkleProof;

/// Levels from the chunk roots through the global root, stored bottom up.
pub struct StreamingMerkleTree<H: Hash> {
    size: usize,
    chunk: usize,
    upper: Box<[H::Digest]>,
}

/// Read siblings before overwriting the first half with the next level.
fn reduce<H: Hash>(mut level: &mut [H::Digest], mut visit: impl FnMut(&[H::Digest])) -> H::Digest {
    while level.len() > 1 {
        visit(level);
        let half = level.len() / 2;
        for i in 0..half {
            level[i] = H::hash_pair(level[2 * i], level[2 * i + 1]);
        }
        level = &mut level[..half];
    }
    level[0]
}

// Reduce independent power-of-two subtrees in place before combining their
// roots. Opening needs a visit at every height, so only use this on pass one.
fn chunk_root<H: Hash>(level: &mut [H::Digest]) -> H::Digest {
    #[cfg(feature = "std")]
    if level.len() >= 4096 {
        let workers = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(16);
        let count = (1 << workers.ilog2()).min(level.len() / 1024);
        let block = level.len() / count;
        std::thread::scope(|scope| {
            for part in level.chunks_mut(block) {
                scope.spawn(move || {
                    reduce::<H>(part, |_| {});
                });
            }
        });
        for i in 1..count {
            level[i] = level[i * block];
        }
        return reduce::<H>(&mut level[..count], |_| {});
    }
    reduce::<H>(level, |_| {})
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
        mut fill: impl FnMut(usize, &mut Vec<H::Digest>) -> Result<()>,
    ) -> Result<Self> {
        if !size.is_power_of_two() || chunk_bits > size.ilog2() {
            return Err(Error::Parameters);
        }
        // Keep both the byte accounting and allocation sizes representable.
        size.checked_add(size - 1)
            .and_then(|nodes| nodes.checked_mul(size_of::<H::Digest>()))
            .filter(|&bytes| bytes <= isize::MAX as usize)
            .ok_or(Error::Parameters)?;

        let chunk = 1usize << chunk_bits;
        let count = size / chunk;
        let mut upper = Vec::with_capacity(count + (count - 1));
        let mut buf = Vec::with_capacity(chunk);
        for start in (0..size).step_by(chunk) {
            buf.clear();
            fill(start, &mut buf)?;
            if buf.len() != chunk {
                return Err(Error::Shape);
            }
            upper.push(chunk_root::<H>(&mut buf));
        }
        let mut start = 0;
        while upper.len() - start > 1 {
            let end = upper.len();
            for i in (start..end).step_by(2) {
                upper.push(H::hash_pair(upper[i], upper[i + 1]));
            }
            start = end;
        }
        Ok(Self {
            size,
            chunk,
            upper: upper.into_boxed_slice(),
        })
    }

    pub fn root(&self) -> H::Digest {
        self.upper[self.upper.len() - 1]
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

    /// Rebuild each touched chunk once, in ascending order, with prehashed
    /// leaves. Reject a changed chunk before returning any paths.
    pub fn open_hashes(
        &self,
        indices: &[usize],
        mut leaf: impl FnMut(usize) -> H::Digest,
    ) -> Result<Vec<GenericMerkleProof<H>>> {
        self.open_chunks(indices, |start, buf, _| {
            buf.extend((start..start + self.chunk).map(&mut leaf));
            Ok(())
        })
    }

    /// Like `commit_from_chunks`, once per touched chunk. The last argument
    /// gives slots into `indices` for capturing payloads during regeneration.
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
        let chunk_id = |slot: usize| indices[slot] / self.chunk;
        let mut paths: Vec<_> = indices
            .iter()
            .map(|_| GenericMerkleProof {
                siblings: Vec::with_capacity(self.size.ilog2() as usize),
            })
            .collect();
        let mut buf = Vec::with_capacity(self.chunk);
        for group in slots.chunk_by(|&a, &b| chunk_id(a) == chunk_id(b)) {
            let id = chunk_id(group[0]);
            let start = id * self.chunk;
            buf.clear();
            fill(start, &mut buf, group)?;
            if buf.len() != self.chunk {
                return Err(Error::Shape);
            }
            let root = reduce::<H>(&mut buf, |level| {
                for &slot in group {
                    let path = &mut paths[slot].siblings;
                    let local = (indices[slot] - start) >> path.len();
                    path.push(level[local ^ 1]);
                }
            });
            if root != self.upper[id] {
                return Err(Error::Merkle);
            }
            let mut upper = &self.upper[..];
            let mut node = id;
            while upper.len() > 1 {
                let sibling = upper[node ^ 1];
                for &slot in group {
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
