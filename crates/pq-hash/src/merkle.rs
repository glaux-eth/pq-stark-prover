use crate::{Digest, keccak256};
use alloc::{vec, vec::Vec};

#[derive(Debug, PartialEq, Eq)]
pub enum MerkleError {
    Shape,
    Indices,
    Length,
    Root,
}

pub fn leaf(layer: u8, value: &[u8]) -> Digest {
    keccak256(&[&[0, layer][..], value].concat())
}
pub fn inner(layer: u8, left: Digest, right: Digest) -> Digest {
    let mut input = [0; 66];
    input[0] = 1;
    input[1] = layer;
    input[2..34].copy_from_slice(&left);
    input[34..].copy_from_slice(&right);
    keccak256(&input)
}
fn check(size: usize, indices: &[usize]) -> Result<(), MerkleError> {
    if !size.is_power_of_two() {
        return Err(MerkleError::Shape);
    }
    if indices.is_empty()
        || indices[indices.len() - 1] >= size
        || indices.windows(2).any(|p| p[0] >= p[1])
    {
        return Err(MerkleError::Indices);
    }
    Ok(())
}

pub struct KeccakMerkleTree {
    leaves: Vec<Vec<u8>>,
    levels: Vec<Vec<Digest>>,
}

/// Wire bytes are the fixed-size leaf values in query order followed by
/// missing siblings in ascending index order, from leaves to root.
#[derive(Clone, Debug)]
pub struct MultiProof(pub Vec<u8>);

impl KeccakMerkleTree {
    pub fn new(layer: u8, leaves: Vec<Vec<u8>>) -> Result<Self, MerkleError> {
        if !leaves.len().is_power_of_two()
            || leaves[0].is_empty()
            || leaves.iter().any(|v| v.len() != leaves[0].len())
        {
            return Err(MerkleError::Shape);
        }
        let mut levels = vec![leaves.iter().map(|v| leaf(layer, v)).collect::<Vec<_>>()];
        while levels.last().unwrap().len() > 1 {
            let next = levels
                .last()
                .unwrap()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| inner(layer, p[0], p[1]))
                .collect();
            levels.push(next);
        }
        Ok(Self { leaves, levels })
    }
    pub fn root(&self) -> Digest {
        self.levels.last().unwrap()[0]
    }
    /// Supply sorted unique indices, as returned by the transcript.
    pub fn open(&self, indices: &[usize]) -> Result<MultiProof, MerkleError> {
        check(self.leaves.len(), indices)?;
        let mut data = Vec::new();
        for &i in indices {
            data.extend_from_slice(&self.leaves[i]);
        }
        let mut active = indices.to_vec();
        for level in &self.levels[..self.levels.len() - 1] {
            for &i in &active {
                if active.binary_search(&(i ^ 1)).is_err() {
                    data.extend_from_slice(&level[i ^ 1]);
                }
            }
            for i in &mut active {
                *i >>= 1;
            }
            active.dedup();
        }
        Ok(MultiProof(data))
    }
}
impl MultiProof {
    /// Tree shape, layer and indices come from the verifier.
    pub fn verify(
        &self,
        root: Digest,
        layer: u8,
        size: usize,
        width: usize,
        indices: &[usize],
    ) -> Result<Vec<&[u8]>, MerkleError> {
        check(size, indices)?;
        if width == 0 {
            return Err(MerkleError::Shape);
        }
        let len = width
            .checked_mul(indices.len())
            .ok_or(MerkleError::Length)?;
        let (values, mut proof) = self.0.split_at_checked(len).ok_or(MerkleError::Length)?;
        let leaves: Vec<_> = values.chunks_exact(width).collect();
        let mut active: Vec<_> = indices
            .iter()
            .zip(&leaves)
            .map(|(&i, v)| (i, leaf(layer, v)))
            .collect();
        for _ in 0..size.ilog2() {
            let mut parents = Vec::new();
            let mut iter = active.into_iter().peekable();
            while let Some((i, value)) = iter.next() {
                let other = if let Some((_, sibling)) = iter.next_if(|(j, _)| *j == (i ^ 1)) {
                    sibling
                } else {
                    let (sibling, tail) = proof.split_first_chunk().ok_or(MerkleError::Length)?;
                    proof = tail;
                    *sibling
                };
                let (l, r) = if i & 1 == 0 {
                    (value, other)
                } else {
                    (other, value)
                };
                parents.push((i >> 1, inner(layer, l, r)));
            }
            active = parents;
        }
        if !proof.is_empty() {
            return Err(MerkleError::Length);
        }
        if active[0].1 != root {
            return Err(MerkleError::Root);
        }
        Ok(leaves)
    }
}

#[test]
fn multiproof() {
    let tree = KeccakMerkleTree::new(3, (0..8).map(|i| vec![i; 4]).collect()).unwrap();
    let root = tree.root();
    for mask in 1..256 {
        let indices: Vec<_> = (0..8).filter(|i| mask & (1 << i) != 0).collect();
        let proof = tree.open(&indices).unwrap();
        let leaves = proof.verify(root, 3, 8, 4, &indices).unwrap();
        for (&i, v) in indices.iter().zip(leaves) {
            assert_eq!(v, [i as u8; 4]);
        }
    }
    let indices = [0, 1, 5];
    let proof = tree.open(&indices).unwrap();
    assert_eq!(proof.0.len(), 12 + 3 * 32);
    for invalid in [&[1, 0, 5][..], &[0, 1, 1], &[8], &[]] {
        assert!(tree.open(invalid).is_err());
        assert!(proof.verify(root, 3, 8, 4, invalid).is_err());
    }
    let reject = |p: &MultiProof| assert!(p.verify(root, 3, 8, 4, &indices).is_err());
    let mut bad = proof.clone();
    bad.0[12] ^= 1;
    reject(&bad);
    let mut bad = proof.clone();
    bad.0[12..76].rotate_left(32);
    reject(&bad);
    let mut bad = proof.clone();
    bad.0.extend_from_within(12..44);
    reject(&bad);
    let mut bad = proof.clone();
    bad.0.pop();
    reject(&bad);
    assert!(proof.verify(root, 4, 8, 4, &indices).is_err());
}
