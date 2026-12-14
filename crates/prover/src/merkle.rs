use super::*;
use pq_hash::{MultiProof, merkle_inner, merkle_leaf};

// Retain just the hashes. Re-encode queried leaves from the LDE after grinding.
pub struct Tree(Vec<Vec<Digest>>);
impl Tree {
    pub fn new(layer: u8, size: usize, encode: impl Fn(usize) -> Vec<u8> + Sync) -> Self {
        let mut bottom = vec![[0; 32]; size];
        parallel(&mut bottom, |i, d| *d = merkle_leaf(layer, &encode(i)));
        let mut levels = vec![bottom];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = vec![[0; 32]; prev.len() / 2];
            parallel(&mut next, |i, d| {
                *d = merkle_inner(layer, prev[2 * i], prev[2 * i + 1])
            });
            levels.push(next);
        }
        Self(levels)
    }
    pub fn root(&self) -> Digest {
        self.0.last().unwrap()[0]
    }
    pub fn open(&self, indices: &[usize], encode: impl Fn(usize) -> Vec<u8>, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend([0; 4]);
        for &i in indices {
            out.extend(encode(i));
        }
        let mut active = indices.to_vec();
        for level in &self.0[..self.0.len() - 1] {
            for &i in &active {
                if active.binary_search(&(i ^ 1)).is_err() {
                    out.extend(level[i ^ 1]);
                }
            }
            for i in &mut active {
                *i >>= 1;
            }
            active.dedup();
        }
        let len = (out.len() - start - 4) as u32;
        out[start..start + 4].copy_from_slice(&len.to_be_bytes());
    }
}

pub fn read(
    input: &mut Reader,
    root: Digest,
    layer: u8,
    size: usize,
    width: usize,
    indices: &[usize],
) -> Result<Vec<Vec<u8>>> {
    let len = u32::from_be_bytes(input.take()?) as usize;
    if len > indices.len() * (width + 32 * size.ilog2() as usize) {
        return Err(Error::Encoding);
    }
    let proof = MultiProof(input.bytes(len)?.to_vec());
    let values = proof
        .verify(root, layer, size, width, indices)
        .map_err(|_| Error::Merkle)?;
    Ok(values.into_iter().map(<[u8]>::to_vec).collect())
}
