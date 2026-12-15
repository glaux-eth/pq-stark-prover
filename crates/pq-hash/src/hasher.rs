//! Typed commitments over canonical field rows. The caller fixes each tree's
//! height and row width and binds each root in protocol order.
use crate::{Digest, KeccakTranscript, keccak256, merkle_inner, merkle_leaf};
use alloc::{vec, vec::Vec};
use core::fmt::Debug;
use pq_field::{Fp, Fp3};

pub trait StarkHasher: Copy + Debug + Send + Sync {
    type Digest: Copy + Eq + Debug + Send + Sync;
    type Transcript: Transcript<Digest = Self::Digest>;
    fn hash_leaf(row: &[Fp]) -> Self::Digest;
    fn hash_pair(left: Self::Digest, right: Self::Digest) -> Self::Digest;
    fn encode(d: Self::Digest, out: &mut Vec<u8>);
}

pub trait Transcript: Sync {
    type Digest;
    fn init(domain: &[u8]) -> Self;
    fn absorb_bytes(&mut self, bytes: &[u8]);
    fn absorb_fp(&mut self, x: Fp) {
        self.absorb_bytes(&x.to_be_bytes());
    }
    fn absorb_fp3(&mut self, x: Fp3) {
        self.absorb_bytes(&x.to_be_192());
    }
    fn absorb_fp_slice(&mut self, xs: &[Fp]) {
        self.absorb_bytes(&words(xs));
    }
    fn absorb_fp3_slice(&mut self, xs: &[Fp3]) {
        let bytes: Vec<_> = xs.iter().flat_map(|x| x.to_be_192()).collect();
        self.absorb_bytes(&bytes);
    }
    fn absorb_digest(&mut self, d: Self::Digest);
    fn squeeze_fp(&mut self) -> Fp;
    fn squeeze_fp3(&mut self) -> Fp3 {
        Fp3(core::array::from_fn(|_| self.squeeze_fp()))
    }
    /// Uniform query bits, at most 32 per call.
    fn squeeze_bits(&mut self, bits: u8) -> u32;
    fn valid_nonce(&self, nonce: u64, bits: u8) -> bool;
    fn grind(&self, bits: u8) -> u64 {
        assert!(bits <= 32);
        #[cfg(feature = "std")]
        if bits >= 16 {
            use core::sync::atomic::{AtomicU64, Ordering};
            let best = AtomicU64::new(u64::MAX);
            let threads = workers();
            std::thread::scope(|s| {
                for j in 0..threads {
                    let best = &best;
                    s.spawn(move || {
                        for i in (j as u64..).step_by(threads) {
                            if i >= best.load(Ordering::Relaxed) {
                                break;
                            }
                            if self.valid_nonce(i, bits) {
                                best.fetch_min(i, Ordering::Relaxed);
                                break;
                            }
                        }
                    });
                }
            });
            return best.into_inner();
        }
        (0..).find(|&n| self.valid_nonce(n, bits)).unwrap()
    }
}
#[cfg(feature = "std")]
fn workers() -> usize {
    std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(16)
}

pub(crate) fn words(row: &[Fp]) -> Vec<u8> {
    row.iter().flat_map(|x| x.to_be_bytes()).collect()
}
/// Adapter for v1 Merkle hashing at layer zero. New transcripts advance
/// automatically, leaving the explicit v1 tag/index API unchanged.
#[derive(Clone, Copy, Debug)]
pub struct Keccak;
pub struct Chain(KeccakTranscript);
impl StarkHasher for Keccak {
    type Digest = Digest;
    type Transcript = Chain;
    fn hash_leaf(row: &[Fp]) -> Digest {
        merkle_leaf(0, &words(row))
    }
    fn hash_pair(l: Digest, r: Digest) -> Digest {
        merkle_inner(0, l, r)
    }
    fn encode(d: Digest, out: &mut Vec<u8>) {
        out.extend(d)
    }
}
impl Transcript for Chain {
    type Digest = Digest;
    fn init(d: &[u8]) -> Self {
        Self(KeccakTranscript::new(d))
    }
    fn absorb_bytes(&mut self, b: &[u8]) {
        self.0.absorb(2, b).unwrap();
    }
    fn absorb_digest(&mut self, d: Digest) {
        self.0.absorb(3, &d).unwrap();
    }
    fn squeeze_fp(&mut self) -> Fp {
        self.0.absorb(4, &[]).unwrap();
        self.0.challenge_fp(16, 0)
    }
    fn squeeze_bits(&mut self, bits: u8) -> u32 {
        assert!(bits <= 32);
        self.0.absorb(5, &[bits]).unwrap();
        (u64::from_be_bytes(*self.0.state().first_chunk().unwrap()) & ((1u64 << bits) - 1)) as u32
    }
    fn valid_nonce(&self, n: u64, bits: u8) -> bool {
        let d = keccak256(&[&[8][..], &self.0.state(), &n.to_be_bytes()].concat());
        u32::from_be_bytes(*d.first_chunk().unwrap()).leading_zeros() >= u32::from(bits)
    }
}

pub struct GenericMerkleTree<H: StarkHasher> {
    levels: Vec<Vec<H::Digest>>,
}
#[derive(Clone, Debug)]
pub struct GenericMerkleProof<H: StarkHasher> {
    pub siblings: Vec<H::Digest>,
}
impl<H: StarkHasher> GenericMerkleTree<H> {
    pub fn new(rows: &[Vec<Fp>]) -> Option<Self> {
        Self::from_hashes(rows.iter().map(|r| H::hash_leaf(r)).collect())
    }
    pub fn from_hashes(leaves: Vec<H::Digest>) -> Option<Self> {
        if !leaves.len().is_power_of_two() {
            return None;
        }
        let mut levels = vec![leaves];
        while levels.last()?.len() > 1 {
            let prev = levels.last()?;
            let mut next = vec![prev[0]; prev.len() / 2];
            let fill = |start: usize, out: &mut [H::Digest]| {
                for (d, pair) in out.iter_mut().zip(prev[2 * start..].as_chunks::<2>().0) {
                    *d = H::hash_pair(pair[0], pair[1]);
                }
            };
            #[cfg(feature = "std")]
            if next.len() >= 1024 {
                let chunk = next.len().div_ceil(workers());
                std::thread::scope(|s| {
                    for (i, out) in next.chunks_mut(chunk).enumerate() {
                        s.spawn(move || fill(i * chunk, out));
                    }
                });
            } else {
                fill(0, &mut next);
            }
            #[cfg(not(feature = "std"))]
            fill(0, &mut next);
            levels.push(next);
        }
        Some(Self { levels })
    }
    pub fn root(&self) -> H::Digest {
        self.levels.last().unwrap()[0]
    }
    pub fn open(&self, mut index: usize) -> Option<GenericMerkleProof<H>> {
        if index >= self.levels[0].len() {
            return None;
        }
        let siblings = self.levels[..self.levels.len() - 1]
            .iter()
            .map(|level| {
                let d = level[index ^ 1];
                index >>= 1;
                d
            })
            .collect();
        Some(GenericMerkleProof { siblings })
    }
}
impl<H: StarkHasher> GenericMerkleProof<H> {
    pub fn verify(&self, root: H::Digest, size: usize, mut index: usize, row: &[Fp]) -> bool {
        if !size.is_power_of_two() || index >= size || self.siblings.len() != size.ilog2() as usize
        {
            return false;
        }
        let mut d = H::hash_leaf(row);
        for &s in &self.siblings {
            d = if index & 1 == 0 {
                H::hash_pair(d, s)
            } else {
                H::hash_pair(s, d)
            };
            index >>= 1;
        }
        d == root
    }
}

#[test]
fn merkle_paths() {
    fn check<H: StarkHasher>() {
        let rows: Vec<_> = (0..8u32).map(|i| vec![Fp::from(i)]).collect();
        let tree = GenericMerkleTree::<H>::new(&rows).unwrap();
        for (i, row) in rows.iter().enumerate() {
            let p = tree.open(i).unwrap();
            assert!(p.verify(tree.root(), 8, i, row));
            assert!(!p.verify(tree.root(), 8, i ^ 1, row));
            assert!(!p.verify(tree.root(), 16, i, row));
            assert!(!p.verify(tree.root(), 8, i + 8, row));
        }
    }
    check::<Keccak>();
    check::<crate::K384>();
    check::<crate::Poseidon2W12>();
}
