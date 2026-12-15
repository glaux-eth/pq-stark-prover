//! Twin Keccak-256. All integers and field limbs are big-endian.
use crate::{StarkHasher, Transcript, hasher::words, keccak256};
use alloc::vec::Vec;
use pq_field::Fp;

#[repr(u8)]
#[derive(Clone, Copy, Debug)]
pub enum K384Tag {
    Leaf = 0x01,
    Inner = 0x02,
    TranscriptInit = 0x03,
    TranscriptAbsorb = 0x04,
    TranscriptSqueeze = 0x05,
    TranscriptQuery = 0x06,
    TranscriptPow = 0x07,
    PublicInputs = 0x08,
}
use K384Tag::*;
pub type Digest384 = [u8; 48];
#[derive(Clone, Copy, Debug)]
pub struct K384;
impl K384 {
    pub fn hash(tag: K384Tag, msg: &[u8]) -> Digest384 {
        let mut input = [&[0x80, tag as u8][..], msg].concat();
        let mut d = [0; 48];
        d[..32].copy_from_slice(&keccak256(&input));
        input[0] = 0x81;
        d[32..].copy_from_slice(&keccak256(&input)[..16]);
        d
    }
}
impl StarkHasher for K384 {
    type Digest = Digest384;
    type Transcript = K384Transcript;
    fn hash_leaf(row: &[Fp]) -> Digest384 {
        Self::hash(Leaf, &words(row))
    }
    fn hash_pair(l: Digest384, r: Digest384) -> Digest384 {
        Self::hash(Inner, [l, r].as_flattened())
    }
    fn encode(d: Digest384, out: &mut Vec<u8>) {
        out.extend(d)
    }
}

#[derive(Clone)]
pub struct K384Transcript(Digest384);
impl K384Transcript {
    pub fn state(&self) -> Digest384 {
        self.0
    }
    fn step(&mut self, tag: K384Tag, data: &[u8]) {
        self.0 = K384::hash(tag, &[&self.0[..], data].concat());
    }
}
impl Transcript for K384Transcript {
    type Digest = Digest384;
    fn init(d: &[u8]) -> Self {
        Self(K384::hash(TranscriptInit, d))
    }
    fn absorb_bytes(&mut self, b: &[u8]) {
        self.step(TranscriptAbsorb, b)
    }
    fn absorb_digest(&mut self, d: Digest384) {
        self.absorb_bytes(&d)
    }
    fn squeeze_fp(&mut self) -> Fp {
        loop {
            self.step(TranscriptSqueeze, &[]);
            if let Some(x) = Fp::from_be_bytes_checked(*self.0.first_chunk().unwrap()) {
                return x;
            }
        }
    }
    fn squeeze_bits(&mut self, bits: u8) -> u32 {
        assert!(bits <= 32);
        self.step(TranscriptQuery, &[bits]);
        (u64::from_be_bytes(*self.0.first_chunk().unwrap()) & ((1u64 << bits) - 1)) as u32
    }
    fn valid_nonce(&self, n: u64, bits: u8) -> bool {
        // Only the first branch is needed for the leading bits.
        let mut input = [0; 58];
        input[..2].copy_from_slice(&[0x80, TranscriptPow as u8]);
        input[2..50].copy_from_slice(&self.0);
        input[50..].copy_from_slice(&n.to_be_bytes());
        u32::from_be_bytes(*keccak256(&input).first_chunk().unwrap()).leading_zeros()
            >= u32::from(bits)
    }
}
#[test]
fn twin_prefix() {
    let h = K384::hash(Leaf, b"abc");
    assert_eq!(h[..32], keccak256(b"\x80\x01abc"));
    assert_eq!(h[32..], keccak256(b"\x81\x01abc")[..16]);
    assert_ne!(h, K384::hash(Inner, b"abc"));
}
