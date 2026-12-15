//! Twin Keccak-256. All integers and field limbs are big-endian.
use crate::{
    Poseidon2W12, StarkHasher, Transcript, hasher::words, keccak256, poseidon2_w12::Digest,
};
use alloc::vec::Vec;
use pq_field::{Fp, Fp3};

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
    AbsorbFp = 0x09,
    AbsorbFp3 = 0x0a,
    AbsorbFpSlice = 0x0b,
    AbsorbFp3Slice = 0x0c,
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
    fn absorb_fp(&mut self, x: Fp) {
        self.step(AbsorbFp, &x.to_be_bytes());
    }
    fn absorb_fp3(&mut self, x: Fp3) {
        self.step(AbsorbFp3, &x.to_be_192());
    }
    fn absorb_fp_slice(&mut self, xs: &[Fp]) {
        self.step(AbsorbFpSlice, &words(xs));
    }
    fn absorb_fp3_slice(&mut self, xs: &[Fp3]) {
        let bytes: Vec<_> = xs.iter().flat_map(|x| x.to_be_192()).collect();
        self.step(AbsorbFp3Slice, &bytes);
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
        assert!(bits <= 32);
        // Only the first branch is needed for the leading bits.
        let mut input = [0; 58];
        input[..2].copy_from_slice(&[0x80, TranscriptPow as u8]);
        input[2..50].copy_from_slice(&self.0);
        input[50..].copy_from_slice(&n.to_be_bytes());
        u32::from_be_bytes(*keccak256(&input).first_chunk().unwrap()).leading_zeros()
            >= u32::from(bits)
    }
}
/// Layer one keeps the Poseidon2 Merkle tree and uses K384 for Fiat-Shamir.
#[derive(Clone, Copy, Debug)]
pub struct Poseidon2K384;
impl StarkHasher for Poseidon2K384 {
    type Digest = Digest;
    type Transcript = K384P2Transcript;
    fn hash_leaf(row: &[Fp]) -> Digest {
        Poseidon2W12::hash_leaf(row)
    }
    fn hash_pair(l: Digest, r: Digest) -> Digest {
        Poseidon2W12::hash_pair(l, r)
    }
    fn encode(d: Digest, out: &mut Vec<u8>) {
        Poseidon2W12::encode(d, out)
    }
}
#[derive(Clone)]
pub struct K384P2Transcript(K384Transcript);
impl K384P2Transcript {
    pub fn state(&self) -> Digest384 {
        self.0.state()
    }
}
impl Transcript for K384P2Transcript {
    type Digest = Digest;
    fn init(d: &[u8]) -> Self {
        Self(K384Transcript::init(d))
    }
    fn absorb_bytes(&mut self, b: &[u8]) {
        self.0.absorb_bytes(b)
    }
    fn absorb_fp(&mut self, x: Fp) {
        self.0.absorb_fp(x)
    }
    fn absorb_fp3(&mut self, x: Fp3) {
        self.0.absorb_fp3(x)
    }
    fn absorb_fp_slice(&mut self, xs: &[Fp]) {
        self.0.absorb_fp_slice(xs)
    }
    fn absorb_fp3_slice(&mut self, xs: &[Fp3]) {
        self.0.absorb_fp3_slice(xs)
    }
    fn absorb_digest(&mut self, d: Digest) {
        self.0.absorb_bytes(d.map(Fp::to_be_bytes).as_flattened())
    }
    fn squeeze_fp(&mut self) -> Fp {
        self.0.squeeze_fp()
    }
    fn squeeze_bits(&mut self, bits: u8) -> u32 {
        self.0.squeeze_bits(bits)
    }
    fn valid_nonce(&self, n: u64, bits: u8) -> bool {
        self.0.valid_nonce(n, bits)
    }
}
#[test]
#[should_panic(expected = "bits <= 32")]
fn nonce_rejects_more_than_32_bits() {
    K384Transcript::init(b"nonce").valid_nonce(0, 33);
}

#[test]
fn hybrid_commitment_encoding() {
    let a = Poseidon2K384::hash_leaf(&[Fp::ONE; 7]);
    let b = Poseidon2W12::hash_leaf(&[Fp::ZERO; 6]);
    assert_eq!(a, Poseidon2W12::hash_leaf(&[Fp::ONE; 7]));
    let root = Poseidon2K384::hash_pair(a, b);
    assert_eq!(root, Poseidon2W12::hash_pair(a, b));
    let mut encoded = Vec::new();
    Poseidon2K384::encode(root, &mut encoded);
    assert_eq!(encoded, words(&root));
    let mut expected = K384Transcript::init(b"hybrid");
    let mut actual = K384P2Transcript::init(b"hybrid");
    expected.absorb_bytes(&encoded);
    actual.absorb_digest(root);
    assert_eq!(actual.state(), expected.state());
    assert_eq!(actual.squeeze_fp3(), expected.squeeze_fp3());
    for bits in [21, 23, 24] {
        assert_eq!(actual.squeeze_bits(bits), expected.squeeze_bits(bits));
    }
}

#[test]
fn typed_absorptions() {
    let mut t = K384Transcript::init(b"slices");
    let row = [Fp::ONE; 9];
    let expected = |t: &K384Transcript, tag, data: &[Fp]| {
        K384::hash(tag, &[&t.state()[..], &words(data)].concat())
    };
    let fp = expected(&t, AbsorbFp, &row[..1]);
    t.absorb_fp(row[0]);
    assert_eq!(t.state(), fp);
    let fp3 = expected(&t, AbsorbFp3, &row[..3]);
    t.absorb_fp3(Fp3([Fp::ONE; 3]));
    assert_eq!(t.state(), fp3);

    // Identical bytes under two different slice types, one step per slice.
    let mut cubic = t.clone();
    let base_slice = expected(&t, AbsorbFpSlice, &row);
    let cubic_slice = expected(&t, AbsorbFp3Slice, &row);
    t.absorb_fp_slice(&row);
    cubic.absorb_fp3_slice(&[Fp3([Fp::ONE; 3]); 3]);
    assert_eq!(t.state(), base_slice);
    assert_eq!(cubic.state(), cubic_slice);
    assert_ne!(t.state(), cubic.state());
}
#[test]
fn twin_prefix() {
    let h = K384::hash(Leaf, b"abc");
    assert_eq!(h[..32], keccak256(b"\x80\x01abc"));
    assert_eq!(h[32..], keccak256(b"\x81\x01abc")[..16]);
    assert_ne!(h, K384::hash(Inner, b"abc"));
}
