//! Twin Keccak-256. All integers and field limbs are big-endian.
use crate::{
    Poseidon2W12, StarkHasher, Transcript, hasher::words, keccak256, poseidon2_w12::Digest,
};
use alloc::vec::Vec;
use pq_field::{Fp, Fp3, Fp4};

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
    /// One packed EVM word, as in GoldilocksExt4.sol.
    AbsorbFp4 = 0x0d,
    /// Concatenated EVM words in a single transition.
    AbsorbFp4Slice = 0x0e,
    /// v0.6.0 quartic challenge domain, before the four 0x05 draws.
    SqueezeFp4 = 0x0f,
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

    /// Tag 0x0d followed by the chaining state and four big-endian limbs.
    pub fn absorb_fp4(&mut self, x: Fp4) {
        self.step(AbsorbFp4, &x.to_be_bytes());
    }

    /// Tag 0x0e binds the whole slice, even when empty.
    pub fn absorb_fp4_slice(&mut self, xs: &[Fp4]) {
        let bytes: Vec<_> = xs.iter().copied().flat_map(Fp4::to_be_bytes).collect();
        self.step(AbsorbFp4Slice, &bytes);
    }

    /// Bind tag 0x0f once, then draw four canonical big-endian words under
    /// tag 0x05. The standalone Solidity benchmark omits the 0x0f step.
    /// Without it the first three draws would equal a cubic challenge.
    pub fn squeeze_fp4(&mut self) -> Fp4 {
        self.step(SqueezeFp4, &[]);
        self.draw_four_words()
    }

    fn draw_four_words(&mut self) -> Fp4 {
        Fp4(core::array::from_fn(|_| self.squeeze_fp()))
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
/// Compact outer Merkle commitments. Only the digest is truncated.
/// Fiat-Shamir retains the full 48-byte state and absorbs exactly 40 bytes per root.
pub type Digest320 = [u8; 40];
#[derive(Clone, Copy, Debug)]
pub struct K320;
impl K320 {
    pub fn hash(tag: K384Tag, bytes: &[u8]) -> Digest320 {
        *K384::hash(tag, bytes).first_chunk().unwrap()
    }
}
impl StarkHasher for K320 {
    type Digest = Digest320;
    type Transcript = K320Transcript;
    fn hash_leaf(row: &[Fp]) -> Digest320 {
        Self::hash(Leaf, &words(row))
    }
    fn hash_pair(l: Digest320, r: Digest320) -> Digest320 {
        Self::hash(Inner, [l, r].as_flattened())
    }
    fn encode(d: Digest320, out: &mut Vec<u8>) {
        out.extend(d)
    }
}
#[derive(Clone)]
pub struct K320Transcript(K384Transcript);
impl K320Transcript {
    pub fn state(&self) -> Digest384 {
        self.0.state()
    }

    pub fn absorb_fp4(&mut self, x: Fp4) {
        self.0.absorb_fp4(x)
    }

    pub fn absorb_fp4_slice(&mut self, xs: &[Fp4]) {
        self.0.absorb_fp4_slice(xs)
    }

    pub fn squeeze_fp4(&mut self) -> Fp4 {
        self.0.squeeze_fp4()
    }
}
impl Transcript for K320Transcript {
    type Digest = Digest320;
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
    fn absorb_digest(&mut self, d: Digest320) {
        self.0.absorb_bytes(&d)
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

    pub fn absorb_fp4(&mut self, x: Fp4) {
        self.0.absorb_fp4(x)
    }

    pub fn absorb_fp4_slice(&mut self, xs: &[Fp4]) {
        self.0.absorb_fp4_slice(xs)
    }

    pub fn squeeze_fp4(&mut self) -> Fp4 {
        self.0.squeeze_fp4()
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

#[test]
fn solidity_quartic_absorptions() {
    // GoldilocksExt4.t.sol::testK384QuarticTranscriptAndPowVectors
    let coefficients: [Fp4; 3] = core::array::from_fn(|i| {
        Fp4::from_be_bytes_checked(core::array::from_fn(|j| (32 * i + j) as u8)).unwrap()
    });
    let mut t = K384Transcript::init(b"quartic");
    let mut singleton = t.clone();
    singleton.absorb_fp4_slice(&coefficients[..1]);
    assert_eq!(
        crate::hex(&singleton.state()),
        "f8585301e023f1b7a297c2b7229c9488ea8af90ba7a7bb5b9f0cb13fa0d227a8838db0958e1e3ce2ecc9246118eec07f"
    );
    t.absorb_fp4(coefficients[0]);
    assert_eq!(
        crate::hex(&t.state()),
        "c7d0d3b332e887c7f9aea4073dbc00f00be6a0c2d9b954533b64d776a7e889f6687e1c4dd1f918b9873c20eabbb08371"
    );
    t.absorb_fp4_slice(&coefficients);
    assert_eq!(
        crate::hex(&t.state()),
        "bd21540c8ac980ace247049b7ca4cb0d7c781332be4ac60d0f8c0d73d0b2439aed427401d006e932b763d7c83b250f98"
    );
    assert_eq!(t.grind(8), 45);
}

#[test]
fn solidity_draws_and_quartic_squeeze_domain() {
    // GoldilocksExt4.t.sol::testK384TranscriptUsesFourSuccessiveBigEndianSqueezes
    let hex = "d75717e4dc80edf89198cb1fa5a2065aac2517cf6b69106d63562d89126a41d0aa568e2452c92bf70c9161a36e750ad2";
    let t = K384Transcript(core::array::from_fn(|i| {
        u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
    }));
    let mut solidity = t.clone();
    assert_eq!(
        solidity.draw_four_words().to_limbs(),
        [
            0x5f157be3b9ba537f,
            0x6c4cdc3ad09e2a5d,
            0x9c607b20f6432be8,
            0x3fdfc33afd4aa2b9
        ]
    );
    assert_eq!(
        crate::hex(&solidity.state()),
        "3fdfc33afd4aa2b91c3575a68a9f6ffa5fd19de572b40da751d3029a093df4fdbc1a4ce790528a735a0e19f256711848"
    );

    // Independent Keccak-256 vector with a leading 0x0f transition.
    let mut quartic = t.clone();
    let challenge = quartic.squeeze_fp4();
    assert_eq!(
        challenge.to_limbs(),
        [
            0x290b0dd859b1e61f,
            0x3e7dab8e8d9e4e9e,
            0xba2143250fb277a9,
            0x8683442af2a2a689
        ]
    );
    assert_eq!(
        crate::hex(&quartic.state()),
        "8683442af2a2a6893f27afcef02d340bf8bcd3c89d989c8b907098cc2a69ffbac20298c6a079428976f5ac64f6164377"
    );
    let mut cubic = t;
    assert_ne!(challenge.0[..3], cubic.squeeze_fp3().0);
    cubic.squeeze_fp();
    assert_eq!(cubic.state(), solidity.state());
    assert_ne!(quartic.state(), cubic.state());
}

#[test]
fn quartic_domains_and_cubic_replay() {
    let t = K384Transcript::init(b"test");
    let a = Fp3([1, 2, 3].map(Fp::from));
    let b = Fp4([1, 2, 3, 0].map(Fp::from));
    let mut cubic = t.clone();
    let mut quartic = t.clone();
    cubic.absorb_fp3(a);
    quartic.absorb_fp4(b);
    assert_ne!(cubic.state(), quartic.state());
    cubic.absorb_fp3_slice(&[a, Fp3::ZERO]);
    assert_eq!(
        cubic.squeeze_fp3().0.map(Fp::as_u64),
        [0xfa66c103acb8713f, 0x18d875dee12f92fc, 0x1f411ed15c8af677]
    );

    // Same payload bytes, including zero-length slices.
    for n in [0, 1] {
        let mut cubic = t.clone();
        let mut quartic = t.clone();
        cubic.absorb_fp3_slice(&[Fp3::ZERO; 4][..4 * n]);
        quartic.absorb_fp4_slice(&[Fp4::ZERO; 3][..3 * n]);
        assert_ne!(quartic.state(), t.state());
        assert_ne!(quartic.state(), cubic.state());
    }

    let mut hybrid = K384P2Transcript::init(b"test");
    hybrid.absorb_fp4(b);
    assert_eq!(hybrid.state(), quartic.state());
    hybrid.absorb_fp4_slice(&[b, Fp4::ZERO]);
    quartic.absorb_fp4_slice(&[b, Fp4::ZERO]);
    assert_eq!(hybrid.squeeze_fp4(), quartic.squeeze_fp4());
    assert_eq!(hybrid.state(), quartic.state());
}
