//! Goldilocks Poseidon2, Plonky3 at 4faefa94, goldilocks/src/poseidon2.rs.
use crate::{
    StarkHasher, Transcript,
    poseidon2::{block, sbox},
};
use alloc::vec::Vec;
use pq_field::{Fp, Fp4, P};

pub const EXTERNAL_INITIAL: [[u64; 12]; 4] = [
    [
        0x13dcf33aba214f46,
        0x30b3b654a1da6d83,
        0x1fc634ada6159b56,
        0x937459964dc03466,
        0xedd2ef2ca7949924,
        0xede9affde0e22f68,
        0x8515b9d6bac9282d,
        0x6b5c07b4e9e900d8,
        0x1ec66368838c8a08,
        0x9042367d80d1fbab,
        0x400283564a3c3799,
        0x4a00be0466bca75e,
    ],
    [
        0x7913beee58e3817f,
        0xf545e88532237d90,
        0x22f8cb8736042005,
        0x6f04990e247a2623,
        0xfe22e87ba37c38cd,
        0xd20e32c85ffe2815,
        0x117227674048fe73,
        0x4e9fb7ea98a6b145,
        0xe0866c232b8af08b,
        0x00bbc77916884964,
        0x7031c0fb990d7116,
        0x240a9e87cf35108f,
    ],
    [
        0x2e6363a5a12244b3,
        0x5e1c3787d1b5011c,
        0x4132660e2a196e8b,
        0x3a013b648d3d4327,
        0xf79839f49888ea43,
        0xfe85658ebafe1439,
        0xb6889825a14240bd,
        0x578453605541382b,
        0x4508cda8f6b63ce9,
        0x9c3ef35848684c91,
        0x0812bde23c87178c,
        0xfe49638f7f722c14,
    ],
    [
        0x8e3f688ce885cbf5,
        0xb8e110acf746a87d,
        0xb4b2e8973a6dabef,
        0x9e714c5da3d462ec,
        0x6438f9033d3d0c15,
        0x24312f7cf1a27199,
        0x23f843bb47acbf71,
        0x9183f11a34be9f01,
        0x839062fbb9d45dbf,
        0x24b56e7e6c2e43fa,
        0xe1683da61c962a72,
        0xa95c63971a19bfa7,
    ],
];
pub const EXTERNAL_FINAL: [[u64; 12]; 4] = [
    [
        0xc68be7c94882a24d,
        0xaf996d5d5cdaedd9,
        0x9717f025e7daf6a5,
        0x6436679e6e7216f4,
        0x8a223d99047af267,
        0xbb512e35a133ba9a,
        0xfbbf44097671aa03,
        0xf04058ebf6811e61,
        0x5cca84703fac7ffb,
        0x9b55c7945de6469f,
        0x8e05bf09808e934f,
        0x2ea900de876307d7,
    ],
    [
        0x7748fff2b38dfb89,
        0x6b99a676dd3b5d81,
        0xac4bb7c627cf7c13,
        0xadb6ebe5e9e2f5ba,
        0x2d33378cafa24ae3,
        0x1e5b73807543f8c2,
        0x09208814bfebb10f,
        0x782e64b6bb5b93dd,
        0xadd5a48eac90b50f,
        0xadd4c54c736ea4b1,
        0xd58dbb86ed817fd8,
        0x6d5ed1a533f34ddd,
    ],
    [
        0x28686aa3e36b7cb9,
        0x591abd3476689f36,
        0x047d766678f13875,
        0xa2a11112625f5b49,
        0x21fd10a3f8304958,
        0xf9b40711443b0280,
        0xd2697eb8b2bde88e,
        0x3493790b51731b3f,
        0x11caf9dd73764023,
        0x7acfb8f72878164e,
        0x744ec4db23cefc26,
        0x1e00e58f422c6340,
    ],
    [
        0x21dd28d906a62dda,
        0xf32a46ab5f465b5f,
        0xbfce13201f3f7e6b,
        0xf30d2e7adb5304e2,
        0xecdf4ee4abad48e9,
        0xf94e82182d395019,
        0x4ee52e3744d887c5,
        0xa1341c7cac0083b2,
        0x2302fb26c30c834a,
        0xaea3c587273bf7d3,
        0xf798e24961823ec7,
        0x962deba3e9a2cd94,
    ],
];
pub const INTERNAL: [u64; 22] = [
    0x4adf842aa75d4316,
    0xf8fbb871aa4ab4eb,
    0x68e85b6eb2dd6aeb,
    0x07a0b06b2d270380,
    0xd94e0228bd282de4,
    0x8bdd91d3250c5278,
    0x209c68b88bba778f,
    0xb5e18cdab77f3877,
    0xb296a3e808da93fa,
    0x8370ecbda11a327e,
    0x3f9075283775dad8,
    0xb78095bb23c6aa84,
    0x3f36b9fe72ad4e5f,
    0x69bc96780b10b553,
    0x3f1d341f2eb7b881,
    0x4e939e9815838818,
    0xda366b3ae2a31604,
    0xbc89db1e7287d509,
    0x6102f411f9ef5659,
    0x58725c5e7ac1f0ab,
    0x0df5856c798883e7,
    0xf7bb62a8da4c961b,
];
pub const DIAG: [u64; 12] = [
    0xfffffffeffffffff,
    0x0000000000000001,
    0x0000000000000002,
    0x7fffffff80000001,
    0x0000000000000003,
    0x0000000000000004,
    0x7fffffff80000000,
    0xfffffffefffffffe,
    0xfffffffefffffffd,
    0xbfffffff40000001,
    0x3fffffffc0000000,
    0xdfffffff20000001,
];
/// SHA-256 of big-endian initial, final, internal and diagonal words.
pub const CONSTANTS_SHA256: [u8; 32] = [
    237, 147, 197, 179, 228, 171, 205, 85, 6, 34, 226, 28, 9, 159, 107, 88, 46, 131, 170, 206, 36,
    218, 146, 33, 220, 152, 202, 201, 64, 108, 223, 177,
];
#[test]
fn upstream_kat() {
    let mut x = core::array::from_fn(|i| Fp::from(i as u32));
    permute(&mut x);
    assert_eq!(
        x.map(Fp::as_u64),
        [
            0xf292ab67c0f14b03,
            0x0a32f1b37656544c,
            0x053c61ab895498de,
            0x02ff92e55b196ffb,
            0x58176e8f6f58cab2,
            0xb0aa1206e7aec0f8,
            0xe90c13f3dce83ca4,
            0xf4da15333edf39c2,
            0x23b701c053c2ca6c,
            0xd233d593dcdfbf58,
            0x4effa5f9516fb52e,
            0x0aaf4489f1f40166
        ]
    );
}
pub fn constant_bytes() -> Vec<u8> {
    EXTERNAL_INITIAL
        .into_iter()
        .flatten()
        .chain(EXTERNAL_FINAL.into_iter().flatten())
        .chain(INTERNAL)
        .chain(DIAG)
        .flat_map(u64::to_be_bytes)
        .collect()
}
fn external(s: &mut [Fp; 12]) {
    let lanes = s.map(|x| u128::from(x.as_u64()));
    let [a, b, c] = core::array::from_fn(|i| block(lanes[4 * i..4 * i + 4].try_into().unwrap()));
    for i in 0..4 {
        let sum = a[i] + b[i] + c[i];
        s[i] = Fp::from_u128_reduced(sum + a[i]);
        s[i + 4] = Fp::from_u128_reduced(sum + b[i]);
        s[i + 8] = Fp::from_u128_reduced(sum + c[i]);
    }
}
/// Reject noncanonical round constants at compile time.
const fn canonical<const N: usize>(words: [u64; N]) -> [Fp; N] {
    let mut out = [Fp::ZERO; N];
    let mut i = 0;
    while i < N {
        out[i] = match Fp::from_canonical_checked(words[i]) {
            Some(x) => x,
            None => panic!("noncanonical round constant"),
        };
        i += 1;
    }
    out
}
const fn canonical_rounds(rounds: [[u64; 12]; 4]) -> [[Fp; 12]; 4] {
    let [a, b, c, d] = rounds;
    [canonical(a), canonical(b), canonical(c), canonical(d)]
}
static INITIAL_ROUNDS: [[Fp; 12]; 4] = canonical_rounds(EXTERNAL_INITIAL);
static FINAL_ROUNDS: [[Fp; 12]; 4] = canonical_rounds(EXTERNAL_FINAL);
static INTERNAL_ROUNDS: [Fp; 22] = canonical(INTERNAL);

fn full(s: &mut [Fp; 12], rounds: &[[Fp; 12]; 4]) {
    for round in rounds {
        for (x, &c) in s.iter_mut().zip(round) {
            *x = sbox(*x + c);
        }
        external(s);
    }
}
/// x / 2^K for 1 <= K <= 3. With m = -x mod 2^K, x + mP is divisible by 2^K
/// because P = 1 mod 2^32. Both x + m and m(P - 1) are then divisible as well,
/// and the quotient is at most (P - 1 + (2^K - 1)P) / 2^K < P.
#[inline]
fn div_2exp<const K: u32>(x: Fp) -> Fp {
    let x = x.as_u64();
    let m = x.wrapping_neg() & ((1u64 << K) - 1);
    Fp::from_u128_reduced(u128::from(((x + m) >> K) + m * ((P - 1) >> K)))
}
/// Add the sum of all lanes to DIAG[i] * s[i], where DIAG is
/// [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/4, -1/4, 1/8]. Every operation is
/// exact and canonical, so no 64-bit product is needed.
#[inline]
fn internal(s: &mut [Fp; 12]) {
    // 12(P - 1) fits in u128.
    let wide: u128 = s.iter().map(|x| u128::from(x.as_u64())).sum();
    let sum = Fp::from_u128_reduced(wide);
    let twice = |x: Fp| x + x;
    s[0] = sum - twice(s[0]);
    s[1] += sum;
    s[2] = sum + twice(s[2]);
    s[3] = sum + div_2exp::<1>(s[3]);
    s[4] = sum + twice(s[4]) + s[4];
    s[5] = sum + twice(twice(s[5]));
    s[6] = sum - div_2exp::<1>(s[6]);
    s[7] = sum - twice(s[7]) - s[7];
    s[8] = sum - twice(twice(s[8]));
    s[9] = sum + div_2exp::<2>(s[9]);
    s[10] = sum - div_2exp::<2>(s[10]);
    s[11] = sum + div_2exp::<3>(s[11]);
}
pub fn permute(s: &mut [Fp; 12]) {
    external(s);
    full(s, &INITIAL_ROUNDS);
    for &c in &INTERNAL_ROUNDS {
        s[0] = sbox(s[0] + c);
        internal(s);
    }
    full(s, &FINAL_ROUNDS);
}
/// The defining formula, with one full product per lane.
#[cfg(test)]
fn internal_reference(s: &mut [Fp; 12]) {
    let sum: u128 = s.iter().map(|x| u128::from(x.as_u64())).sum();
    for (x, d) in s.iter_mut().zip(DIAG) {
        *x = Fp::from_u128_reduced(sum + u128::from(x.as_u64()) * u128::from(d));
    }
}
#[cfg(test)]
fn permute_reference(s: &mut [Fp; 12]) {
    let full = |s: &mut [Fp; 12], rounds: [[u64; 12]; 4]| {
        for round in rounds {
            for (x, c) in s.iter_mut().zip(round) {
                *x = sbox(*x + Fp::from_canonical_checked(c).unwrap());
            }
            external(s);
        }
    };
    external(s);
    full(s, EXTERNAL_INITIAL);
    for c in INTERNAL {
        s[0] = sbox(s[0] + Fp::from_canonical_checked(c).unwrap());
        internal_reference(s);
    }
    full(s, EXTERNAL_FINAL);
}
/// Values around zero, the modulus, its halves and the 32-bit limb boundary.
#[cfg(test)]
fn edge_values() -> Vec<Fp> {
    let mut words = Vec::new();
    for center in [
        0,
        1 << 32,
        1 << 63,
        P - (1 << 32),
        P / 8,
        P / 4,
        P / 2,
        P / 4 * 3,
        P - 1,
    ] {
        for offset in 0..=8u64 {
            words.push(center + offset);
            words.push(center.wrapping_sub(offset));
        }
    }
    words
        .into_iter()
        .filter_map(Fp::from_canonical_checked)
        .collect()
}
#[test]
fn division_by_powers_of_two_is_exact() {
    fn check<const K: u32>(x: Fp) {
        let q = div_2exp::<K>(x);
        let divisor = Fp::from(1u32 << K);
        assert!(q.as_u64() < P);
        assert_eq!(q * divisor, x);
        assert_eq!(q, x * divisor.inv().unwrap());
    }
    for x in edge_values() {
        check::<1>(x);
        check::<2>(x);
        check::<3>(x);
    }
}
#[test]
fn internal_layer_matches_diagonal_products() {
    let check = |state: [Fp; 12]| {
        let (mut got, mut want) = (state, state);
        internal(&mut got);
        internal_reference(&mut want);
        assert_eq!(got, want, "{state:?}");
        assert!(got.iter().all(|x| x.as_u64() < P));
    };
    let edges = edge_values();
    for &fill in &edges {
        check([fill; 12]);
        for &x in &edges {
            for lane in 0..12 {
                let mut state = [fill; 12];
                state[lane] = x;
                check(state);
            }
        }
    }
}
#[test]
fn permutation_matches_reference() {
    let check = |state: [Fp; 12]| {
        let (mut got, mut want) = (state, state);
        permute(&mut got);
        permute_reference(&mut want);
        assert_eq!(got, want, "{state:?}");
    };
    let edges = edge_values();
    for (i, &x) in edges.iter().enumerate() {
        check([x; 12]);
        check(core::array::from_fn(|j| edges[(i + 5 * j) % edges.len()]));
    }
    let mut seed = 1u128;
    for _ in 0..4096 {
        check(core::array::from_fn(|_| {
            seed = seed.wrapping_mul(0xda942042e4dd58b5).wrapping_add(1);
            Fp::from_u128_reduced(seed)
        }));
    }
}
pub type Digest = [Fp; 6];
pub fn compress_p2w12(left: Digest, right: Digest) -> Digest {
    let mut s = [Fp::ZERO; 12];
    s[..6].copy_from_slice(&left);
    s[6..].copy_from_slice(&right);
    permute(&mut s);
    core::array::from_fn(|i| s[i] + left[i])
}
#[derive(Clone, Copy, Debug)]
pub struct Poseidon2W12;
impl StarkHasher for Poseidon2W12 {
    type Digest = Digest;
    type Transcript = Poseidon2W12Transcript;
    fn hash_leaf(row: &[Fp]) -> Digest {
        Poseidon2W12Sponge::hash(row)
    }
    fn hash_pair(l: Digest, r: Digest) -> Digest {
        compress_p2w12(l, r)
    }
    fn encode(d: Digest, out: &mut Vec<u8>) {
        out.extend(d.into_iter().flat_map(Fp::to_be_bytes))
    }
}

#[derive(Clone)]
pub struct Poseidon2W12Sponge {
    state: [Fp; 12],
    pos: usize,
}
impl Poseidon2W12Sponge {
    pub fn new(domain: u32) -> Self {
        let mut state = [Fp::ZERO; 12];
        state[6] = Fp::from(domain);
        Self { state, pos: 0 }
    }
    pub fn absorb(&mut self, values: &[Fp]) {
        for &v in values {
            self.state[self.pos] += v;
            self.pos += 1;
            if self.pos == 6 {
                permute(&mut self.state);
                self.pos = 0;
            }
        }
    }
    pub fn finish(mut self) -> Digest {
        self.state[self.pos] += Fp::ONE;
        permute(&mut self.state);
        *self.state.first_chunk().unwrap()
    }
    pub fn hash(row: &[Fp]) -> Digest {
        let mut s = Self::new(1);
        s.absorb(row);
        s.finish()
    }
}

/// Each duplex operation uses its own capacity tag. A fixed six-word
/// chaining value precedes the padded payload.
/// Quartic tags are 13 (one element), 14 (slice), and 15 (challenge).
/// Cubic operations retain tags 5, 12, and 8 respectively.
#[derive(Clone)]
pub struct Poseidon2W12Transcript(Digest);
impl Poseidon2W12Transcript {
    const ABSORB_FP4: u32 = 13;
    const ABSORB_FP4_SLICE: u32 = 14;
    const SQUEEZE_FP4: u32 = 15;

    pub fn state(&self) -> Digest {
        self.0
    }

    /// Absorb four coefficients in increasing degree order.
    pub fn absorb_fp4(&mut self, x: Fp4) {
        self.0 = self.step(Self::ABSORB_FP4, &x.0);
    }

    /// One padded sponge transition for the entire slice, including an empty slice.
    pub fn absorb_fp4_slice(&mut self, xs: &[Fp4]) {
        let mut s = Poseidon2W12Sponge::new(Self::ABSORB_FP4_SLICE);
        s.absorb(&self.0);
        for x in xs {
            s.absorb(&x.0);
        }
        self.0 = s.finish();
    }

    /// Draw the first four lanes and retain all six chaining lanes.
    pub fn squeeze_fp4(&mut self) -> Fp4 {
        self.0 = self.step(Self::SQUEEZE_FP4, &[]);
        Fp4(*self.0.first_chunk().unwrap())
    }

    fn step(&self, tag: u32, data: &[Fp]) -> Digest {
        let mut s = Poseidon2W12Sponge::new(tag);
        s.absorb(&self.0);
        s.absorb(data);
        s.finish()
    }
    fn bytes(&mut self, tag: u32, b: &[u8]) {
        let mut s = Poseidon2W12Sponge::new(tag);
        s.absorb(&self.0);
        // A sentinel bit preserves the exact length of each 0..7-byte chunk.
        for chunk in b.chunks(7) {
            let v = chunk.iter().fold(1u64, |v, &x| (v << 8) | u64::from(x));
            s.absorb(&[Fp::from_canonical_checked(v).unwrap()]);
        }
        self.0 = s.finish();
    }
}
impl Transcript for Poseidon2W12Transcript {
    type Digest = Digest;
    fn init(domain: &[u8]) -> Self {
        let mut t = Self([Fp::ZERO; 6]);
        t.bytes(2, domain);
        t
    }
    fn absorb_bytes(&mut self, b: &[u8]) {
        self.bytes(3, b)
    }
    fn absorb_fp(&mut self, x: Fp) {
        self.0 = self.step(4, &[x]);
    }
    fn absorb_fp3(&mut self, x: pq_field::Fp3) {
        self.0 = self.step(5, &x.0);
    }
    fn absorb_fp_slice(&mut self, xs: &[Fp]) {
        self.0 = self.step(11, xs);
    }
    fn absorb_fp3_slice(&mut self, xs: &[pq_field::Fp3]) {
        let mut s = Poseidon2W12Sponge::new(12);
        s.absorb(&self.0);
        for x in xs {
            s.absorb(&x.0);
        }
        self.0 = s.finish();
    }
    fn absorb_digest(&mut self, d: Digest) {
        self.0 = self.step(6, &d);
    }
    fn squeeze_fp(&mut self) -> Fp {
        self.0 = self.step(7, &[]);
        self.0[0]
    }
    fn squeeze_fp3(&mut self) -> pq_field::Fp3 {
        self.0 = self.step(8, &[]);
        pq_field::Fp3(*self.0.first_chunk().unwrap())
    }
    fn squeeze_bits(&mut self, bits: u8) -> u32 {
        assert!(bits <= 32);
        loop {
            self.0 = self.step(9, &[Fp::from(u32::from(bits))]);
            let x = self.0[0].as_u64();
            if x < P - 1 {
                return (x & ((1u64 << bits) - 1)) as u32;
            }
        }
    }
    fn valid_nonce(&self, n: u64, bits: u8) -> bool {
        let mut s = [Fp::ZERO; 12];
        s[..6].copy_from_slice(&self.0);
        s[6] = Fp::from(10);
        s[7] = Fp::from((n >> 32) as u32);
        s[8] = Fp::from(n as u32);
        permute(&mut s);
        bits == 0 || (bits <= 32 && s[0].as_u64() < ((P - 1) >> bits))
    }
}
#[test]
fn feed_forward() {
    // Bare truncation admits preimages by inverting any completion of the digest.
    let mut s = [Fp::ONE; 12];
    permute(&mut s);
    let d = compress_p2w12([Fp::ONE; 6], [Fp::ONE; 6]);
    assert_ne!(d, s[..6]);
    assert_eq!(d, core::array::from_fn(|i| s[i] + Fp::ONE));
}
#[test]
fn injective_padding() {
    for n in [0, 1, 5, 6, 12] {
        let mut x = alloc::vec![Fp::ONE;n];
        let h = Poseidon2W12::hash_leaf(&x);
        x.push(Fp::ZERO);
        assert_ne!(h, Poseidon2W12::hash_leaf(&x));
    }
}

#[test]
fn slice_domains_and_padding() {
    use pq_field::Fp3;
    let t = Poseidon2W12Transcript::init(b"test");
    for n in 0..=13 {
        let row: Vec<_> = (0..n).map(Fp::from).collect();
        let mut single = t.clone();
        single.absorb_fp_slice(&row);
        assert_eq!(single.state(), t.step(11, &row));
        let ext: Vec<_> = row.as_chunks::<3>().0.iter().copied().map(Fp3).collect();
        let mut cubic = t.clone();
        cubic.absorb_fp3_slice(&ext);
        assert_eq!(cubic.state(), t.step(12, &row[..3 * ext.len()]));
        assert_ne!(cubic.state(), single.state());
    }
}

#[test]
fn quartic_capacity_tags_and_cubic_replay() {
    use pq_field::Fp3;
    let t = Poseidon2W12Transcript::init(b"test");
    let a = Fp3([1, 2, 3].map(Fp::from));
    let b = Fp4([1, 2, 3, 0].map(Fp::from));

    let mut cubic = t.clone();
    let mut quartic = t.clone();
    cubic.absorb_fp3(a);
    quartic.absorb_fp4(b);
    assert_eq!(quartic.state(), t.step(13, &b.0));
    assert_ne!(quartic.state(), cubic.state());
    cubic.absorb_fp3_slice(&[a, Fp3::ZERO]);
    assert_eq!(
        cubic.squeeze_fp3().0.map(Fp::as_u64),
        [0xf81c468433597b31, 0xaf808a25bc11e505, 0xfae8fbaba1e87150]
    );

    let mut cubic = t.clone();
    let mut quartic = t.clone();
    let challenge = quartic.squeeze_fp4();
    assert_eq!(quartic.state(), t.step(15, &[]));
    assert_eq!(challenge.0, quartic.state()[..4]);
    assert_ne!(challenge.0[..3], cubic.squeeze_fp3().0);
    cubic.squeeze_fp();
    assert_ne!(quartic.state(), cubic.state());
}

#[test]
fn quartic_slice_padding_and_domains() {
    use pq_field::Fp3;
    let t = Poseidon2W12Transcript::init(b"test");
    // Include empty, partial, exact-rate and multi-block payloads.
    for n in 0..=6 {
        let row: Vec<_> = (0..4 * n).map(Fp::from).collect();
        let xs: Vec<_> = row.as_chunks::<4>().0.iter().copied().map(Fp4).collect();
        let mut quartic = t.clone();
        quartic.absorb_fp4_slice(&xs);
        assert_eq!(quartic.state(), t.step(14, &row));
        assert_ne!(quartic.state(), t.step(11, &row));
        if n == 1 {
            let mut scalar = t.clone();
            scalar.absorb_fp4(xs[0]);
            assert_ne!(quartic.state(), scalar.state());
        }
        let (triples, tail) = row.as_chunks::<3>();
        if tail.is_empty() {
            let mut cubic = t.clone();
            cubic.absorb_fp3_slice(&triples.iter().copied().map(Fp3).collect::<Vec<_>>());
            assert_ne!(quartic.state(), cubic.state());
        }
    }
}
