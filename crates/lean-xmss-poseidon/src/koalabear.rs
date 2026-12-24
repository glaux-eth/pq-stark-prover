//! KoalaBear and its cubic Poseidon2 at widths 16 and 24.
//!
//! **Reference constants, not upstream constants.** Round constants come from a
//! domain-separated Keccak-256 stream. The internal diagonals below consist of
//! small integers and signed inverse powers of two. No value here is pinned to a
//! Plonky3 or leanSig test vector, so outputs must not be expected to match them.
use crate::{Element, Stream};
use std::{
    array::from_fn,
    ops::{Add, AddAssign, Mul},
    sync::LazyLock,
};

/// `2^31 - 2^24 + 1`.
pub const P: u32 = 0x7f00_0001;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KoalaBear(u32);

impl KoalaBear {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const fn from_canonical_checked(x: u32) -> Option<Self> {
        if x < P { Some(Self(x)) } else { None }
    }
    pub const fn reduce(x: u64) -> Self {
        Self((x % P as u64) as u32)
    }
    pub const fn as_u32(self) -> u32 {
        self.0
    }
    fn cube(self) -> Self {
        self * self * self
    }
}
impl Add for KoalaBear {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        let sum = self.0 + rhs.0;
        Self(if sum >= P { sum - P } else { sum })
    }
}
impl AddAssign for KoalaBear {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}
impl Mul for KoalaBear {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self::reduce(u64::from(self.0) * u64::from(rhs.0))
    }
}
impl Element for KoalaBear {
    const BYTES: usize = 4;
    fn write(self, out: &mut Vec<u8>) {
        out.extend(self.0.to_be_bytes());
    }
    fn read(bytes: &[u8]) -> Option<Self> {
        Self::from_canonical_checked(u32::from_be_bytes(bytes.try_into().ok()?))
    }
    fn sample(stream: &mut Stream) -> Self {
        loop {
            if let Some(x) = Self::from_canonical_checked(stream.next_u32() >> 1) {
                return x;
            }
        }
    }
}

const fn int(x: i32) -> KoalaBear {
    let magnitude = x.unsigned_abs();
    KoalaBear(if x < 0 { P - magnitude } else { magnitude })
}
/// `2^-k = -127 * 2^(24-k)`, because `127 * 2^24 = -1` modulo `P`.
const fn half(k: u32) -> KoalaBear {
    KoalaBear(P - (127 << (24 - k)))
}
const fn minus_half(k: u32) -> KoalaBear {
    KoalaBear(127 << (24 - k))
}

/// Internal matrix `J + diag(DIAG_16)`, where `J` is all ones.
pub const DIAG_16: [KoalaBear; 16] = [
    int(-2),
    int(1),
    int(2),
    half(1),
    int(3),
    int(4),
    minus_half(1),
    int(-3),
    int(-4),
    half(8),
    half(3),
    half(24),
    minus_half(8),
    minus_half(3),
    minus_half(4),
    minus_half(24),
];
/// Internal matrix `J + diag(DIAG_24)`.
pub const DIAG_24: [KoalaBear; 24] = [
    int(-2),
    int(1),
    int(2),
    half(1),
    int(3),
    int(4),
    minus_half(1),
    int(-3),
    int(-4),
    half(8),
    half(2),
    half(3),
    half(4),
    half(5),
    half(6),
    half(24),
    minus_half(8),
    minus_half(3),
    minus_half(4),
    minus_half(5),
    minus_half(6),
    minus_half(7),
    minus_half(9),
    minus_half(24),
];

/// Four full rounds, `RP` partial rounds, four full rounds.
pub struct Poseidon2<const W: usize, const RP: usize> {
    pub initial: [[KoalaBear; W]; 4],
    pub internal: [KoalaBear; RP],
    pub terminal: [[KoalaBear; W]; 4],
    pub diagonal: [KoalaBear; W],
}

pub static WIDTH_16: LazyLock<Poseidon2<16, 20>> = LazyLock::new(|| Poseidon2::derive(DIAG_16));
pub static WIDTH_24: LazyLock<Poseidon2<24, 23>> = LazyLock::new(|| Poseidon2::derive(DIAG_24));

impl<const W: usize, const RP: usize> Poseidon2<W, RP> {
    /// Draw the initial, internal and terminal constants in that order from
    /// `Stream(domain, W || RP)`. Each draw keeps the top 31 bits of a word and
    /// rejects values outside the field.
    fn derive(diagonal: [KoalaBear; W]) -> Self {
        let mut stream = Stream::new(
            "lean-xmss-poseidon/koalabear-poseidon2/v1",
            &[&(W as u32).to_le_bytes(), &(RP as u32).to_le_bytes()],
        );
        let mut sample = || KoalaBear::sample(&mut stream);
        let initial = from_fn(|_| from_fn(|_| sample()));
        let internal = from_fn(|_| sample());
        let terminal = from_fn(|_| from_fn(|_| sample()));
        Self {
            initial,
            internal,
            terminal,
            diagonal,
        }
    }

    pub fn permute(&self, state: &mut [KoalaBear; W]) {
        external(state);
        full(state, &self.initial);
        for &constant in &self.internal {
            state[0] = (state[0] + constant).cube();
            let sum: u64 = state.iter().map(|x| u64::from(x.0)).sum();
            for (x, d) in state.iter_mut().zip(self.diagonal) {
                *x = KoalaBear::reduce(sum + u64::from(x.0) * u64::from(d.0));
            }
        }
        full(state, &self.terminal);
    }
}

fn full<const W: usize>(state: &mut [KoalaBear; W], rounds: &[[KoalaBear; W]; 4]) {
    for round in rounds {
        for (x, &constant) in state.iter_mut().zip(round) {
            *x = (*x + constant).cube();
        }
        external(state);
    }
}

/// Block-circulant `circ(2 M4, M4, ...)` with `M4 = circ(2, 3, 1, 1)`.
pub(crate) fn external<const W: usize>(state: &mut [KoalaBear; W]) {
    let mut wide = [0u64; W];
    let mut sums = [0u64; 4];
    let blocks = state.as_chunks::<4>().0;
    for (out, block) in wide.as_chunks_mut::<4>().0.iter_mut().zip(blocks) {
        let [a, b, c, d] = block.map(|x| u64::from(x.0));
        let total = a + b + c + d;
        *out = [
            total + a + 2 * b,
            total + b + 2 * c,
            total + c + 2 * d,
            total + d + 2 * a,
        ];
        for (sum, v) in sums.iter_mut().zip(*out) {
            *sum += v;
        }
    }
    for (i, (x, v)) in state.iter_mut().zip(wide).enumerate() {
        *x = KoalaBear::reduce(v + sums[i % 4]);
    }
}
