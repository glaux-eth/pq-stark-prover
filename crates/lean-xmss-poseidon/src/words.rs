//! Canonical field words and a Keccak-256 counter-mode stream.
use pq_field::Fp;
use pq_hash::keccak256;
use std::fmt::Debug;

pub trait Element: Copy + Debug + Default + Eq {
    const BYTES: usize;
    fn write(self, out: &mut Vec<u8>);
    /// Rejects a wrong length and any noncanonical value.
    fn read(bytes: &[u8]) -> Option<Self>;
    /// Uniform by rejection.
    fn sample(stream: &mut Stream) -> Self;
}

impl Element for Fp {
    const BYTES: usize = 8;
    fn write(self, out: &mut Vec<u8>) {
        out.extend(self.to_be_bytes());
    }
    fn read(bytes: &[u8]) -> Option<Self> {
        Self::from_be_bytes_checked(bytes.try_into().ok()?)
    }
    fn sample(stream: &mut Stream) -> Self {
        loop {
            let low = u64::from(stream.next_u32());
            let high = u64::from(stream.next_u32());
            if let Some(x) = Self::from_canonical_checked(low | (high << 32)) {
                return x;
            }
        }
    }
}

/// Fixed-length vectors of field elements.
pub trait Words: Copy + Debug + Eq {
    const BYTES: usize;
    fn write(&self, out: &mut Vec<u8>);
    fn read(bytes: &[u8]) -> Option<Self>;
    fn sample(stream: &mut Stream) -> Self;
}

impl<E: Element, const N: usize> Words for [E; N] {
    const BYTES: usize = N * E::BYTES;
    fn write(&self, out: &mut Vec<u8>) {
        for x in self {
            x.write(out);
        }
    }
    fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != <Self as Words>::BYTES {
            return None;
        }
        let mut words = [E::default(); N];
        for (x, chunk) in words.iter_mut().zip(bytes.chunks_exact(E::BYTES)) {
            *x = E::read(chunk)?;
        }
        Some(words)
    }
    fn sample(stream: &mut Stream) -> Self {
        std::array::from_fn(|_| E::sample(stream))
    }
}

/// Block `i` is `keccak256(len(domain) || domain || parts || i)`, with byte `len`
/// and little-endian 32-bit `i`. Every domain fixes the lengths of its parts.
pub struct Stream {
    input: Vec<u8>,
    block: [u8; 32],
    used: usize,
    counter: u32,
}

impl Stream {
    pub fn new(domain: &str, parts: &[&[u8]]) -> Self {
        let mut input = vec![u8::try_from(domain.len()).expect("short domain")];
        input.extend(domain.as_bytes());
        input.extend(parts.concat());
        input.extend([0; 4]);
        Self {
            input,
            block: [0; 32],
            used: 32,
            counter: 0,
        }
    }

    pub fn next_u32(&mut self) -> u32 {
        if self.used == self.block.len() {
            let tail = self.input.len() - 4;
            self.input[tail..].copy_from_slice(&self.counter.to_le_bytes());
            self.block = keccak256(&self.input);
            self.counter += 1;
            self.used = 0;
        }
        let word = self.block[self.used..].first_chunk::<4>().unwrap();
        self.used += 4;
        u32::from_le_bytes(*word)
    }
}
