use crate::{Layer, Tree};
use pq_field::Fp;
use pq_hash::keccak256;
use stark_core::ExtField;
use std::io::{self, Read};

/// Private to one proof attempt, including dummy slots. Never persist or clone.
pub struct ProofRng {
    pub(crate) layer: Layer,
    key: [u8; 32],
    sequence: u64,
}

#[repr(u8)]
pub(crate) enum Purpose {
    Trace = 1,
    Chunk,
    FriMask,
    Salt,
}

#[cfg(feature = "fixtures")]
thread_local! {
    static FIXTURE: std::cell::Cell<Option<[u8; 32]>> = const { std::cell::Cell::new(None) };
}

impl ProofRng {
    /// Public test vectors only. All layers start their RNG on the calling thread.
    /// The public seed provides reproducibility, never privacy.
    #[cfg(feature = "fixtures")]
    pub fn with_fixture_seed<T>(seed: [u8; 32], run: impl FnOnce() -> T) -> T {
        struct Reset(Option<[u8; 32]>);
        impl Drop for Reset {
            fn drop(&mut self) {
                FIXTURE.set(self.0);
            }
        }
        let _reset = Reset(FIXTURE.replace(Some(seed)));
        run()
    }

    /// Start every attempt with new OS entropy. Propagate open and short-read errors.
    pub fn new(layer: Layer, slot: u32) -> io::Result<Self> {
        #[cfg(feature = "fixtures")]
        if let Some(seed) = FIXTURE.get() {
            return Ok(Self::from_seed(layer, slot, seed));
        }
        Self::read_entropy(layer, slot, std::fs::File::open("/dev/urandom")?)
    }

    /// Inject an entropy source for fixtures and short-read tests.
    #[cfg(any(test, feature = "fixtures"))]
    pub fn from_entropy(layer: Layer, slot: u32, source: impl Read) -> io::Result<Self> {
        Self::read_entropy(layer, slot, source)
    }

    /// Reproduce a deterministic fixture.
    #[cfg(any(test, feature = "fixtures"))]
    pub fn from_seed(layer: Layer, slot: u32, seed: [u8; 32]) -> Self {
        Self::seeded(layer, slot, seed)
    }

    fn read_entropy(layer: Layer, slot: u32, mut source: impl Read) -> io::Result<Self> {
        let mut seed = [0; 32];
        source.read_exact(&mut seed)?;
        Ok(Self::seeded(layer, slot, seed))
    }

    fn seeded(layer: Layer, slot: u32, seed: [u8; 32]) -> Self {
        let key = keccak256(
            &[
                b"quorum-zk/blinding/v1".as_slice(),
                &seed,
                &[layer.tag()],
                &slot.to_be_bytes(),
            ]
            .concat(),
        );
        Self {
            layer,
            key,
            sequence: 0,
        }
    }

    pub(crate) fn derive(&mut self, tree: Tree, purpose: Purpose, column: u32) -> Key {
        let seq = self.sequence;
        self.sequence = seq.checked_add(1).expect("exhausted blinding streams");
        Key(keccak256(
            &[
                self.key.as_slice(),
                &tree.tag(),
                &[purpose as u8],
                &column.to_be_bytes(),
                &seq.to_be_bytes(),
            ]
            .concat(),
        ))
    }
}

pub(crate) struct Key([u8; 32]);

impl Key {
    pub fn stream(&self, index: u32) -> Stream {
        let mut input = [0; 44];
        input[..32].copy_from_slice(&self.0);
        input[32..36].copy_from_slice(&index.to_be_bytes());
        Stream {
            input,
            counter: 0,
            block: [0; 32],
            pos: 32,
        }
    }
}

/// Fixed-width keyed Keccak-256 counter blocks. Each projected index has its
/// own counter so rejection sampling never changes another opening's salt.
pub(crate) struct Stream {
    input: [u8; 44],
    counter: u64,
    block: [u8; 32],
    pos: usize,
}

impl Stream {
    pub fn block(&mut self) -> [u8; 32] {
        self.input[36..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter = self
            .counter
            .checked_add(1)
            .expect("exhausted blinding counter");
        keccak256(&self.input)
    }

    pub fn fp(&mut self) -> Fp {
        loop {
            if self.pos == 32 {
                self.block = self.block();
                self.pos = 0;
            }
            let start = self.pos;
            self.pos += 8;
            if let Some(word) =
                Fp::from_be_bytes_checked(self.block[start..self.pos].try_into().unwrap())
            {
                return word;
            }
        }
    }

    pub fn extension<E: ExtField>(&mut self) -> E {
        E::from_fn(|_| self.fp())
    }
}
