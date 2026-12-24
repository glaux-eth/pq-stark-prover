//! Goldilocks L0 proof of one `GoldilocksPoseidon2W12` leanXMSS verification.
//!
//! **Unaudited research benchmark for a STATEFUL scheme.** The proof attests that
//! a signature exists for the public key, message and epoch. It cannot detect that
//! the signer used an epoch twice. The trace is unblinded.
//!
//! Each row applies one Poseidon2-W12 permutation. Phases have fixed positions
//! because the target sum fixes the number of verifier chain steps.
//!
//! | Rows | Phase |
//! |---|---|
//! | 0 | message hash, 46 digits and their sum |
//! | 1 | leaf sponge prefix |
//! | 2..170 | 122 chain steps interleaved with 46 endpoint absorptions |
//! | 170 | leaf sponge padding block |
//! | 171..171 + H | Merkle path |
#![forbid(unsafe_code)]

mod constraints;
mod poseidon;
#[cfg(test)]
mod tests;
mod witness;

pub use constraints::eval_symbolic;

use air::Field;
use lean_xmss_poseidon::{
    DIMENSION, GoldilocksPoseidon2W12, VERIFIER_STEPS, epoch_in_range, message_words, param_id,
    tweak, valid_height,
};
use pq_field::Fp;
use pq_hash::hasher::Keccak;
use stark_core::{Air, Columns, Error, Frame, Params, PreprocessedCommit, Proof, Result};

pub type PublicKey = lean_xmss_poseidon::PublicKey<GoldilocksPoseidon2W12>;
pub type Signature = lean_xmss_poseidon::Signature<GoldilocksPoseidon2W12>;
pub type XmssProof = Proof<Keccak>;

pub const ROWS: usize = 256;
pub const PARAMS: Params = Params {
    blowup: 8,
    queries: 120,
    dedup_queries: false,
    grinding: 0,
    arity: 4,
    final_len: 16,
};

// Row schedule.
const CHAIN_ROW: usize = 2;
const FINISH_ROW: usize = CHAIN_ROW + VERIFIER_STEPS as usize + DIMENSION;
const TREE_ROW: usize = FINISH_ROW + 1;

/// Five hash words of ten digits. The last four digits are only range checked.
const WORDS: usize = 5;
const WORD_DIGITS: usize = 10;
const DIGITS: usize = WORDS * WORD_DIGITS;
const SPARE: usize = DIGITS - DIMENSION;

// Main columns. The permutation fills 0..130. Its input lanes come first.
const OUTPUT: usize = poseidon::OUTPUT;
/// Columns from here to `UNSHIFTED` are also opened at the next row.
const SHIFTED: usize = poseidon::COLS;
/// Chain value, or the Merkle node.
const NODE: usize = SHIFTED;
/// Leaf sponge state. Its first four lanes hold the sibling on Merkle rows.
const SPONGE: usize = NODE + 4;
const POSITION: usize = SPONGE + 12;
const CHAIN: usize = POSITION + 1;
const INDEX: usize = CHAIN + 1;
/// Digit queue. The head belongs to the current chain.
const QUEUE: usize = INDEX + 1;
/// Queue of the high parts of the five hash words.
const HIGH: usize = QUEUE + DIGITS;
const UNSHIFTED: usize = HIGH + WORDS - 1;
/// One on rows that absorb a chain endpoint.
const ABSORB: usize = HIGH + WORDS;
const BIT: usize = ABSORB + 1;
const DIGIT_BITS: usize = BIT + 1;
const HIGH_BITS: usize = DIGIT_BITS + 3;
/// Two leftover bits of the low half, then the upper 32 bits.
const HIGH_LEN: usize = 34;
/// Inverse showing that the upper 32 bits are not all ones.
const INVERSE: usize = HIGH_BITS + HIGH_LEN;
pub const MAIN_COLS: usize = INVERSE + 1;

// Fixed columns, relative to the end of the main columns.
const MESSAGE: usize = 0;
const PREFIX: usize = 1;
const CHAINS: usize = 2;
const FINISH: usize = 3;
const TREE: usize = 4;
const ROOT: usize = 5;
const SPARE_SHIFT: usize = 6;
const HIGH_SHIFT: usize = 7;
const TWEAK: usize = 8;
const PARAM_ID: usize = 9;
pub const FIXED_COLS: usize = 10;

// Public words.
const PUBLIC_ROOT: usize = 0;
const PUBLIC_PARAMETER: usize = 4;
const PUBLIC_MESSAGE: usize = 7;
const PUBLIC_EPOCH: usize = 12;
const PUBLIC_PARAM_ID: usize = 13;
const PUBLIC_ACCEPT: usize = 14;
pub const PUBLIC_LEN: usize = 15;

const NEXT: [usize; UNSHIFTED - SHIFTED] = {
    let mut cols = [0; UNSHIFTED - SHIFTED];
    let mut i = 0;
    while i < cols.len() {
        cols[i] = SHIFTED + i;
        i += 1;
    }
    cols
};
pub const NEXT_COLS: usize = NEXT.len();
pub const NEXT_INDICES: &[usize] = &NEXT;
pub const CONSTRAINTS: usize = constraints::TOTAL;
/// Set by the S-box. Every scheme constraint has degree at most two.
pub const MAX_DEGREE: usize = 7;

/// Trusted fixed selector and tweak columns for one tree height.
pub fn fixed_columns(height: u32) -> Result<Columns<Fp>> {
    if !valid_height(height) {
        return Err(Error::Parameters);
    }
    Ok(fixed(height))
}

/// Build the 244-column main witness trace for `(instance, signature)`.
pub fn witness_trace(instance: &Instance, signature: &Signature) -> Result<Columns<Fp>> {
    witness::trace(instance, signature)
}

fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}

/// Trusted fixed columns for one tree height. The verifier builds its own copy
/// and must never accept a key from a prover.
pub struct Program {
    height: u32,
    cache: PreprocessedCommit<Keccak>,
}

impl Program {
    pub fn new(height: u32) -> Result<Self> {
        if !valid_height(height) {
            return Err(Error::Parameters);
        }
        let cache = PreprocessedCommit::new::<Instance>(ROWS, PARAMS, fixed(height))?;
        Ok(Self { height, cache })
    }

    /// An invalid signature of the right shape fails with `Error::Constraint`.
    pub fn prove(&self, instance: &Instance, signature: &Signature) -> Result<XmssProof> {
        self.check(instance)?;
        let main = witness::trace(instance, signature)?;
        stark_core::prove(instance, &self.cache, &instance.public, main)
    }

    pub fn verify(&self, instance: &Instance, proof: &XmssProof) -> Result<()> {
        self.check(instance)?;
        stark_core::verify(instance, &self.cache.key(), &instance.public, proof)
    }

    fn check(&self, instance: &Instance) -> Result<()> {
        if instance.height == self.height {
            Ok(())
        } else {
            Err(Error::Shape)
        }
    }
}

/// The public statement. It contains no signature data.
#[derive(Clone, Debug)]
pub struct Instance {
    height: u32,
    epoch: u32,
    public: [Fp; PUBLIC_LEN],
}

impl Instance {
    pub fn new(pk: &PublicKey, message: &[u8; 32], epoch: u32) -> Result<Self> {
        if !valid_height(pk.height) || !epoch_in_range(epoch, pk.height) {
            return Err(Error::Shape);
        }
        let mut public = [Fp::ONE; PUBLIC_LEN];
        public[PUBLIC_ROOT..PUBLIC_PARAMETER].copy_from_slice(&pk.root);
        public[PUBLIC_PARAMETER..PUBLIC_MESSAGE].copy_from_slice(&pk.parameter);
        public[PUBLIC_MESSAGE..PUBLIC_EPOCH].copy_from_slice(&message_words(message));
        public[PUBLIC_EPOCH] = Fp::from(epoch);
        public[PUBLIC_PARAM_ID] = Fp::from(param_id::<GoldilocksPoseidon2W12>(pk.height));
        Ok(Self {
            height: pk.height,
            epoch,
            public,
        })
    }

    /// Root, parameter, five message words, epoch, parameter identifier and one.
    pub fn public_words(&self) -> &[Fp; PUBLIC_LEN] {
        &self.public
    }

    pub const fn height(&self) -> u32 {
        self.height
    }

    pub const fn epoch(&self) -> u32 {
        self.epoch
    }
}

/// Phase selectors and constants. They depend on the height only.
fn fixed(height: u32) -> Columns<Fp> {
    let mut f = vec![vec![Fp::ZERO; ROWS]; FIXED_COLS];
    let end = TREE_ROW + height as usize;
    for (col, rows) in [
        (MESSAGE, 0..1),
        (PREFIX, 1..CHAIN_ROW),
        (CHAINS, CHAIN_ROW..FINISH_ROW),
        (FINISH, FINISH_ROW..TREE_ROW),
        (TREE, TREE_ROW..end),
        (ROOT, end - 1..end),
        (SPARE_SHIFT, FINISH_ROW..FINISH_ROW + SPARE - 1),
        (HIGH_SHIFT, 0..WORDS - 1),
    ] {
        f[col][rows].fill(Fp::ONE);
    }
    f[TWEAK][0] = fp(tweak::message(height, 0));
    for (level, cell) in (1..).zip(&mut f[TWEAK][TREE_ROW..end]) {
        *cell = fp(tweak::tree(level, 0));
    }
    f[PARAM_ID][0] = Fp::from(param_id::<GoldilocksPoseidon2W12>(height));
    f
}

impl Air for Instance {
    const DOMAIN: &'static [u8] = b"lean-xmss-air.goldilocks-p2w12.l0.v1";
    const MAIN_COLS: usize = MAIN_COLS;
    const PREP_COLS: usize = FIXED_COLS;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = &NEXT;
    const NUM_CONSTRAINTS: usize = CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = PUBLIC_LEN;
    const MAX_DEGREE: usize = MAX_DEGREE;

    fn eval_constraints<F: Field>(&self, frame: Frame<'_, F>, mut emit: impl FnMut(F)) {
        constraints::evaluate(&frame, &mut emit);
    }
}

// The largest height fits, and the queues drain on scheduled rows.
const _: () = assert!(TREE_ROW + 32 <= ROWS && FINISH_ROW + SPARE < ROWS);
