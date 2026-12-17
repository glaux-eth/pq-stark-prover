//! Experimental proof of one successful leanSPHINCS verification.
//! The signature is a witness. This proof has no zero-knowledge guarantee.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod columns;
pub mod constraints;
mod framing;
mod keys;
pub use keys::{lean_sphincs_l0_key, vk_digest_lean_sphincs_l0};
mod logup;
pub mod schedule;
mod witness;

pub use lean_sphincs_core::{DomainPad, SCHEME_ID_LEAN_SPHINCS as SCHEME_ID};
use lean_sphincs_core::{MSG_LEN, PK_LEN, SIG_LEN};
use pq_field::{Fp, Fp3};
use pq_hash::Poseidon2W12;
pub use schedule::fixed_columns;
use stark_core::{Air, Columns, Frame, Result};
pub use witness::build_trace;

pub const ROWS: usize = 1 << 15;
pub const PERIOD: usize = ROWS;
pub const PUBLIC_INPUTS_LEN: usize = 14;
pub const PARAMS: stark_core::Params = keccak_air::PARAMS;
pub type LeanSphincsProof = stark_core::Proof<Poseidon2W12>;
pub type LeanSphincsCache = stark_core::PreprocessedCommit<Poseidon2W12>;
pub type LeanSphincsKey = stark_core::Key<Poseidon2W12>;

/// AIR for a single leanSPHINCS verification.
///
/// The preprocessed fixed-column commitment in [`lean_sphincs_l0_key(pad)`](lean_sphincs_l0_key)
/// cryptographically binds the [`DomainPad`] through the suffix column. Constraint
/// evaluation reads that column, so the AIR instance alone cannot select the
/// verifier's profile.
///
/// Callers **must** use [`verify_lean_sphincs_l0`] with the trusted `pad`.
/// Never pair `LeanSphincsAir(pad_a)` with `lean_sphincs_l0_key(pad_b)` for
/// different pads.
#[derive(Clone, Copy, Default)]
pub struct LeanSphincsAir(pub DomainPad);

fn fp(n: usize) -> Fp {
    Fp::from_canonical_checked(n as u64).unwrap()
}

impl Air for LeanSphincsAir {
    const DOMAIN: &'static [u8] = b"glaux.lean_sphincs.scheme2.l0.v1";
    const MAIN_COLS: usize = columns::MAIN_COLS;
    const PREP_COLS: usize = columns::PREP_COLS;
    const AUX_COLS: usize = columns::AUX_COLS;
    const NEXT_COLS: &'static [usize] = &columns::NEXT_COLS;
    const NUM_CONSTRAINTS: usize = 5729;
    const PUBLIC_INPUTS_LEN: usize = PUBLIC_INPUTS_LEN;
    const MAX_DEGREE: usize = 8;
    fn eval_constraints<F: air::Field>(&self, frame: Frame<'_, F>, emit: impl FnMut(F)) {
        constraints::eval_constraints(frame, emit)
    }
    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        _public: &[Fp],
        challenges: [Fp3; 2],
    ) -> Result<Columns<Fp3>> {
        logup::auxiliary(main, self.0, challenges)
    }
}

/// Each 40-byte string starts on its own limb boundary.
pub fn public_words(pk: &[u8; PK_LEN], msg: &[u8; MSG_LEN]) -> [Fp; PUBLIC_INPUTS_LEN] {
    let mut out = [Fp::ZERO; PUBLIC_INPUTS_LEN];
    for (words, input) in out.as_chunks_mut::<7>().0.iter_mut().zip([pk, msg]) {
        for (word, part) in words.iter_mut().zip(input.chunks(6)) {
            let limb = part.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
            *word = Fp::from_canonical_checked(limb).unwrap();
        }
    }
    out
}

pub fn preprocess_lean_sphincs_l0(pad: DomainPad) -> Result<LeanSphincsCache> {
    LeanSphincsCache::new::<LeanSphincsAir>(ROWS, PARAMS, fixed_columns(pad))
}

pub fn prove_lean_sphincs_l0(
    pk: &[u8; PK_LEN],
    msg: &[u8; MSG_LEN],
    sig: &[u8; SIG_LEN],
    pad: DomainPad,
) -> Result<LeanSphincsProof> {
    let main = build_trace(pk, msg, sig, pad)?;
    let cache = preprocess_lean_sphincs_l0(pad)?;
    if cache.key().root != lean_sphincs_l0_key(pad).root {
        return Err(stark_core::Error::Parameters);
    }
    stark_core::prove(&LeanSphincsAir(pad), &cache, &public_words(pk, msg), main)
}

/// The verifier selects a trusted profile independently of the proof.
pub fn verify_lean_sphincs_l0(
    pk: &[u8; PK_LEN],
    msg: &[u8; MSG_LEN],
    pad: DomainPad,
    proof: &LeanSphincsProof,
) -> Result<()> {
    stark_core::verify(
        &LeanSphincsAir(pad),
        &lean_sphincs_l0_key(pad),
        &public_words(pk, msg),
        proof,
    )
}
