//! Pure SLH-DSA-SHA2-128s signature proof with a 32-byte message.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod columns;
pub mod constraints;
pub mod logup;
pub mod schedule;
mod serial;
pub mod table;
pub mod witness;
use pq_field::{Fp, Fp3};
use pq_hash::Poseidon2W12;
use stark_core::{Air, Columns, Frame, Result};
pub use witness::build_slh_trace;

pub const SCHEME_ID_SLH_SHA2_128S: u8 = 1;
pub const SCHEME_ID: u8 = SCHEME_ID_SLH_SHA2_128S;
pub const SLH_SLOTS: usize = 4096;
pub const SHA_ROUNDS: usize = 64;
pub const SLH_L0_ROWS: usize = SLH_SLOTS * SHA_ROUNDS;
pub const SLH_L0_PERIOD: usize = SLH_L0_ROWS;
pub const SLH_L0_PARAMS: stark_core::Params = stark_core::Params {
    blowup: 16,
    queries: 48,
    dedup_queries: false,
    grinding: 24,
    arity: 8,
    final_len: 128,
};
/// Base-field row lengths and authentication depths in query order.
pub const OPENINGS_SLH_L0: [(usize, usize); 8] = [
    (216, 22),
    (66, 22),
    (36, 22),
    (21, 22),
    (24, 19),
    (24, 16),
    (24, 13),
    (12, 11),
];

pub struct SlhAir;
pub type SlhProof = stark_core::Proof<Poseidon2W12>;
pub type SlhCache = stark_core::PreprocessedCommit<Poseidon2W12>;
pub type SlhKey = stark_core::Key<Poseidon2W12>;

fn fp(n: usize) -> Fp {
    Fp::from_canonical_checked(n as u64).unwrap()
}
/// Five big-endian 48-bit limbs and a final 16-bit limb per input.
/// The caller supplies the 32-byte operation digest before Pure framing.
pub fn slh_public_words(pk: &[u8; 32], msg: &[u8; 32]) -> [Fp; 12] {
    let mut out = [Fp::ZERO; 12];
    for (dest, bytes) in out.chunks_mut(6).zip([pk, msg]) {
        for (v, b) in dest.iter_mut().zip(bytes.chunks(6)) {
            let limb = b.iter().fold(0u64, |x, &y| (x << 8) + u64::from(y));
            *v = Fp::from_canonical_checked(limb).unwrap();
        }
    }
    out
}
pub fn preprocess_slh_l0() -> Result<SlhCache> {
    SlhCache::new::<SlhAir>(SLH_L0_ROWS, SLH_L0_PARAMS, schedule::fixed())
}
impl Air for SlhAir {
    const DOMAIN: &'static [u8] = b"glaux.slh.sha2_128s.v1";
    const MAIN_COLS: usize = columns::MAIN_COLS;
    const PREP_COLS: usize = columns::PREP_COLS;
    const AUX_COLS: usize = columns::AUX_COLS;
    const NEXT_COLS: &'static [usize] = columns::NEXT_COLS;
    const NUM_CONSTRAINTS: usize = columns::NUM_CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = 12;
    const MAX_DEGREE: usize = 8;
    fn eval_constraints<F: air::Field>(&self, frame: Frame<'_, F>, emit: impl FnMut(F)) {
        constraints::eval_constraints(frame, emit)
    }
    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        public: &[Fp],
        challenges: [Fp3; 2],
    ) -> Result<Columns<Fp3>> {
        logup::auxiliary(main, public, challenges)
    }
}
/// Commitment to the fixed program over the full LDE.
pub const SLH_PREP_ROOT: [u64; 6] = [
    1872393846455488676,
    16740368047754226238,
    4775828302501929913,
    7661916893213629435,
    8889110081712445134,
    9721353373314983416,
];
/// Transcript state for the recursive verifier before absorbing the statement.
pub const VK_DIGEST_SLH_L0: [Fp; 6] = [
    Fp::from_canonical_checked(14591395825210000918).unwrap(),
    Fp::from_canonical_checked(12417484220165436396).unwrap(),
    Fp::from_canonical_checked(13506732904839720189).unwrap(),
    Fp::from_canonical_checked(390500327618930095).unwrap(),
    Fp::from_canonical_checked(4600398611369460010).unwrap(),
    Fp::from_canonical_checked(1120391057258773330).unwrap(),
];
pub fn slh_l0_key() -> SlhKey {
    SlhKey {
        n: SLH_L0_ROWS,
        period: SLH_L0_PERIOD,
        params: SLH_L0_PARAMS,
        root: Some(SLH_PREP_ROOT.map(|x| Fp::from_canonical_checked(x).unwrap())),
    }
}
pub fn vk_digest_slh_l0() -> pq_hash::poseidon2_w12::Digest {
    slh_l0_key().prefix::<SlhAir>().unwrap().state()
}
fn validate(key: &SlhKey) -> Result<()> {
    if key.n != SLH_L0_ROWS
        || key.period != SLH_L0_PERIOD
        || key.params != SLH_L0_PARAMS
        || key.root != slh_l0_key().root
    {
        return Err(stark_core::Error::Parameters);
    }
    Ok(())
}
pub fn prove_slh_l0(
    cache: &SlhCache,
    pk: &[u8; 32],
    msg: &[u8; 32],
    sig: &slh_dsa::Signature,
) -> Result<SlhProof> {
    validate(&cache.key())?;
    stark_core::prove(
        &SlhAir,
        cache,
        &slh_public_words(pk, msg),
        build_slh_trace(pk, msg, sig)?,
    )
}
pub fn verify_slh_l0(key: &SlhKey, pk: &[u8; 32], msg: &[u8; 32], proof: &SlhProof) -> Result<()> {
    validate(key)?;
    stark_core::verify(&SlhAir, key, &slh_public_words(pk, msg), proof)
}
