//! Outer K384 proof of the openings and FRI folds of a quorum L1b proof.
use crate::{
    QuorumL1bAir,
    fold::Statement,
    l1b::{
        Capacity, L1_PARAMS, L1B_AUX, L1B_AUX_START, L1B_FIXED, L1B_MAIN, L1B_OOD, L1B_PERIOD,
        L1Proof, check_l1b_key, l1b_key, verify_l1b,
    },
};
use air::Field;
use pq_field::{Fp, Fp3, W};
use pq_hash::{K384, Transcript};
use stark_core::{Air, Columns, Error, Fft, Frame, Key, Params, PreprocessedCommit, Result, root};

#[cfg(feature = "fixture-proving")]
mod fixture;
mod p2w12_4row;
mod schedule;
mod witness;
#[cfg(feature = "fixture-proving")]
pub use fixture::prove_wrap_with_nonce;
use schedule::{L1Derived, RESIDUALS, T, Table, evaluate, ext};

pub const ROWS: usize = 32_768;
pub const L2_PARAMS: Params = Params {
    blowup: 512,
    queries: 17,
    grinding: 29,
    arity: 8,
    final_len: 64,
    dedup_queries: true,
};
pub const CONTEXT: usize = FINAL_START + 3 * L1_PARAMS.final_len;
pub const CONTEXT_BYTES: usize = 8 * (CONTEXT + 1);
const OOD_START: usize = 42;
const FINAL_START: usize = OOD_START + 3 * L1B_OOD;
const CURRENT_OPENINGS: usize = L1B_MAIN + L1B_FIXED + L1B_AUX + 7;
const WIDTH: usize = 69;
const NEXT: &[usize] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
    50, 51, 52, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68,
];

fn fp(v: u64) -> Fp {
    Fp::from_canonical_checked(v).unwrap()
}

fn cubic_words(words: &[Fp]) -> Vec<Fp3> {
    words.as_chunks::<3>().0.iter().copied().map(Fp3).collect()
}

fn context(proof: &L1Proof) -> [Fp; CONTEXT] {
    let mut p = [Fp::ZERO; CONTEXT];
    p[..6].copy_from_slice(&proof.main);
    p[6..12].copy_from_slice(&proof.aux.unwrap());
    p[12..18].copy_from_slice(&proof.quotient);
    p[18..18 + 6 * proof.fri.len()].copy_from_slice(proof.fri.as_flattened());
    for (dst, x) in p[OOD_START..]
        .as_chunks_mut::<3>()
        .0
        .iter_mut()
        .zip(proof.ood.iter().chain(&proof.final_poly))
    {
        *dst = x.0;
    }
    p
}

/// The replayed L1b transcript and the separate inputs for its OOD identity.
pub struct L1Transcript<'a, const M: usize> {
    context: &'a [Fp; CONTEXT],
    statement: [Fp; 18],
    ood: Vec<Fp3>,
    public: [Fp; 12],
    challenges: [Fp3; 2],
    alpha: Fp3,
    derived: L1Derived,
}

impl<'a, const M: usize> L1Transcript<'a, M> {
    pub fn replay(p: &'a [Fp; CONTEXT], nonce: u64, statement: &Statement) -> Result<Self> {
        let capacity = Capacity::from_m(M)?;
        let key = l1b_key::<M>()?;
        check_l1b_key::<M>(&key)?;
        if M == 4 && p[36..42] != [Fp::ZERO; 6] {
            return Err(Error::Shape);
        }
        let mut t = key.prefix::<QuorumL1bAir<M>>()?;
        let statement = statement.checked_words()?;
        let digest = |i: usize| p[i..i + 6].try_into().unwrap();
        t.absorb_fp_slice(&statement);
        t.absorb_digest(digest(0));
        let challenges = [t.squeeze_fp3(), t.squeeze_fp3()];
        t.absorb_digest(digest(6));
        let alpha = t.squeeze_fp3();
        t.absorb_digest(digest(12));
        let z = loop {
            let z = t.squeeze_fp3();
            if z.0[2] != Fp::ZERO {
                break z;
            }
        };
        let ood = cubic_words(&p[OOD_START..FINAL_START]);
        t.absorb_fp3_slice(&ood);
        let rho = t.squeeze_fp3();
        let linear = t.squeeze_fp3();
        let mut beta = [Fp3::ZERO; 4];
        let rounds = if M == 4 { 3 } else { 4 };
        for (j, b) in beta[..rounds].iter_mut().enumerate() {
            t.absorb_digest(digest(18 + 6 * j));
            *b = t.squeeze_fp3();
        }
        t.absorb_fp3_slice(&cubic_words(&p[FINAL_START..]));
        if !t.valid_nonce(nonce, L1_PARAMS.grinding) {
            return Err(Error::Grinding);
        }
        t.absorb_bytes(&nonce.to_be_bytes());
        let state = t.state();
        let words: &[[u8; 4]; 12] = state.as_chunks::<4>().0.try_into().unwrap();
        let public = words.map(|word| Fp::from(u32::from_be_bytes(word)));
        let draws = core::array::from_fn(|_| t.squeeze_bits(capacity.query_bits()));
        Ok(Self {
            context: p,
            statement,
            ood,
            public,
            challenges,
            alpha,
            derived: L1Derived {
                z,
                rho,
                linear,
                beta,
                draws,
            },
        })
    }

    pub fn public(&self) -> &[Fp; 12] {
        &self.public
    }

    pub fn check_identity(&self) -> Result<()> {
        stark_core::check_identity(
            &QuorumL1bAir::<M>::new()?,
            M * L1B_PERIOD,
            &self.statement,
            self.challenges,
            self.alpha,
            self.derived.z,
            &self.ood,
        )
    }

    /// The outer AIR covers the openings and folds only. A verifier must
    /// also call [Self::check_identity].
    pub fn outer_air(&self, statement_hash: [u8; 32]) -> Result<QuorumWrapAir<M>> {
        Ok(QuorumWrapAir {
            statement_hash,
            table: Table::new::<M>(self.context, &self.derived)?,
        })
    }
}

pub struct QuorumWrapAir<const M: usize> {
    statement_hash: [u8; 32],
    table: Table,
}

impl<const M: usize> Air for QuorumWrapAir<M> {
    const DOMAIN: &'static [u8] = b"glaux.quorum.wrap.l2.v2";
    const MAIN_COLS: usize = WIDTH;
    const PREP_COLS: usize = 0;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = NEXT;
    const NUM_CONSTRAINTS: usize = RESIDUALS;
    const MAX_DEGREE: usize = 8;
    const PUBLIC_INPUTS_LEN: usize = 12;

    fn public_inputs_hash(&self) -> Option<[u8; 32]> {
        Some(self.statement_hash)
    }

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        let (phase, q, s) = self.table.eval(f.x);
        evaluate(&f, phase, &q, &s, &self.table.constants.map(F::lift), emit);
    }
}

pub fn l2_key() -> Key<K384> {
    Key {
        n: ROWS,
        params: L2_PARAMS,
        period: ROWS,
        root: None,
    }
}

/// Prove the outer wrap and encode the inner context followed by the outer multiproof.
pub fn prove_wrap<const M: usize>(
    statement: &Statement,
    statement_hash: [u8; 32],
    l1b: &L1Proof,
) -> Result<Vec<u8>> {
    prove_wrap_using::<M>(statement, statement_hash, l1b, |air, public, main| {
        let cache = PreprocessedCommit::<K384>::new::<QuorumWrapAir<M>>(ROWS, L2_PARAMS, vec![])?;
        stark_core::prove(air, &cache, public, main)
    })
}

fn prove_wrap_using<const M: usize>(
    statement: &Statement,
    statement_hash: [u8; 32],
    l1b: &L1Proof,
    prove: impl FnOnce(&QuorumWrapAir<M>, &[Fp], Columns<Fp>) -> Result<stark_core::Proof<K384>>,
) -> Result<Vec<u8>> {
    verify_l1b::<M>(&l1b_key::<M>()?, statement, l1b)?;
    let context = context(l1b);
    let transcript = L1Transcript::<M>::replay(&context, l1b.nonce, statement)?;
    let mut air = transcript.outer_air(statement_hash)?;
    let main = air.table.witness(l1b)?;
    check_rows(&air.table, &main, transcript.public())?;
    air.table.cache();
    let proof = prove(&air, transcript.public(), main)?;
    let mut bytes: Vec<_> = context.iter().flat_map(|x| x.to_be_bytes()).collect();
    bytes.extend(l1b.nonce.to_be_bytes());
    bytes.extend(proof.to_multiproof_bytes(&air, &l2_key(), transcript.public())?);
    Ok(bytes)
}

fn check_rows(table: &Table, main: &Columns<Fp>, public: &[Fp]) -> Result<()> {
    for i in 0..ROWS {
        let current: [Fp; WIDTH] = core::array::from_fn(|j| main[j][i]);
        let next: [Fp; NEXT.len()] = core::array::from_fn(|j| main[NEXT[j]][(i + 1) % ROWS]);
        let mut phase = [Fp::ZERO; 4];
        phase[i % 4] = Fp::ONE;
        let mut count = 0;
        let mut valid = true;
        evaluate(
            &Frame {
                x: Fp::ZERO,
                current: &current,
                next: &next,
                public,
                public_eval: Fp::ZERO,
                challenges: [Fp::ZERO; 2],
            },
            phase,
            &table.q[i / 4 % 256],
            &table.s[i / 4],
            &table.constants,
            |v| {
                valid &= v == Fp::ZERO;
                count += 1;
            },
        );
        if !valid || count != RESIDUALS {
            return Err(Error::Constraint);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geometry<const M: usize>(slots: usize, depth: usize) {
        let layout = schedule::layout::<M>();
        assert_eq!(
            layout[..4],
            [(185, depth), (59, 19), (21, depth), (21, depth)]
        );
        let table = Table::new::<M>(&[Fp::ZERO; CONTEXT], &L1Derived::default()).unwrap();
        assert_eq!(table.slots, slots);
        assert_eq!(stark_core::ood_len::<QuorumL1bAir<M>>(), L1B_OOD);
        assert_eq!(stark_core::ood_len::<QuorumWrapAir<M>>(), 120);
        assert_ne!(QuorumWrapAir::<M>::DOMAIN, wrap::WrapSlhAir::<M>::DOMAIN);
        assert_ne!(QuorumWrapAir::<M>::DOMAIN, wrap::WrapAir::<M>::DOMAIN);
        // The outer key matches both baseline wraps in every other absorbed
        // parameter, so the domain alone separates the transcript prefixes.
        let prefix = l2_key().prefix::<QuorumWrapAir<M>>().unwrap().state();
        let baseline = wrap::l2_key().prefix::<wrap::WrapAir<M>>().unwrap();
        assert_ne!(prefix, wrap::SLH_L2_PREFIX);
        assert_ne!(prefix, baseline.state());
    }

    #[test]
    fn outer_geometry() {
        assert_eq!(L2_PARAMS, wrap::L2_PARAMS);
        assert_eq!(QuorumWrapAir::<4>::NUM_CONSTRAINTS, 114);
        assert_eq!(CURRENT_OPENINGS, 258);
        assert_eq!(FINAL_START - OOD_START, L1B_OOD * 3);
        assert_eq!(CONTEXT - FINAL_START, L1_PARAMS.final_len * 3);
        assert_eq!(CONTEXT_BYTES, 8 * (CONTEXT + 1));
        geometry::<4>(199, 21);
        geometry::<16>(227, 23);
        geometry::<32>(235, 24);
    }
}
