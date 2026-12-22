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
use quorum_zk::stark::{Key, PreprocessedCommit};
use stark_core::{Air, Columns, Error, Fft, Frame, Params, Result, root};

mod p2w12_4row;
mod schedule;
mod witness;
pub use schedule::L1bSchedule;
use schedule::{L1Derived, RESIDUALS, T, Table, evaluate, ext};

pub const ROWS: usize = 32_768;
pub const L2_PARAMS: Params = Params {
    blowup: 512,
    queries: 17,
    grinding: 29,
    arity: 8,
    final_len: 65,
    dedup_queries: true,
};
pub const CONTEXT: usize = FINAL_START + 3 * L1_PARAMS.final_len;
pub const CONTEXT_BYTES: usize = 8 * (CONTEXT + 1);
const OOD_START: usize = 42;
const FINAL_START: usize = OOD_START + 3 * L1B_OOD;
const CURRENT_OPENINGS: usize = L1B_MAIN + L1B_FIXED + L1B_AUX + 8;
const WIDTH: usize = 70;
const NEXT: &[usize] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
    50, 51, 52, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69,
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
        let z = t.squeeze_fp3();
        if z.0[2] == Fp::ZERO {
            return Err(Error::Shape);
        }
        let ood = cubic_words(&p[OOD_START..FINAL_START]);
        t.absorb_fp3_slice(&ood);
        let rho = t.squeeze_fp3();
        let linear = t.squeeze_fp3();
        let eta = t.squeeze_fp3();
        quorum_zk::Eta::new(eta).map_err(|_| Error::Shape)?;
        let mut beta = [Fp3::ZERO; 4];
        let rounds = quorum_zk::Layer::L1b(capacity.zk_capacity()).folds().len();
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
                eta,
                beta,
                draws,
            },
        })
    }

    pub fn public(&self) -> &[Fp; 12] {
        &self.public
    }

    pub fn check_identity(&self) -> Result<()> {
        quorum_zk::stark::check_identity(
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

impl<const M: usize> QuorumWrapAir<M> {
    /// Symbolic entry point shared with Solidity code generation.
    pub fn eval_bound<F: Field>(f: &Frame<'_, F>, binding: &[F; 119], emit: impl FnMut(F)) {
        evaluate(
            f,
            binding[..4].try_into().unwrap(),
            &binding[4..83],
            &binding[83..89],
            &binding[89..],
            emit,
        );
    }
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
        let mut binding = [F::lift(Fp::ZERO); 119];
        binding[..4].copy_from_slice(&phase);
        binding[4..83].copy_from_slice(&q);
        binding[83..89].copy_from_slice(&s);
        binding[89..].copy_from_slice(&self.table.constants.map(F::lift));
        Self::eval_bound(&f, &binding, emit);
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
    verify_l1b::<M>(&l1b_key::<M>()?, statement, l1b)?;
    let context = context(l1b);
    let transcript = L1Transcript::<M>::replay(&context, l1b.nonce, statement)?;
    let mut air = transcript.outer_air(statement_hash)?;
    let main = air.table.witness(l1b)?;
    check_rows(&air.table, &main, transcript.public())?;
    air.table.cache();
    let cache = PreprocessedCommit::<K384>::new::<QuorumWrapAir<M>>(ROWS, L2_PARAMS, vec![])?;
    let proof = quorum_zk::prove_blinded(&air, &cache, transcript.public(), main)?;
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
        let capacity = Capacity::from_m(M).unwrap();
        let layout = L1bSchedule::FP3_V051.layout(capacity);
        assert_eq!(
            layout[..4],
            [(185, depth), (59, 19), (21, depth), (27, depth)]
        );
        let table = Table::new::<M>(&[Fp::ZERO; CONTEXT], &L1Derived::default()).unwrap();
        assert_eq!(table.slots, slots);
        assert_eq!(table.slots, L1bSchedule::FP3_V051.slots(capacity));
        let budget = quorum_zk::Budget::l2(capacity.zk_capacity());
        assert_eq!(budget.remaining(0), Ok(table.q.len() - table.slots));
        assert_eq!(quorum_zk::stark::ood_len::<QuorumL1bAir<M>>(), L1B_OOD);
        assert_eq!(quorum_zk::stark::ood_len::<QuorumWrapAir<M>>(), 123);
        assert_ne!(QuorumWrapAir::<M>::DOMAIN, wrap::WrapSlhAir::<M>::DOMAIN);
        assert_ne!(QuorumWrapAir::<M>::DOMAIN, wrap::WrapAir::<M>::DOMAIN);
        // Blinded keys bind the masking profile as well as the AIR domain.
        let prefix = l2_key().prefix::<QuorumWrapAir<M>>().unwrap().state();
        let baseline = wrap::l2_key().prefix::<wrap::WrapAir<M>>().unwrap();
        assert_ne!(prefix, wrap::SLH_L2_PREFIX);
        assert_ne!(prefix, baseline.state());
    }

    #[test]
    fn outer_geometry() {
        assert_eq!(L2_PARAMS.final_len, 65);
        assert_eq!(QuorumWrapAir::<4>::NUM_CONSTRAINTS, 116);
        assert_eq!(CURRENT_OPENINGS, 259);
        assert_eq!(FINAL_START - OOD_START, L1B_OOD * 3);
        assert_eq!(CONTEXT - FINAL_START, L1_PARAMS.final_len * 3);
        assert_eq!(CONTEXT_BYTES, 8 * (CONTEXT + 1));
        geometry::<4>(206, 21);
        geometry::<16>(235, 23);
        geometry::<32>(243, 24);
    }

    /// Reproduce the Solidity binding and quotient fixtures without an EVM.
    #[test]
    #[ignore = "prints Solidity test vectors"]
    fn export_wrap_vectors() {
        fn vector<const M: usize>() {
            let triple = |a, b, c| Fp3([fp(a), fp(b), fp(c)]);
            let p = core::array::from_fn(|i| {
                if M == 4 && (36..42).contains(&i) {
                    Fp::ZERO
                } else {
                    fp(i as u64 + 1)
                }
            });
            let mask = (1u32 << Capacity::from_m(M).unwrap().query_bits()) - 1;
            let d = L1Derived {
                z: triple(3, 5, 7),
                rho: triple(11, 13, 17),
                linear: triple(19, 23, 29),
                eta: triple(71, 73, 79),
                beta: core::array::from_fn(|i| {
                    let i = i as u64;
                    if i == 3 && M == 4 {
                        Fp3::ZERO
                    } else {
                        triple(31 + i, 37 + i, 41 + i)
                    }
                }),
                draws: core::array::from_fn(|i| ((i as u32 + 1) * 1_234_567) & mask),
            };
            let table = Table::new::<M>(&p, &d).unwrap();
            let x = triple(43, 47, 53);
            let (phase, q, s) = table.eval(x);
            let mut binding = [Fp3::ZERO; 119];
            binding[..4].copy_from_slice(&phase);
            binding[4..83].copy_from_slice(&q);
            binding[83..89].copy_from_slice(&s);
            binding[89..].copy_from_slice(&table.constants.map(Fp3::lift));
            let mut bytes = Vec::new();
            for v in binding {
                let mut buf = [0u8; 32];
                for (field, shift) in v.0.into_iter().zip([170, 85, 0]) {
                    for j in 0..64 {
                        buf[31 - (shift + j) / 8] |=
                            (((field.as_u64() >> j) & 1) as u8) << ((shift + j) % 8)
                    }
                }
                bytes.extend(buf);
            }
            let ood: Vec<_> = (0..123)
                .map(|i| triple(3 * i + 1, 3 * i + 2, 3 * i + 3))
                .collect();
            let frame = Frame {
                x,
                current: &ood[..70],
                next: &ood[78..],
                public: &[],
                public_eval: Fp3::ZERO,
                challenges: [Fp3::ZERO; 2],
            };
            let mut sum = Fp3::ZERO;
            let mut power = Fp3::ONE;
            QuorumWrapAir::<M> {
                statement_hash: [0; 32],
                table,
            }
            .eval_constraints(frame, |v| {
                sum += power * v;
                power *= triple(59, 61, 67)
            });
            let xn = (0..15).fold(x, |v, _| v * v);
            let quotient = sum * (xn - Fp3::ONE).inv().unwrap();
            print!("M={M} 0x");
            for b in pq_hash::keccak256(&bytes) {
                print!("{b:02x}")
            }
            print!(" 0x");
            for f in quotient.0 {
                print!("{:016x}", f.as_u64())
            }
            println!();
        }
        vector::<4>();
        vector::<16>();
        vector::<32>();
    }

    #[test]
    #[ignore = "prints Solidity transcript vector"]
    fn export_transcript_vector() {
        use crate::encoding::{Mode, Policy};
        let mut p = [Fp::ZERO; CONTEXT];
        p[42 + 3 * 251] = Fp::ONE;
        let statement = Statement {
            roster_root: [0; 48],
            action_digest: [0; 32],
            policy_word: Policy::new(Mode::Weighted, 16, 1, 1).unwrap().to_bytes(),
        };
        let mut t = l1b_key::<4>().unwrap().prefix::<QuorumL1bAir<4>>().unwrap();
        t.absorb_fp_slice(&statement.words());
        for i in [2, 1, 1] {
            t.absorb_digest([Fp::ZERO; 6]);
            for _ in 0..i {
                t.squeeze_fp3();
            }
        }
        t.absorb_fp3_slice(&cubic_words(&p[OOD_START..FINAL_START]));
        for _ in 0..3 {
            t.squeeze_fp3();
        }
        for _ in 0..3 {
            t.absorb_digest([Fp::ZERO; 6]);
            t.squeeze_fp3();
        }
        t.absorb_fp3_slice(&cubic_words(&p[FINAL_START..]));
        let nonce = t.grind(L1_PARAMS.grinding);
        let replay = L1Transcript::<4>::replay(&p, nonce, &statement).unwrap();
        let d = replay.derived;
        println!("nonce {nonce} draws {} {}", d.draws[0], d.draws[27]);
        for v in [
            replay.challenges[0],
            replay.challenges[1],
            replay.alpha,
            d.z,
            d.rho,
            d.eta,
            d.beta[2],
        ] {
            print!("0x");
            for f in v.0 {
                print!("{:016x}", f.as_u64())
            }
            println!();
        }
    }
}
