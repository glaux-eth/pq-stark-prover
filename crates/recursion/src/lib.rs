//! Native aggregation of four-signature proofs.
//!
//! Each 8,192-row slot replays one child. The public Horner accumulator and both lookup
//! sums span slots. All other memory addresses are scoped to a single child.
//! Use [preprocess_l1] once per fan-in, [prove_l1] on an ordered batch and
//! [verify_l1] with [public_inputs] derived independently from the same pairs.
//!
//! The fixed commitment binds the memory and range tables, lane literals,
//! permutation constants, schedule flags, weights, offsets and four opcode
//! bits per lane. The ALU and memory bus share the same degree-four decoder.
//!
//! As with the native verifier, the input proof has fixed shape. The circuit
//! admits only first-try OOD and query samples. A transcript requiring a
//! rejection and redraw cannot be represented by this fixed schedule.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use air::{Field, PublicSlot};
use alloc::{vec, vec::Vec};
use pq_field::{Fp, Fp3, W};
use pq_hash::{Poseidon2K384, Poseidon2W12, poseidon2_w12::Digest};
use stark_core::{
    Air, Columns, Error, Frame, Key, Params, PreprocessedCommit, Result, root,
    sig::{SIG_PARAMS, SigAir, SigProof},
};
mod fp3_alu;
mod keys;
mod logup;
mod p2w12_chip;
mod program;
mod schedule;
mod witness;
pub use keys::*;
use program::Program;
use schedule::*;

pub const PERIOD: usize = 8192;
pub const L1_PARAMS: Params = Params {
    blowup: 64,
    queries: 28,
    grinding: 24,
    arity: 8,
    final_len: 64,
    dedup_queries: false,
};
pub type L1Cache = PreprocessedCommit<Poseidon2K384>;
pub type L1Proof = stark_core::Proof<Poseidon2K384>;
pub type L1Key = Key<Poseidon2K384>;
fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}
pub fn sig_key() -> stark_core::sig::SigKey {
    Key {
        n: 4 * air::SLOT,
        period: air::SLOT,
        params: SIG_PARAMS,
        root: Some(SIG_ROOTS[2].map(fp)),
    }
}
pub fn vk_digest_l0() -> Digest {
    sig_key().prefix::<SigAir<4>>().unwrap().state()
}
pub fn public_inputs<const M: usize>(pairs: &[[PublicSlot; 4]; M]) -> Vec<Fp> {
    pairs
        .as_flattened()
        .iter()
        .flat_map(air::public_words)
        .collect()
}

// Offsets in the fixed row, which follows the main trace in the frame.
const MAIN_WIDTH: usize = 177;
const RESULT_COUNT: usize = 0;
const LINK_ADDR: usize = 2;
const LINK_COUNT: usize = 4;
const LITERAL: usize = 6;
const CONSTANT: usize = 8;
const OPERAND: usize = 9;
const RANGE: usize = 13;
const CONTROL: usize = 14;
const OPCODE: usize = CONTROL + CONTROLS;
const FIXED_WIDTH: usize = OPCODE + 2 * fp3_alu::BITS;
const AUX_START: usize = MAIN_WIDTH + FIXED_WIDTH;

pub struct RecAir<const M: usize> {
    vk: Digest,
    steps: Vec<Step>,
    program: Program,
    fixed: Vec<[Fp; FIXED_WIDTH]>,
}
impl<const M: usize> RecAir<M> {
    pub fn new() -> Result<Self> {
        if !matches!(M, 1 | 2 | 4 | 16 | 32) {
            return Err(Error::Parameters);
        }
        let (steps, input) = schedule();
        let program = Program::compile(&input);
        let mut counts = vec![0u64; 4 * PERIOD + 1];
        for lane in &program.lanes {
            for op in lane {
                counts[op.a] += 1;
                counts[op.b] += 1;
            }
        }
        for step in &steps {
            for id in step.links {
                counts[id] += 1;
            }
        }
        let mut fixed = vec![[Fp::ZERO; FIXED_WIDTH]; PERIOD];
        for (r, step) in steps.iter().enumerate() {
            let p = &mut fixed[r];
            let flags = &mut p[CONTROL..OPCODE];
            for (i, v) in flags[..FLAGS].iter_mut().enumerate() {
                *v = fp(step.has(i) as u64);
            }
            flags[WEIGHT] = step.weight;
            flags[OFFSET] = step.offset;
            p[CONSTANT] = step.constant;
            p[RANGE] = fp(r as u64);
            for j in 0..2 {
                let inst = program.lanes[j].get(r).copied().unwrap_or_default();
                for bit in 0..fp3_alu::BITS {
                    p[OPCODE + j * fp3_alu::BITS + bit] = fp((inst.op as u64 >> bit) & 1);
                }
                p[RESULT_COUNT + j] = fp(counts[2 * r + 1 + j]);
                let link = step.links[j];
                let addr = port(r, j);
                p[LINK_ADDR + j] = fp(if link == 0 {
                    addr
                } else {
                    assert_eq!(counts[addr], 0);
                    link
                } as u64);
                p[LINK_COUNT + j] = if link == 0 {
                    fp(counts[addr])
                } else {
                    -Fp::ONE
                };
                p[LITERAL + j] = inst.k;
                p[OPERAND + 2 * j] = fp(inst.a as u64);
                p[OPERAND + 2 * j + 1] = fp(inst.b as u64);
            }
        }
        Ok(Self {
            vk: vk_digest_l0(),
            steps,
            program,
            fixed,
        })
    }
    fn preprocess(&self, p: Params) -> Result<L1Cache> {
        let cols = (0..Self::PREP_COLS)
            .map(|i| self.fixed.iter().map(|r| r[i]).collect())
            .collect();
        L1Cache::new::<Self>(M * PERIOD, p, cols)
    }
}
impl<const M: usize> Air for RecAir<M> {
    const DOMAIN: &'static [u8] = b"glaux.rec.sig4.v2";
    const MAIN_COLS: usize = MAIN_WIDTH;
    const PREP_COLS: usize = FIXED_WIDTH;
    const AUX_COLS: usize = 7;
    #[rustfmt::skip]
    const NEXT_COLS: &'static [usize] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        137, 138, 139, 140, 141, 142, 143, 144,
        154,155,156,166,167,168,174,AUX_START,AUX_START+5,AUX_START+6,
    ];
    const MAX_DEGREE: usize = 8;
    const NUM_CONSTRAINTS: usize = 247;
    const PUBLIC_INPUTS_LEN: usize = 48 * M;
    fn public_eval(&self, public: &[Fp], challenges: [Fp3; 2]) -> Fp3 {
        public
            .iter()
            .fold(Fp3::ZERO, |a, &x| a * challenges[1] + Fp3::from_base(x))
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        let c = f.current;
        let fixed = &c[MAIN_WIDTH..AUX_START];
        let ops = fp3_alu::decode(fixed);
        p2w12_chip::run(c[..12].try_into().unwrap(), |i, v| {
            emit(c[i] - v);
            c[i]
        });
        schedule::eval::<M, _>(&self.vk, &f, &fixed[CONTROL..OPCODE], &mut emit);
        for (j, flags) in ops.iter().enumerate() {
            let b = 145 + j * 12;
            fp3_alu::eval(
                &c[b..b + 12],
                &f.next[20 + 3 * j..23 + 3 * j],
                flags,
                fixed[LITERAL + j],
                &mut emit,
            );
        }
        logup::eval(&f, &ops, &mut emit);
    }
    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        _: &[Fp],
        challenges: [Fp3; 2],
    ) -> Result<Columns<Fp3>> {
        logup::auxiliary(self, main, challenges)
    }
}

pub fn preprocess_l1<const M: usize>() -> Result<L1Cache> {
    RecAir::<M>::new()?.preprocess(L1_PARAMS)
}
/// Bind the verifier to the exact fixed program, even for caller-supplied keys.
fn check_key<const M: usize>(key: &L1Key) -> Result<()> {
    let Some(i) = [1, 2, 4, 16, 32].iter().position(|&n| n == M) else {
        return Err(Error::Parameters);
    };
    if key.n != M * PERIOD
        || key.period != PERIOD
        || key.params != L1_PARAMS
        || key.root.is_none()
        || key.prefix::<RecAir<M>>()?.state() != L1_VK_DIGESTS[i]
    {
        return Err(Error::Parameters);
    }
    Ok(())
}
/// Aggregate children in statement order. The proof carries no public words.
pub fn prove_l1<const M: usize>(
    children: &[SigProof; M],
    pairs: &[[PublicSlot; 4]; M],
    cache: &L1Cache,
) -> Result<L1Proof> {
    check_key::<M>(&cache.key())?;
    let key = sig_key();
    for (child, statement) in children.iter().zip(pairs) {
        stark_core::sig::verify_sig(&key, statement, child)?;
    }
    let air = RecAir::<M>::new()?;
    let main = air.witness(children, pairs)?;
    stark_core::prove(&air, cache, &public_inputs(pairs), main)
}
/// The caller constructs the statement with `public_inputs` from trusted pairs.
pub fn verify_l1<const M: usize>(key: &L1Key, public: &[Fp], proof: &L1Proof) -> Result<()> {
    check_key::<M>(key)?;
    stark_core::verify(&RecAir::<M>::new()?, key, public, proof)
}
#[cfg(test)]
mod tests;

/// Shared with the outer AIR so the budget counts exactly its residuals.
pub const WRAP_CONSTRAINTS: usize = 114;

/// Johnson estimate for the specified stack, including the outer layer.
/// The hash and quantum attack budgets are separate.
pub fn union_bits<const M: usize>() -> f64 {
    use stark_core::security::{ChallengeField::Cubic, SoundnessReport as Report};
    fn report<A: Air>(params: Params, rows: usize) -> Report {
        let terms = A::NUM_CONSTRAINTS.max(stark_core::ood_len::<A>());
        Report::calculate(
            params,
            rows,
            A::MAX_DEGREE,
            Cubic,
            terms,
            A::NUM_CONSTRAINTS,
        )
    }
    let l0 = report::<SigAir<4>>(SIG_PARAMS, 4 * air::SLOT);
    let l1 = report::<RecAir<M>>(L1_PARAMS, M * PERIOD);
    let outer = Params {
        blowup: 512,
        queries: 17,
        grinding: 29,
        dedup_queries: true,
        ..L1_PARAMS
    };
    let l2 = Report::calculate(
        outer,
        32768,
        8,
        Cubic,
        WRAP_CONSTRAINTS.max(120),
        WRAP_CONSTRAINTS,
    );
    Report::union_bound(M, &l0, &l1, &l2)
}
