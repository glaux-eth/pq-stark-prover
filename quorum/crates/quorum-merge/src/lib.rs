//! Transparent four-way merge of ordered, externally authenticated signer records.
#![forbid(unsafe_code)]

use air::Field;
use core::marker::PhantomData;
use pq_field::{Fp, W};
use pq_hash::{Poseidon2W12, Poseidon2W12Transcript, poseidon2_w12::Digest};
use stark_core::{
    Air, Columns, Error, ExtField, ExtTranscript, Frame, Params, PreprocessedCommit, Result, root,
};

pub mod codegen;
pub mod scaling;
mod summary;
mod tree;
mod wrap;
use summary::{BLOCKS, TAG, WORDS};
pub use summary::{MembershipPath, MergeNode, MergeSummary};
pub use tree::TreePlan;
pub use wrap::{
    HEADER_BYTES, K320_HEADER_BYTES, MergeL2, MergeL2K320, MergeWrapAir, OuterProof, PROGRAM_LABEL,
    STATEMENT_BYTES, WrapKey, decode_node, encode_node, program_id,
};

// The permutation, ALU and verifier compiler are adapted from the MIT
// recursion modules in quorum-air and recursion. Here every layer uses
// the transparent stark-core transcript and the same merge relation.
mod alu;
mod logup;
mod p2w12_chip;
mod program;
mod relation;
mod schedule;
mod witness;
use program::Program;
use schedule::*;

fn fp(v: u64) -> Fp {
    Fp::from_canonical_checked(v).unwrap()
}
pub type MergeProof<E> = stark_core::Proof<Poseidon2W12, E>;

const RESULT_COUNT: usize = 0;
const LINK_ADDR: usize = 2;
const LINK_COUNT: usize = 4;
const LITERAL: usize = 6;
const CONSTANT: usize = 8;
const OPERAND: usize = 9;
const RANGE: usize = 13;
const CONTROL: usize = 14;
const OPCODE: usize = CONTROL + CONTROLS;
const FIXED_WIDTH: usize = OPCODE + 2 * alu::BITS;

// Base and recursive slots share the same column layout. Columns 193..214
// carry six chain words, twelve ID limbs, count, weight and borrow.
// Lower columns retain the repository verifier's layout. 0..130 is a
// permutation with S-box taps, 130..145 the transcript and opening ports,
// 145..169 and 185..193 the arithmetic lanes. The final 64 bits serve
// both canonical query sampling and limb subtraction on disjoint rows.
const CARRY: usize = 193;
const BITS: usize = 214;
const MAIN_WIDTH: usize = BITS + 64;
const AUX_START: usize = MAIN_WIDTH + FIXED_WIDTH;
const NEXT_AUX: usize = 29 + 21;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// Low query count solely for exercising recursive replay.
    Smoke,
    Compact,
    Research,
}
impl Profile {
    fn params(self, base: bool) -> Params {
        let (blowup, queries) = match self {
            Self::Smoke => (8, 4),
            Self::Compact => (16, 80),
            Self::Research => (16, 96),
        };
        Params {
            blowup,
            queries,
            grinding: 0,
            dedup_queries: false,
            arity: 8,
            final_len: if base { 16 } else { 32 },
        }
    }
    fn period(self) -> usize {
        match self {
            Self::Smoke => 4096,
            _ => 32768,
        }
    }
}

/// A trusted key is generated bottom up. There is no witness-selected key.
/// Each level specializes only the child's fixed root, transcript and geometry.
pub struct Merge4Air<E: ExtField> {
    profile: Profile,
    depth: u8,
    child_bits: usize,
    vk: Digest,
    child_root: Digest,
    steps: Vec<Step>,
    fixed: Vec<[Fp; FIXED_WIDTH]>,
    program: Program,
    /// Verifier slots per trace. A merge level has four. The L2 wrap has one.
    slots: usize,
    marker: PhantomData<E>,
}
pub struct Level<E: ExtField> {
    air: Merge4Air<E>,
    cache: PreprocessedCommit<Poseidon2W12>,
}

/// Compile the fixed table of one verifier slot. Merge levels and the L2
/// wrap share this exact construction.
fn fixed_table(
    depth: u8,
    vk: Digest,
    child_root: Digest,
    steps: &[Step],
    program: &Program,
) -> Result<Vec<[Fp; FIXED_WIDTH]>> {
    let period = steps.len();

    if program.lanes.iter().any(|lane| lane.len() >= period) {
        return Err(Error::Parameters);
    }
    // Every nonzero address is local to one slot and has one producer.
    // Linked ports are consumers, so their own address cannot be read.
    let mut owned = vec![false; 4 * period + 1];
    for &id in &program.order {
        if core::mem::replace(&mut owned[id], true) {
            return Err(Error::Parameters);
        }
    }
    for (r, step) in steps.iter().enumerate() {
        for j in 0..2 {
            owned[port(period, r, j)] = step.links[j] == 0;
        }
    }
    let mut counts = vec![0u64; owned.len()];
    for address in program
        .lanes
        .iter()
        .flatten()
        .flat_map(|op| [op.a, op.b])
        .chain(steps.iter().flat_map(|step| step.links))
    {
        if address != 0 && !owned.get(address).copied().unwrap_or(false) {
            return Err(Error::Parameters);
        }
        counts[address] += 1;
    }

    let mut fixed = vec![[Fp::ZERO; FIXED_WIDTH]; period];
    for (r, step) in steps.iter().enumerate() {
        let p = &mut fixed[r];
        let flags = &mut p[CONTROL..OPCODE];
        for (i, v) in flags.iter_mut().enumerate() {
            *v = fp(u64::from(step.has(i)));
        }
        flags[WEIGHT] = step.weight;
        flags[OFFSET] = step.offset;
        p[CONSTANT] = step.constant;
        p[RANGE] = fp(r as u64);
        for j in 0..2 {
            let inst = program.lanes[j].get(r).copied().unwrap_or_default();
            for bit in 0..alu::BITS {
                p[OPCODE + j * alu::BITS + bit] = fp((inst.op as u64 >> bit) & 1);
            }
            p[RESULT_COUNT + j] = fp(counts[2 * r + 1 + j]);
            let link = step.links[j];
            let addr = port(period, r, j);
            p[LINK_ADDR + j] = fp(if link == 0 { addr } else { link } as u64);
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

    // Bind the specialization to the trusted transcript prefix as well
    // as the symbolic child identity. The hash rows have no ALU constant.
    for (row, word) in fixed
        .iter_mut()
        .zip(vk.into_iter().chain(child_root).chain([fp(depth.into())]))
    {
        row[CONSTANT] = word;
    }
    Ok(fixed)
}

fn columns(fixed: &[[Fp; FIXED_WIDTH]]) -> Columns<Fp> {
    (0..FIXED_WIDTH)
        .map(|i| fixed.iter().map(|r| r[i]).collect())
        .collect()
}

impl<E: ExtField> Level<E>
where
    Poseidon2W12Transcript: ExtTranscript<E>,
{
    pub fn base(profile: Profile) -> Result<Self> {
        let (steps, _) = slots(32);
        Self::new(
            profile,
            1,
            0,
            Default::default(),
            Default::default(),
            steps,
            Program::default(),
        )
    }
    pub fn parent(&self) -> Result<Self> {
        if self.air.depth >= 7 {
            return Err(Error::Parameters);
        }
        let key = self.cache.key();
        let vk = key.prefix_ext::<Merge4Air<E>, E>()?.state();
        let (steps, program) = schedule(self.air.profile.period(), key, &self.air)?;
        Self::new(
            self.air.profile,
            self.air.depth + 1,
            (key.n * key.params.blowup).ilog2() as usize,
            vk,
            key.root.unwrap(),
            steps,
            program,
        )
    }
    fn new(
        profile: Profile,
        depth: u8,
        child_bits: usize,
        vk: Digest,
        child_root: Digest,
        steps: Vec<Step>,
        program: Program,
    ) -> Result<Self> {
        let period = steps.len();
        let fixed = fixed_table(depth, vk, child_root, &steps, &program)?;
        let cache = PreprocessedCommit::new_ext::<Merge4Air<E>, E>(
            4 * period,
            profile.params(depth == 1),
            columns(&fixed),
        )?;
        let air = Merge4Air {
            profile,
            depth,
            child_bits,
            vk,
            child_root,
            steps,
            fixed,
            program,
            slots: 4,
            marker: PhantomData,
        };
        Ok(Self { cache, air })
    }

    /// Only depth one accepts signer records without proofs. Above that
    /// level the trace must replay four proofs for the exact child records.
    pub fn prove(
        &self,
        children: [MergeNode; 4],
        proofs: Option<[&MergeProof<E>; 4]>,
    ) -> Result<(MergeNode, MergeProof<E>)> {
        let node = MergeNode::merge(children)?;
        if node.summary.depth != self.air.depth {
            return Err(Error::Witness);
        }
        let trace = self.air.trace(children, proofs)?;
        let proof =
            stark_core::prove_ext::<_, _, E>(&self.air, &self.cache, &node.public()?, trace)?;
        Ok((node, proof))
    }
    /// Supply the independently expected statement and chain. A valid
    /// base record alone implies neither membership nor signature validity.
    pub fn verify(&self, node: &MergeNode, proof: &MergeProof<E>) -> Result<()> {
        if node.summary.depth != self.air.depth || node.summary.scheme_id == 0 || proof.nonce != 0 {
            return Err(Error::Shape);
        }
        stark_core::verify_ext::<_, _, E>(&self.air, &self.cache.key(), &node.public()?, proof)
    }
    pub fn rows(&self) -> usize {
        self.cache.key().n
    }
    pub fn lane_lengths(&self) -> [usize; 2] {
        self.air.program.lanes.each_ref().map(Vec::len)
    }
    pub fn depth(&self) -> u8 {
        self.air.depth
    }
    pub fn profile(&self) -> Profile {
        self.air.profile
    }
}

impl<E: ExtField> Merge4Air<E> {
    /// Permutation chip, verifier schedule, arithmetic lanes and memory bus.
    /// The statement relation is separate so the L2 wrap can replace it.
    /// The trusted transcript prefix and child root are parameters so that
    /// a code generator can keep them symbolic.
    fn evaluate_slot<F: Field>(
        geometry: Geometry<F>,
        f: &Frame<'_, F>,
        vk: &[F; 6],
        child_root: &[F; 6],
        emit: &mut impl FnMut(F),
    ) {
        let c = f.current;
        let fixed = &c[MAIN_WIDTH..AUX_START];
        let ops = alu::decode(fixed);
        p2w12_chip::run(c[..12].try_into().unwrap(), |i, v| {
            emit(c[i] - v);
            c[i]
        });
        let s = &fixed[CONTROL..OPCODE];
        schedule::eval::<E, _>(geometry, vk, child_root, f, s, &mut *emit);
        for (j, flags) in ops.iter().enumerate() {
            alu::eval::<F, E>(c, f.next, j, flags, fixed[LITERAL + j], &mut *emit);
        }
        logup::eval::<E, _>(f, &ops, &mut *emit);
    }
    fn evaluate<F: Field>(&self, f: Frame<'_, F>, public: &[F], mut emit: impl FnMut(F)) {
        Self::evaluate_slot(
            Geometry::new(self),
            &f,
            &self.vk.map(F::lift),
            &self.child_root.map(F::lift),
            &mut emit,
        );
        let s = &f.current[MAIN_WIDTH + CONTROL..MAIN_WIDTH + OPCODE];
        relation::eval(self.depth, &f, s, public, &mut emit);
    }
}
impl<E: ExtField> Air<E> for Merge4Air<E> {
    const DOMAIN: &'static [u8] = b"glaux.quorum.merge4.transparent.v1";
    const MAIN_COLS: usize = MAIN_WIDTH;
    const PREP_COLS: usize = FIXED_WIDTH;
    const AUX_COLS: usize = 5;
    const MAX_DEGREE: usize = 8;
    const PUBLIC_INPUTS_LEN: usize = WORDS;
    const NUM_CONSTRAINTS: usize = 464 + 4 * E::LIMBS;
    const NEXT_COLS: &'static [usize] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 137, 138, 139, 140, 141, 142, 143, 144, 154, 155,
        156, 166, 167, 168, 174, 188, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203,
        204, 205, 206, 207, 208, 209, 210, 211, 212, 213, AUX_START,
    ];
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        let public = core::array::from_fn::<_, WORDS, _>(|i| F::lift(f.public[i]));
        self.evaluate(f, &public, emit);
    }
    fn auxiliary(&self, main: &Columns<Fp>, _: &[Fp], challenges: [E; 2]) -> Result<Columns<E>> {
        logup::auxiliary(self, main, challenges)
    }
}
#[cfg(test)]
mod tests;
