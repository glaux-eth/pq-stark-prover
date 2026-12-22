//! Eight ordered statement commitments. Only the two roots are public.
//! The fixed postorder traversal uses four stack slots. Each node occupies
//! 24 Keccak rows, with its one or two Poseidon permutations in rows 0..=1.
use crate::{DomainPad, SCHEME_ID_LEAN_SPHINCS, p2w12_chip};
use air::Field;
use alloc::{vec, vec::Vec};
use keccak_air::{
    KeccakPermInput, columns as k,
    constraints::{RoundCheck, eval_round},
};
use lean_sphincs_core::keccak::ROUNDS;
use pq_field::Fp;
use pq_hash::{Poseidon2W12, poseidon2_w12::Digest};
use stark_core::{Air, Columns, Error, Frame, PreprocessedCommit, Proof, Result};

pub const N: usize = 8;
const DEPTH: usize = N.ilog2() as usize + 1;
const NODES: usize = 2 * N - 1;
const ACTIVE: usize = NODES * ROUNDS;
const ROWS: usize = ACTIVE.next_power_of_two();
const SLH: u8 = 1;

#[derive(Clone, Copy, Debug)]
pub struct Leaf {
    pub scheme_id: u8,
    pub pk_hash: [u8; 32],
    pub msg_hash: [u8; 32],
}

impl Leaf {
    pub fn encode(&self) -> [u8; 65] {
        let mut bytes = [0; 65];
        bytes[0] = self.scheme_id;
        bytes[1..33].copy_from_slice(&self.pk_hash);
        bytes[33..].copy_from_slice(&self.msg_hash);
        bytes
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Roots {
    pub k: [u8; 32],
    pub p: Digest,
}

impl Roots {
    pub fn poseidon_bytes(&self) -> [u8; 48] {
        let mut bytes = [0; 48];
        for (out, x) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.p) {
            out.copy_from_slice(&x.to_be_bytes());
        }
        bytes
    }

    fn words(&self) -> [Fp; 14] {
        let mut words = [Fp::ZERO; 14];
        for (out, limb) in words.iter_mut().zip(self.k.as_chunks::<4>().0) {
            *out = Fp::from(u32::from_le_bytes(*limb));
        }
        words[8..].copy_from_slice(&self.p);
        words
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Cost {
    pub keccak: usize,
    pub poseidon: usize,
    pub padded_rows: usize,
}

pub fn cost(n: usize) -> Result<Cost> {
    if n < 2 || !n.is_power_of_two() {
        return Err(Error::Shape);
    }
    let keccak = n + (n - 1);
    let padded_rows = keccak
        .checked_mul(ROUNDS)
        .and_then(usize::checked_next_power_of_two)
        .ok_or(Error::Shape)?;
    Ok(Cost {
        keccak,
        poseidon: 2 * n + (n - 1),
        padded_rows,
    })
}

// A leaf pushes one slot. Every completed pair replaces its left slot.
fn schedule() -> impl Iterator<Item = (usize, bool)> {
    (1..=N).flat_map(|i| {
        let top = (i - 1).count_ones() as usize;
        (0..=i.trailing_zeros() as usize).map(move |merges| (top - merges, merges == 0))
    })
}

// Main columns: Keccak, Poseidon (12 inputs + 118 taps), stack of (K,P).
const P2: usize = k::MAIN_COLS;
const STACK: usize = P2 + 130;
const WIDTH: usize = STACK + 14 * DEPTH;
const NEXT: [usize; k::BITS + 12 + 14 * DEPTH] = {
    let mut cols = [0; k::BITS + 12 + 14 * DEPTH];
    let mut i = 0;
    while i < cols.len() {
        cols[i] = if i < k::BITS {
            i
        } else if i < k::BITS + 12 {
            P2 + i - k::BITS
        } else {
            STACK + i - k::BITS - 12
        };
        i += 1;
    }
    cols
};

// Fixed columns: Keccak selectors and round constants, then stack operations.
const LEAF: usize = k::IO;
const READ: usize = LEAF + 1;
const WRITE_K: usize = READ + DEPTH - 1;
const WRITE_P: usize = WRITE_K + DEPTH;
const FINISH: usize = WRITE_P + DEPTH;

fn fixed_columns() -> Columns<Fp> {
    // Drop the standalone AIR's public IO columns. No witness enters the key.
    let dummy = KeccakPermInput {
        block: [0; 136],
        is_chained: false,
        output: [0; 25],
    };
    let mut fixed = keccak_air::fixed_columns(&vec![dummy; NODES]);
    fixed.truncate(k::IO);
    fixed.resize(FINISH + 1, vec![Fp::ZERO; ROWS]);
    for (i, (slot, leaf)) in schedule().enumerate() {
        let r = i * ROUNDS;
        fixed[if leaf { LEAF } else { READ + slot }][r] = Fp::ONE;
        fixed[WRITE_K + slot][r + ROUNDS - 1] = Fp::ONE;
        fixed[WRITE_P + slot][r + usize::from(leaf)] = Fp::ONE;
    }
    fixed[FINISH][ACTIVE] = Fp::ONE;
    fixed
}

fn preprocess() -> Result<PreprocessedCommit<Poseidon2W12>> {
    PreprocessedCommit::new::<BridgeAir>(ROWS, keccak_air::PARAMS, fixed_columns())
}

fn pack_le<F: Field>(bits: &[F]) -> F {
    bits.iter().rev().fold(F::default(), |x, &bit| x + x + bit)
}

// The same 520 boolean wires feed both hashes. Fixed length makes the
// final two-byte word unambiguous. No limb exceeds 56 bits.
fn leaf_words<F: Field>(bits: &[F]) -> [F; 10] {
    let mut words = [F::default(); 10];
    for (word, chunk) in words.iter_mut().zip(bits[..520].chunks(56)) {
        for byte in chunk.as_chunks::<8>().0 {
            *word = *word * F::lift(Fp::from(256)) + pack_le(byte);
        }
    }
    words
}

pub struct BridgeAir;
impl Air for BridgeAir {
    const DOMAIN: &'static [u8] = b"glaux.bridge.k_p.8.v1";
    const MAIN_COLS: usize = WIDTH;
    const PREP_COLS: usize = FINISH + 1;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = &NEXT;
    const PUBLIC_INPUTS_LEN: usize = 14;
    const MAX_DEGREE: usize = 8;
    const NUM_CONSTRAINTS: usize = k::NUM_CONSTRAINTS - k::LIMBS
        + 1 + 16 * (DEPTH - 1) + 34 // scheme, child digests, suffix and capacity
        + 118 + 24 + 12 * (DEPTH - 1) // permutation taps and inputs
        + 14 * DEPTH + 14; // stack and roots

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        let (main, fixed) = f.current.split_at(WIDTH);
        let one = F::lift(Fp::ONE);
        let first = fixed[k::IS_ROUND_0];
        let leaf = fixed[LEAF];
        let parent = first - leaf;
        let carry = fixed[k::ACTIVE] - fixed[k::IS_ROUND_23];
        let mut digest = [F::default(); 8];
        eval_round(main, fixed, f.next, carry, |check| match check {
            RoundCheck::Local(v) => emit(v),
            RoundCheck::Limb {
                limb,
                absorbed,
                output,
            } => {
                emit(carry * absorbed);
                if limb < 8 {
                    digest[limb] = output;
                }
            }
        });

        let scheme = pack_le(&main[..8]);
        emit(leaf * (scheme - one) * (scheme - one - one));
        let stack = &main[STACK..];
        let input = &main[P2..P2 + 12];
        for slot in 0..DEPTH - 1 {
            let read = fixed[READ + slot];
            for side in 0..2 {
                let child = &stack[(slot + side) * 14..];
                for (j, &limb) in child[..8].iter().enumerate() {
                    let bit = side * 256 + j * 32;
                    emit(read * (pack_le(&main[bit..bit + 32]) - limb));
                }
                for j in 0..6 {
                    emit(read * (input[side * 6 + j] - child[8 + j]));
                }
            }
        }
        // Leaf byte 64 is data. Parent byte 64 is the suffix. All remaining
        // bits, including the 512 capacity bits, have fixed values.
        emit(leaf * (pack_le(&main[520..544]) - one) + parent * (pack_le(&main[512..544]) - one));
        for i in 17..k::LIMBS {
            let expected = if i == 33 {
                F::lift(Fp::from(1 << 31))
            } else {
                F::default()
            };
            emit(first * (pack_le(&main[i * 32..i * 32 + 32]) - expected));
        }

        let enabled = fixed[WRITE_P..FINISH].iter().fold(leaf, |x, &w| x + w);
        let output = p2w12_chip::run(input.try_into().unwrap(), |i, value| {
            let wire = main[P2 + i];
            emit(enabled * (wire - value));
            wire
        });
        let words = leaf_words(main);
        for i in 0..12 {
            let a = match i {
                0..6 => words[i],
                6 => one,
                _ => F::default(),
            };
            let b = match i {
                0..4 => words[i + 6],
                4 => one,
                _ => F::default(),
            };
            emit(leaf * (input[i] - a));
            emit(leaf * (f.next[k::BITS + i] - output[i] - b));
        }

        let finish = fixed[FINISH];
        for (i, &v) in stack.iter().enumerate() {
            let slot = i / 14;
            let (write, value) = match i % 14 {
                j @ 0..8 => (fixed[WRITE_K + slot], digest[j]),
                j => (fixed[WRITE_P + slot], output[j - 8] + parent * input[j - 8]),
            };
            emit(f.next[k::BITS + 12 + i] - (one - finish - write) * v - write * value);
        }
        for (&v, &expected) in stack.iter().zip(f.public) {
            emit(finish * (v - F::lift(expected)));
        }
    }
}

fn permutation(cols: &mut Columns<Fp>, r: usize, input: [Fp; 12]) -> [Fp; 12] {
    for (col, value) in cols.iter_mut().zip(input) {
        col[r] = value;
    }
    p2w12_chip::run(input, |i, value| {
        cols[i][r] = value;
        value
    })
}

fn write_stack(extra: &mut Columns<Fp>, r: usize, stack: &[Roots; DEPTH]) {
    for (cols, node) in extra[STACK - P2..]
        .as_chunks_mut::<14>()
        .0
        .iter_mut()
        .zip(stack)
    {
        for (col, value) in cols.iter_mut().zip(node.words()) {
            col[r] = value;
        }
    }
}

fn witness(leaves: &[Leaf; N]) -> Result<(Roots, Columns<Fp>)> {
    let mut extra = vec![vec![Fp::ZERO; ROWS]; WIDTH - P2];
    let mut stack = [Roots::default(); DEPTH];
    let mut perms = Vec::with_capacity(NODES);
    let mut leaves = leaves.iter();
    for (i, (slot, leaf)) in schedule().enumerate() {
        let start = i * ROUNDS;
        let mut input = [Fp::ZERO; 12];
        let (bytes, output) = if leaf {
            let item = leaves.next().unwrap();
            if !matches!(item.scheme_id, SLH | SCHEME_ID_LEAN_SPHINCS) {
                return Err(Error::Witness);
            }
            let bytes = item.encode();
            input[6] = Fp::ONE;
            for (j, chunk) in bytes.chunks(7).enumerate() {
                if j == 6 {
                    input = permutation(&mut extra, start, input);
                }
                let word = chunk.iter().fold(0u64, |x, &b| (x << 8) | u64::from(b));
                input[j % 6] += Fp::from_canonical_checked(word).unwrap();
            }
            input[4] += Fp::ONE;
            (bytes.to_vec(), permutation(&mut extra, start + 1, input))
        } else {
            let (left, right) = (stack[slot], stack[slot + 1]);
            input[..6].copy_from_slice(&left.p);
            input[6..].copy_from_slice(&right.p);
            let mut out = permutation(&mut extra, start, input);
            for j in 0..6 {
                out[j] += left.p[j];
            }
            ([left.k, right.k].concat(), out)
        };
        let perm = keccak_air::sponge_permutations(&bytes, DomainPad::Keccak256)
            .pop()
            .unwrap();
        for r in 0..ROUNDS {
            write_stack(&mut extra, start + r, &stack);
            if r == usize::from(leaf) {
                stack[slot].p.copy_from_slice(&output[..6]);
            }
        }
        stack[slot].k = lean_sphincs_core::keccak::digest(&perm.output);
        perms.push(perm);
    }
    write_stack(&mut extra, ACTIVE, &stack);
    let mut main = keccak_air::build_keccak_trace(&perms);
    main.extend(extra);
    Ok((stack[0], main))
}

pub type BridgeProof = Proof<Poseidon2W12>;

pub fn prove(leaves: &[Leaf; N]) -> Result<(Roots, BridgeProof)> {
    let (roots, main) = witness(leaves)?;
    let proof = stark_core::prove(&BridgeAir, &preprocess()?, &roots.words(), main)?;
    Ok((roots, proof))
}

pub fn verify(roots: &Roots, proof: &BridgeProof) -> Result<()> {
    stark_core::verify(&BridgeAir, &preprocess()?.key(), &roots.words(), proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_budget() {
        let cols = fixed_columns();
        let ones = |col: &Vec<Fp>| col.iter().filter(|&&v| v == Fp::ONE).count();
        let budget = cost(N).unwrap();
        assert_eq!(ones(&cols[k::IS_ROUND_0]), budget.keccak);
        assert_eq!(ones(&cols[k::ACTIVE]), budget.keccak * ROUNDS);
        assert_eq!(
            ones(&cols[LEAF]) + cols[WRITE_P..FINISH].iter().map(ones).sum::<usize>(),
            budget.poseidon
        );
        assert_eq!(cols[FINISH][ACTIVE], Fp::ONE);
        assert_eq!(ROWS, budget.padded_rows);
    }

    #[test]
    fn inconsistent_witness_fails_before_verification() {
        let mut leaves = core::array::from_fn(|i| Leaf {
            scheme_id: 1 + (i % 2) as u8,
            pk_hash: [i as u8; 32],
            msg_hash: [!i as u8; 32],
        });
        let (mut roots, mut trace) = witness(&leaves).unwrap();
        leaves.swap(1, 6);
        let (other, mut changed) = witness(&leaves).unwrap();
        // Both trees are internally consistent, including their stack writes
        // and claimed roots. Only the shared leaf relation can reject them.
        roots.k = other.k;
        trace[..P2].swap_with_slice(&mut changed[..P2]);
        for slot in 0..DEPTH {
            let at = STACK + slot * 14;
            trace[at..at + 8].swap_with_slice(&mut changed[at..at + 8]);
        }
        let result = stark_core::prove(&BridgeAir, &preprocess().unwrap(), &roots.words(), trace);
        assert!(matches!(result, Err(Error::Constraint)));
    }
}
