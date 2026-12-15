//! Outer K384 proof of one Poseidon2 recursion proof.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use air::{Field, PublicSlot};
use alloc::{vec, vec::Vec};
use pq_field::{Fp, Fp3, W};
use pq_hash::{K384, Transcript};
use recursion::{L1_PARAMS, L1_VK_DIGESTS, L1Key, L1Proof, PERIOD, RecAir};
use stark_core::{
    Air, Columns, Error, Fft, Frame, Key, Params, PreprocessedCommit, Proof, Result, root,
};
mod keys;
mod p2w12_4row;
pub mod schedule;
mod slh;
mod slh_keys;
mod witness;
use schedule::*;
pub use slh::*;
pub use slh_keys::*;
pub const ROWS: usize = 32768;
pub const L2_PARAMS: Params = Params {
    blowup: 512,
    queries: 17,
    grinding: 29,
    arity: 8,
    final_len: 64,
    dedup_queries: true,
};
/// State 0..12, intermediate wires 12..36, feed-forward 36..42,
/// activation and index 42..44, three cubic accumulators 44..53 and
/// the current path bit at 53. Columns 54..69 carry the remaining
/// index, point, final evaluation, three lane bits, two cubic temporaries
/// and the inverse of the group base point.
pub const WIDTH: usize = 69;
pub const CONTEXT: usize = 1062;
pub const CONTEXT_BYTES: usize = CONTEXT * 8 + 8;
pub const NEXT: &[usize] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
    50, 51, 52, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68,
];
fn fp(v: u64) -> Fp {
    Fp::from_canonical_checked(v).unwrap()
}
/// Keep the key, transcript domain, OOD identity and shifted columns paired.
trait Inner<const M: usize>: Air + Sized {
    const ROOTS: [[u64; 6]; 3];
    const PREFIXES: [[u8; 48]; 5];
    fn air() -> Result<Self>;
}
impl<const M: usize> Inner<M> for RecAir<M> {
    const ROOTS: [[u64; 6]; 3] = keys::ROOTS;
    const PREFIXES: [[u8; 48]; 5] = L1_VK_DIGESTS;
    fn air() -> Result<Self> {
        Self::new()
    }
}
pub fn l1_key<const M: usize>() -> Result<L1Key> {
    inner_key::<M, RecAir<M>>()
}
fn inner_key<const M: usize, A: Inner<M>>() -> Result<L1Key> {
    let i = [4, 16, 32]
        .iter()
        .position(|&n| n == M)
        .ok_or(Error::Parameters)?;
    let key = L1Key {
        n: M * PERIOD,
        params: L1_PARAMS,
        period: PERIOD,
        root: Some(A::ROOTS[i].map(fp)),
    };
    if key.prefix::<A>()?.state() != A::PREFIXES[i + 2] {
        return Err(Error::Parameters);
    }
    Ok(key)
}
pub fn l2_key() -> Key<K384> {
    Key {
        n: ROWS,
        params: L2_PARAMS,
        period: ROWS,
        root: None,
    }
}
fn context(proof: &L1Proof) -> Vec<Fp> {
    let mut p = vec![Fp::ZERO; CONTEXT];
    p[..6].copy_from_slice(&proof.main);
    p[6..12].copy_from_slice(&proof.aux.unwrap());
    p[12..18].copy_from_slice(&proof.quotient);
    p[18..18 + 6 * proof.fri.len()].copy_from_slice(proof.fri.as_flattened());
    for (dst, x) in p[42..]
        .as_chunks_mut::<3>()
        .0
        .iter_mut()
        .zip(proof.ood.iter().chain(&proof.final_poly))
    {
        dst.copy_from_slice(&x.0);
    }
    p
}
/// Replay the L1 verifier through the nonce. Bind the full state to L2
/// before drawing the independent L1 queries.
fn derive<const M: usize, A: Inner<M>>(
    p: &[Fp],
    nonce: u64,
    statement: &[Fp],
) -> Result<([Fp; 12], L1Derived)> {
    let mut t = inner_key::<M, A>()?.prefix::<A>()?;
    if p.len() != CONTEXT || (M == 4 && p[36..42].iter().any(|&v| v != Fp::ZERO)) {
        return Err(Error::Shape);
    }
    let digest = |i: usize| p[i..i + 6].try_into().unwrap();
    t.absorb_fp_slice(statement);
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
    let cubic = |xs: &[Fp]| {
        xs.as_chunks::<3>()
            .0
            .iter()
            .copied()
            .map(Fp3)
            .collect::<Vec<_>>()
    };
    let ood = cubic(&p[42..870]);
    t.absorb_fp3_slice(&ood);
    let rho = t.squeeze_fp3();
    let linear = t.squeeze_fp3();
    let mut beta = [Fp3::ZERO; 4];
    for (j, b) in beta.iter_mut().take(if M == 4 { 3 } else { 4 }).enumerate() {
        t.absorb_digest(digest(18 + 6 * j));
        *b = t.squeeze_fp3();
    }
    t.absorb_fp3_slice(&cubic(&p[870..]));
    if !t.valid_nonce(nonce, L1_PARAMS.grinding) {
        return Err(Error::Grinding);
    }
    t.absorb_bytes(&nonce.to_be_bytes());
    let bytes = t.state();
    let state = core::array::from_fn(|i| {
        Fp::from(u32::from_be_bytes(
            bytes[4 * i..4 * i + 4].try_into().unwrap(),
        ))
    });
    let draws =
        core::array::from_fn(|_| t.squeeze_bits((M * PERIOD * L1_PARAMS.blowup).ilog2() as u8));
    stark_core::check_identity(
        &A::air()?,
        M * PERIOD,
        statement,
        challenges,
        alpha,
        z,
        &ood,
    )?;
    Ok((
        state,
        L1Derived {
            rho,
            z,
            linear,
            beta,
            draws,
        },
    ))
}
pub struct WrapAir<const M: usize> {
    public_inputs_hash: [u8; 32],
    table: Table,
}
impl<const M: usize> Air for WrapAir<M> {
    const DOMAIN: &'static [u8] = b"glaux.wrap.rec.v2";
    const MAIN_COLS: usize = WIDTH;
    const PREP_COLS: usize = 0;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = NEXT;
    const NUM_CONSTRAINTS: usize = RESIDUALS;
    const MAX_DEGREE: usize = 8;
    const PUBLIC_INPUTS_LEN: usize = 12;
    fn public_inputs_hash(&self) -> Option<[u8; 32]> {
        Some(self.public_inputs_hash)
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        let (sel, q, s) = self.table.eval(f.x);
        evaluate(&f, sel, &q, &s, &self.table.constants.map(F::lift), emit);
    }
}
/// Return the L1 context and nonce followed by the deduplicated K384 proof.
/// Supply all pairs including repeat-last padding and the Keccak-256 hash of the 352-byte header.
pub fn prove_wrap<const M: usize>(
    pairs: &[[PublicSlot; 4]; M],
    public_inputs_hash: [u8; 32],
    l1: &L1Proof,
) -> Result<Vec<u8>> {
    prove_for::<M, RecAir<M>, WrapAir<M>>(&recursion::public_inputs(pairs), l1, |table| WrapAir {
        public_inputs_hash,
        table,
    })
}

fn prove_for<const M: usize, A: Inner<M>, B: Air>(
    statement: &[Fp],
    l1: &L1Proof,
    outer: impl FnOnce(Table) -> B,
) -> Result<Vec<u8>> {
    stark_core::verify(&A::air()?, &inner_key::<M, A>()?, statement, l1)?;
    let ctx = context(l1);
    let (p, d) = derive::<M, A>(&ctx, l1.nonce, statement)?;
    let mut table = Table::for_inner::<M, A>(&ctx, &d)?;
    let main = table.witness(l1)?;
    check_rows(&table, &main, &p)?;
    table.cache();
    let air = outer(table);
    let cache = PreprocessedCommit::<K384>::new::<B>(ROWS, L2_PARAMS, vec![])?;
    let proof = stark_core::prove(&air, &cache, &p, main)?;
    let mut bytes: Vec<_> = ctx.iter().flat_map(|x| x.to_be_bytes()).collect();
    bytes.extend(l1.nonce.to_be_bytes());
    bytes.extend(proof.to_multiproof_bytes(&air, &cache.key(), &p)?);
    Ok(bytes)
}
/// Reconstruct both verification keys and the public schedule from
/// independently obtained pairs and the expected header hash. Check both OOD identities.
pub fn verify_wrap<const M: usize>(
    pairs: &[[PublicSlot; 4]; M],
    public_inputs_hash: [u8; 32],
    bytes: &[u8],
) -> Result<()> {
    verify_for::<M, RecAir<M>, WrapAir<M>>(&recursion::public_inputs(pairs), bytes, |table| {
        WrapAir {
            public_inputs_hash,
            table,
        }
    })
}
fn verify_for<const M: usize, A: Inner<M>, B: Air>(
    statement: &[Fp],
    bytes: &[u8],
    outer: impl FnOnce(Table) -> B,
) -> Result<()> {
    let (prefix, wire) = bytes.split_at_checked(CONTEXT * 8).ok_or(Error::Shape)?;
    let (nonce, wire) = wire.split_at_checked(8).ok_or(Error::Shape)?;
    let ctx = prefix
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&v| Fp::from_be_bytes_checked(v).ok_or(Error::Shape))
        .collect::<Result<Vec<_>>>()?;
    let (p, d) = derive::<M, A>(
        &ctx,
        u64::from_be_bytes(nonce.try_into().unwrap()),
        statement,
    )?;
    let air = outer(Table::for_inner::<M, A>(&ctx, &d)?);
    let proof = Proof::from_multiproof_bytes(&air, &l2_key(), &p, wire)?;
    stark_core::verify(&air, &l2_key(), &p, &proof)
}
/// Check every row before investing in the full-size commitment and grind.
fn check_rows(table: &Table, main: &Columns<Fp>, p: &[Fp]) -> Result<()> {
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
                public: p,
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
mod tests;
