//! Two-phase STARK over Goldilocks with cubic or quartic extension challenges.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;
use air::Field;
use alloc::{vec, vec::Vec};
use pq_field::{Fp, Fp3, W};
use pq_hash::{GenericMerkleProof, GenericMerkleTree as Tree, StarkHasher, Transcript};
mod algebra;
mod extension;
pub use extension::{ExtField, ExtTranscript};
mod fft;
mod fri;
pub mod merkle_stream;
pub mod multiproof;
pub mod security;
pub mod sig;
#[cfg(feature = "negative-tests")]
pub use algebra::Deep;
pub use algebra::check_identity;
use algebra::*;
pub use fft::{Columns, Fft, Scalar, root};
use fft::{commit, interpolate, position};
pub use pq_hash::StarkHasher as Hash;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub blowup: usize,
    pub queries: usize,
    /// Inner verifiers use a fixed number of independent draws.
    pub dedup_queries: bool,
    pub grinding: u8,
    pub arity: usize,
    /// Exclusive bound on the final degree.
    pub final_len: usize,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Shape,
    Parameters,
    Witness,
    Constraint,
    Merkle,
    Grinding,
    Fri,
}
pub type Result<T> = core::result::Result<T, Error>;

/// Current columns are main, fixed, then auxiliary. Next holds only
/// NEXT_COLS, in the declared order. All constraints vanish on every trace row.
pub struct Frame<'a, F> {
    pub x: F,
    pub current: &'a [F],
    pub next: &'a [F],
    pub public: &'a [Fp],
    pub challenges: [F; 2],
    pub public_eval: F,
}
pub trait Air<E: ExtField = Fp3>: Sync {
    const DOMAIN: &'static [u8];
    const MAIN_COLS: usize;
    const PREP_COLS: usize;
    const AUX_COLS: usize;
    const NEXT_COLS: &'static [usize];
    const NUM_CONSTRAINTS: usize;
    const PUBLIC_INPUTS_LEN: usize;
    const MAX_DEGREE: usize;
    fn eval_constraints<F: Field>(&self, frame: Frame<'_, F>, emit: impl FnMut(F));
    /// Optional byte commitment absorbed between the key prefix and public field elements.
    fn public_inputs_hash(&self) -> Option<[u8; 32]> {
        None
    }
    /// Optional public evaluation at the auxiliary trace challenges.
    fn public_eval(&self, _public: &[Fp], _challenges: [E; 2]) -> E {
        E::ZERO
    }
    fn auxiliary(
        &self,
        _main: &Columns<Fp>,
        _public: &[Fp],
        _challenges: [E; 2],
    ) -> Result<Columns<E>> {
        Ok(Vec::new())
    }
}
const fn width<A: Air<E>, E: ExtField>() -> usize {
    A::MAIN_COLS + A::PREP_COLS + A::AUX_COLS
}
/// Number of extension words in the current, quotient and shifted openings.
pub const fn ood_len<A: Air>() -> usize {
    ood_len_ext::<A, Fp3>()
}
pub const fn ood_len_ext<A: Air<E>, E: ExtField>() -> usize {
    width::<A, E>() + A::MAX_DEGREE - 1 + A::NEXT_COLS.len()
}
impl Params {
    fn check<A: Air<E>, E: ExtField>(self, n: usize) -> Result<()> {
        if !n.is_power_of_two()
            || !matches!(self.blowup, 8 | 16 | 64 | 256 | 512)
                && !(E::FIELD == security::ChallengeField::Quartic && self.blowup == 2048)
            || !matches!(self.arity, 2 | 4 | 8)
            || !self.final_len.is_power_of_two()
            || self.final_len >= n
            || self.grinding > 32
            || n.checked_mul(self.blowup)
                .is_none_or(|m| m > u32::MAX as usize || self.queries == 0 || self.queries > m)
            || A::MAIN_COLS == 0
            || A::NUM_CONSTRAINTS == 0
            || !(2..=self.blowup).contains(&A::MAX_DEGREE)
            || A::NEXT_COLS
                .iter()
                .enumerate()
                .any(|(i, &j)| j >= width::<A, E>() || A::NEXT_COLS[..i].contains(&j))
        {
            return Err(Error::Parameters);
        }
        Ok(())
    }
}
/// Trusted verifier key. The fixed columns may repeat with a power-of-two period.
#[derive(Clone, Copy)]
pub struct Key<H: StarkHasher> {
    pub n: usize,
    pub params: Params,
    pub period: usize,
    pub root: Option<H::Digest>,
}
pub struct PreprocessedCommit<H: StarkHasher> {
    key: Key<H>,
    fixed: Columns<Fp>,
    tree: Option<Tree<H>>,
}
impl<H: StarkHasher> PreprocessedCommit<H> {
    pub fn new<A: Air>(n: usize, params: Params, fixed: Columns<Fp>) -> Result<Self> {
        Self::new_ext::<A, Fp3>(n, params, fixed)
    }
    pub fn new_ext<A: Air<E>, E: ExtField>(
        n: usize,
        params: Params,
        mut fixed: Columns<Fp>,
    ) -> Result<Self> {
        params.check::<A, E>(n)?;
        let period = fixed.first().map_or(n, Vec::len);
        if fixed.len() != A::PREP_COLS || !period.is_power_of_two() || period > n {
            return Err(Error::Shape);
        }
        let tree = if fixed.is_empty() {
            None
        } else {
            interpolate(&mut fixed, period)?;
            Some(commit::<H, _>(
                &fixed,
                period,
                params.blowup,
                W.pow((n / period) as u64),
            ))
        };
        let key = Key {
            n,
            params,
            period,
            root: tree.as_ref().map(Tree::root),
        };
        Ok(Self { key, fixed, tree })
    }
    pub fn key(&self) -> Key<H> {
        self.key
    }
}
#[derive(Clone, Debug)]
pub struct Opening<H: StarkHasher> {
    pub row: Vec<Fp>,
    pub path: GenericMerkleProof<H>,
}
impl<H: StarkHasher> Opening<H> {
    fn check(&self, d: H::Digest, len: usize, i: usize, size: usize) -> Result<()> {
        if self.row.len() != len || !self.path.verify(d, size, i, &self.row) {
            Err(Error::Merkle)
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Debug)]
pub struct Query<H: StarkHasher> {
    pub main: Opening<H>,
    pub fixed: Option<Opening<H>>,
    pub aux: Option<Opening<H>>,
    pub quotient: Opening<H>,
    pub fri: Vec<Opening<H>>,
}
#[derive(Clone, Debug)]
pub struct Proof<H: StarkHasher, E = Fp3> {
    pub main: H::Digest,
    pub aux: Option<H::Digest>,
    pub quotient: H::Digest,
    /// Current, quotient chunks, then masked next values.
    pub ood: Vec<E>,
    pub fri: Vec<H::Digest>,
    pub final_poly: Vec<E>,
    pub nonce: u64,
    pub queries: Vec<Query<H>>,
}
impl<H: StarkHasher, E: ExtField> Proof<H, E> {
    /// Fixed layout with lengths and optional sections determined by the trusted key and AIR.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_header(&mut out);
        for q in &self.queries {
            for o in core::iter::once(&q.main)
                .chain(&q.fixed)
                .chain(&q.aux)
                .chain([&q.quotient])
                .chain(&q.fri)
            {
                out.extend(o.row.iter().flat_map(|x| x.to_be_bytes()));
                for &d in &o.path.siblings {
                    H::encode(d, &mut out);
                }
            }
        }
        out
    }
    fn write_header(&self, out: &mut Vec<u8>) {
        H::encode(self.main, out);
        if let Some(d) = self.aux {
            H::encode(d, out);
        }
        H::encode(self.quotient, out);
        for x in &self.ood {
            x.write(out);
        }
        for &d in &self.fri {
            H::encode(d, out);
        }
        for x in &self.final_poly {
            x.write(out);
        }
        out.extend(self.nonce.to_be_bytes());
    }
}
impl<H: StarkHasher> Key<H> {
    /// Transcript immediately before absorbing the statement.
    pub fn prefix<A: Air>(&self) -> Result<H::Transcript> {
        self.prefix_ext::<A, Fp3>()
    }
    pub fn prefix_ext<A: Air<E>, E: ExtField>(&self) -> Result<H::Transcript> {
        let p = self.params;
        p.check::<A, E>(self.n)?;
        if self.root.is_some() != (A::PREP_COLS > 0)
            || !self.period.is_power_of_two()
            || self.period > self.n
        {
            return Err(Error::Shape);
        }
        let label: &[u8] = match E::FIELD {
            security::ChallengeField::Cubic => b"glaux.stark.v2",
            security::ChallengeField::Quartic => b"glaux.stark.v2.fp4",
            security::ChallengeField::Base | security::ChallengeField::Quadratic => {
                return Err(Error::Parameters);
            }
        };
        let mut t = H::Transcript::init(label);
        t.absorb_bytes(A::DOMAIN);
        for v in [
            self.n,
            self.period,
            p.blowup,
            p.queries,
            p.dedup_queries as usize,
            p.grinding as usize,
            p.arity,
            p.final_len,
            A::MAIN_COLS,
            A::PREP_COLS,
            A::AUX_COLS,
            A::MAX_DEGREE,
            A::NUM_CONSTRAINTS,
            A::PUBLIC_INPUTS_LEN,
            A::NEXT_COLS.len(),
        ]
        .iter()
        .chain(A::NEXT_COLS)
        {
            t.absorb_bytes(&(*v as u64).to_be_bytes());
        }
        if let Some(r) = self.root {
            t.absorb_digest(r);
        }
        Ok(t)
    }
    fn start<A: Air<E>, E: ExtField>(
        &self,
        air: &A,
        public: &[Fp],
        main: H::Digest,
    ) -> Result<(H::Transcript, [E; 2])>
    where
        H::Transcript: ExtTranscript<E>,
    {
        if public.len() != A::PUBLIC_INPUTS_LEN {
            return Err(Error::Shape);
        }
        let mut t = self.prefix_ext::<A, E>()?;
        if let Some(public_inputs_hash) = air.public_inputs_hash() {
            t.absorb_bytes(&public_inputs_hash);
        }
        t.absorb_fp_slice(public);
        t.absorb_digest(main);
        let challenges = if A::AUX_COLS > 0 {
            [E::squeeze(&mut t), E::squeeze(&mut t)]
        } else {
            [E::ZERO; 2]
        };
        Ok((t, challenges))
    }
    fn draws(&self, t: &mut H::Transcript, nonce: u64) -> Result<Vec<usize>> {
        if !t.valid_nonce(nonce, self.params.grinding) {
            return Err(Error::Grinding);
        }
        t.absorb_bytes(&nonce.to_be_bytes());
        let mut ids = Vec::new();
        let bits = (self.n * self.params.blowup).ilog2() as u8;
        while ids.len() < self.params.queries {
            let i = t.squeeze_bits(bits) as usize;
            if !self.params.dedup_queries || !ids.contains(&i) {
                ids.push(i);
            }
        }
        Ok(ids)
    }
}
fn ood_point<E: ExtField, T: ExtTranscript<E>>(t: &mut T, quotient: T::Digest) -> E {
    t.absorb_digest(quotient);
    loop {
        let z = E::squeeze(t);
        if z.valid_ood() {
            return z;
        }
    }
}

pub fn prove<A: Air, H: StarkHasher>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    main: Columns<Fp>,
) -> Result<Proof<H>> {
    prove_ext::<A, H, Fp3>(air, cache, public, main)
}

pub fn prove_ext<A: Air<E>, H: StarkHasher, E: ExtField>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    main: Columns<Fp>,
) -> Result<Proof<H, E>>
where
    H::Transcript: ExtTranscript<E>,
{
    prove_inner::<A, H, E, true>(air, cache, public, main)
}

/// Negative-test harness. Commit even an invalid trace, truncate its quotient
/// to the advertised width, then run the ordinary DEEP and FRI prover.
#[cfg(feature = "negative-tests")]
pub fn commit_invalid_trace<A: Air, H: StarkHasher>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    main: Columns<Fp>,
) -> Result<Proof<H>> {
    prove_inner::<A, H, Fp3, false>(air, cache, public, main)
}

fn prove_inner<A: Air<E>, H: StarkHasher, E: ExtField, const CHECK: bool>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    mut main: Columns<Fp>,
) -> Result<Proof<H, E>>
where
    H::Transcript: ExtTranscript<E>,
{
    let key = cache.key;
    let n = key.n;
    let p = key.params;
    let b = p.blowup;
    p.check::<A, E>(n)?;
    if main.len() != A::MAIN_COLS
        || cache.fixed.len() != A::PREP_COLS
        || public.len() != A::PUBLIC_INPUTS_LEN
    {
        return Err(Error::Shape);
    }
    // Keep original witness columns only when the second phase needs them.
    let original = (A::AUX_COLS > 0).then(|| main.clone());
    interpolate(&mut main, n)?;
    let tree = commit::<H, _>(&main, n, b, W);
    let (mut t, challenges) = key.start::<A, E>(air, public, tree.root())?;
    let mut aux = if let Some(cols) = original {
        air.auxiliary(&cols, public, challenges)?
    } else {
        vec![]
    };
    if aux.len() != A::AUX_COLS {
        return Err(Error::Shape);
    }
    let aux_tree = if aux.is_empty() {
        None
    } else {
        interpolate(&mut aux, n)?;
        Some(commit::<H, _>(&aux, n, b, W))
    };
    let aux_root = aux_tree.as_ref().map(Tree::root);
    let composition = Composition::new(air, public, challenges, &mut t, aux_root)?;
    let empty = vec![];
    let mut trace = Polys {
        main: &main,
        fixed: &cache.fixed,
        aux: &aux,
        q: &empty,
    };
    let chunks = composition.quotient::<CHECK>(&trace)?;
    trace.q = &chunks;
    let quotient = commit::<H, _>(&chunks, n, b, W);
    let z = ood_point::<E, _>(&mut t, quotient.root());
    let ood = trace.ood::<A>(z);
    if CHECK {
        composition.check(n, z, &ood)?;
    }
    let deep = Deep::new::<A>(&mut t, n, z, &ood);
    let (layers, final_poly) = fri::commit::<H, E>(&mut t, deep.codeword::<A>(&trace, b), p)?;
    let nonce = t.grind(p.grinding);
    let ids = key.draws(&mut t, nonce)?;
    let queries = ids
        .into_iter()
        .map(|i| Query {
            main: fft::open(&tree, &main, i, b, W),
            fixed: cache.tree.as_ref().map(|tr| {
                fft::open(
                    tr,
                    &cache.fixed,
                    i % (key.period * b),
                    b,
                    W.pow((n / key.period) as u64),
                )
            }),
            aux: aux_tree.as_ref().map(|tr| fft::open(tr, &aux, i, b, W)),
            quotient: fft::open(&quotient, &chunks, i, b, W),
            fri: layers.iter().map(|layer| layer.open(i)).collect(),
        })
        .collect();
    Ok(Proof {
        main: tree.root(),
        aux: aux_root,
        quotient: quotient.root(),
        ood,
        fri: layers.iter().map(fri::Layer::root).collect(),
        final_poly,
        nonce,
        queries,
    })
}

pub fn verify<A: Air, H: StarkHasher>(
    air: &A,
    key: &Key<H>,
    public: &[Fp],
    proof: &Proof<H>,
) -> Result<()> {
    verify_ext::<A, H, Fp3>(air, key, public, proof)
}

pub fn verify_ext<A: Air<E>, H: StarkHasher, E: ExtField>(
    air: &A,
    key: &Key<H>,
    public: &[Fp],
    proof: &Proof<H, E>,
) -> Result<()>
where
    H::Transcript: ExtTranscript<E>,
{
    let n = key.n;
    let p = key.params;
    let b = p.blowup;
    let (mut t, challenges) = key.start::<A, E>(air, public, proof.main)?;
    let composition = Composition::new(air, public, challenges, &mut t, proof.aux)?;
    let z = ood_point::<E, _>(&mut t, proof.quotient);
    composition.check(n, z, &proof.ood)?;
    let deep = Deep::new::<A>(&mut t, n, z, &proof.ood);
    let rounds = fri::rounds(n, p);
    if proof.fri.len() != rounds.len()
        || proof.final_poly.len() != p.final_len
        || proof.queries.len() != p.queries
    {
        return Err(Error::Shape);
    }
    let steps: Vec<_> = rounds
        .into_iter()
        .zip(&proof.fri)
        .map(|(r, &d)| {
            t.absorb_digest(d);
            (r, E::squeeze(&mut t))
        })
        .collect();
    t.absorb_ext_slice(&proof.final_poly);
    for (i, q) in key
        .draws(&mut t, proof.nonce)?
        .into_iter()
        .zip(&proof.queries)
    {
        let index = position(i, n, b);
        q.main.check(proof.main, A::MAIN_COLS, index, n * b)?;
        let mut row: Vec<_> = q.main.row.iter().copied().map(E::lift).collect();
        match (key.root, &q.fixed) {
            (Some(d), Some(o)) => {
                let size = key.period * b;
                o.check(d, A::PREP_COLS, position(i % size, key.period, b), size)?;
                row.extend(o.row.iter().copied().map(E::lift));
            }
            (None, None) => {}
            _ => return Err(Error::Shape),
        }
        let mut extend = |d, o: &Opening<H>, width| -> Result<()> {
            o.check(d, E::LIMBS * width, index, n * b)?;
            row.extend(o.row.chunks_exact(E::LIMBS).map(E::from_row));
            Ok(())
        };
        match (proof.aux, &q.aux) {
            (Some(d), Some(o)) => extend(d, o, A::AUX_COLS)?,
            (None, None) => {}
            _ => return Err(Error::Shape),
        }
        extend(proof.quotient, &q.quotient, A::MAX_DEGREE - 1)?;
        let x = W * root(n * b).pow(i as u64);
        fri::verify(proof, &steps, q, i, deep.value::<A>(x, &row))?;
    }
    Ok(())
}
#[cfg(test)]
mod tests;
