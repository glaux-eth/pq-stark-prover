//! Blinded adaptation of stark-core. Keep the trace domain and degree bound separate.
use crate::{
    CHUNKS, Capacity, Layer, LeafDomain, LeafHasher, LeafKey, Ood, ProofRng, Tree as Oracle,
};
use air::Field;
use pq_field::{Fp, Fp3, W};
use pq_hash::{GenericMerkleProof, GenericMerkleTree as Tree, StarkHasher, Transcript};
use stark_core::{Air, Columns, Error, Fft, Frame, Params, Result, root};
#[path = "algebra.rs"]
mod algebra;
#[path = "coset.rs"]
mod fft;
#[path = "fold.rs"]
mod fri;
#[path = "multiproof.rs"]
mod multiproof;
pub use algebra::check_identity;
use algebra::*;
use fft::{commit, interpolate, position};
fn invalid(_: crate::Error) -> Error {
    Error::Constraint
}
fn profile(n: usize, p: Params) -> Result<Layer> {
    let layer = match (n, p.blowup) {
        (262144, 16) => Layer::L0,
        (65536, 64) => Layer::L1a,
        (32768, 64) => Layer::L1b(Capacity::C16),
        (131072, 64) => Layer::L1b(Capacity::C64),
        (262144, 64) => Layer::L1b(Capacity::C128),
        (32768, 512) => Layer::L2,
        _ => return Err(Error::Parameters),
    };
    let d = layer.degree();
    if p.final_len != d.final_len(layer.folds()).map_err(invalid)?
        || p.arity != 8
        || p.queries != d.queries()
        || p.dedup_queries != (layer == Layer::L2)
        || p.grinding != if layer == Layer::L2 { 29 } else { 24 }
    {
        return Err(Error::Parameters);
    }
    Ok(layer)
}
const fn width<A: Air>() -> usize {
    A::MAIN_COLS + A::PREP_COLS + A::AUX_COLS
}
/// Number of extension words in the current, quotient and shifted openings.
pub const fn ood_len<A: Air>() -> usize {
    width::<A>() + CHUNKS + A::NEXT_COLS.len()
}

fn check<A: Air, H: LeafHasher>(n: usize, p: Params) -> Result<Layer> {
    let l = profile(n, p)?;
    let (fixed, next) = match l {
        Layer::L0 => (66, 99),
        Layer::L1a => (62, 38),
        Layer::L1b(_) => (59, 38),
        Layer::L2 => (0, 45),
    };
    if A::PREP_COLS != fixed
        || A::NEXT_COLS.len() != next
        || !H::supports(l)
        || A::MAX_DEGREE != 8
        || A::MAIN_COLS != LeafDomain::new(l, Oracle::Main).map_err(invalid)?.width()
        || A::AUX_COLS * 3 != LeafDomain::new(l, Oracle::Auxiliary).map_or(0, |v| v.width())
        || A::NEXT_COLS.iter().any(|&i| i >= width::<A>())
    {
        return Err(Error::Parameters);
    }
    Ok(l)
}
/// Trusted verifier key. The fixed columns may repeat with a power-of-two period.
#[derive(Clone, Copy)]
pub struct Key<H: LeafHasher> {
    pub n: usize,
    pub params: Params,
    pub period: usize,
    pub root: Option<H::Digest>,
}
pub struct PreprocessedCommit<H: LeafHasher> {
    key: Key<H>,
    fixed: Columns<Fp>,
    tree: Option<Tree<H>>,
}
impl<H: LeafHasher> PreprocessedCommit<H> {
    pub fn new<A: Air>(n: usize, params: Params, mut fixed: Columns<Fp>) -> Result<Self> {
        check::<A, H>(n, params)?;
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
                None,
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
pub struct Opening<H: LeafHasher> {
    pub salt: Option<[u8; 32]>,
    pub row: Vec<Fp>,
    pub path: GenericMerkleProof<H>,
}
impl<H: LeafHasher> Opening<H> {
    fn authenticate(
        &self,
        l: Layer,
        tree: Oracle,
        d: H::Digest,
        i: usize,
        size: usize,
    ) -> Result<()> {
        LeafDomain::new(l, tree)
            .map_err(invalid)?
            .verify(
                d,
                size,
                i as u32,
                self.salt.ok_or(Error::Shape)?,
                &self.row,
                &self.path,
            )
            .map_err(|_| Error::Merkle)
    }
    fn check(&self, d: H::Digest, len: usize, i: usize, size: usize) -> Result<()> {
        if self.salt.is_some() || self.row.len() != len || !self.path.verify(d, size, i, &self.row)
        {
            Err(Error::Merkle)
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Debug)]
pub struct Query<H: LeafHasher> {
    pub main: Opening<H>,
    pub fixed: Option<Opening<H>>,
    pub aux: Option<Opening<H>>,
    pub quotient: Opening<H>,
    pub fri: Vec<Opening<H>>,
}
#[derive(Clone, Debug)]
pub struct Proof<H: LeafHasher> {
    pub main: H::Digest,
    pub aux: Option<H::Digest>,
    pub quotient: H::Digest,
    /// Current, quotient chunks, then masked next values.
    pub ood: Vec<Fp3>,
    pub fri: Vec<H::Digest>,
    pub final_poly: Vec<Fp3>,
    pub nonce: u64,
    pub queries: Vec<Query<H>>,
}
impl<H: LeafHasher> Proof<H> {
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
                if let Some(s) = o.salt {
                    out.extend(s);
                }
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
        out.extend(self.ood.iter().flat_map(|x| x.to_be_192()));
        for &d in &self.fri {
            H::encode(d, out);
        }
        out.extend(self.final_poly.iter().flat_map(|x| x.to_be_192()));
        out.extend(self.nonce.to_be_bytes());
    }
}
impl<H: LeafHasher> Key<H> {
    /// Transcript immediately before absorbing the statement.
    pub fn prefix<A: Air>(&self) -> Result<H::Transcript> {
        let p = self.params;
        let layer = check::<A, H>(self.n, p)?;
        if self.root.is_some() != (A::PREP_COLS > 0)
            || !self.period.is_power_of_two()
            || self.period > self.n
        {
            return Err(Error::Shape);
        }
        let mut t = H::Transcript::init(b"glaux.quorum.stark.zk.v1");
        t.absorb_bytes(A::DOMAIN);
        for v in [
            layer.tag() as usize,
            layer.degree().r(),
            CHUNKS,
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
    fn start<A: Air>(
        &self,
        air: &A,
        public: &[Fp],
        main: H::Digest,
    ) -> Result<(H::Transcript, [Fp3; 2])> {
        if public.len() != A::PUBLIC_INPUTS_LEN {
            return Err(Error::Shape);
        }
        let mut t = self.prefix::<A>()?;
        if let Some(public_inputs_hash) = air.public_inputs_hash() {
            t.absorb_bytes(&public_inputs_hash);
        }
        t.absorb_fp_slice(public);
        t.absorb_digest(main);
        let challenges = if A::AUX_COLS > 0 {
            [t.squeeze_fp3(), t.squeeze_fp3()]
        } else {
            [Fp3::ZERO; 2]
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

pub type BlindedProof<H> = Proof<H>;
pub fn prove_blinded<A: Air, H: LeafHasher>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    main: Columns<Fp>,
) -> Result<BlindedProof<H>> {
    prove_slot(air, cache, public, main, 0)
}
pub fn prove_slot<A: Air, H: LeafHasher>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    mut main: Columns<Fp>,
    slot: u32,
) -> Result<BlindedProof<H>> {
    let key = cache.key;
    let n = key.n;
    let p = key.params;
    let b = p.blowup;
    let layer = check::<A, H>(n, p)?;
    let d = layer.degree();
    let mut rng = ProofRng::new(layer, slot).map_err(|_| Error::Witness)?;
    if main.len() != A::MAIN_COLS
        || cache.fixed.len() != A::PREP_COLS
        || public.len() != A::PUBLIC_INPUTS_LEN
    {
        return Err(Error::Shape);
    }
    // Keep original witness columns only when the second phase needs them.
    let original = (A::AUX_COLS > 0).then(|| main.clone());
    interpolate(&mut main, n)?;
    for (i, col) in main.iter_mut().enumerate() {
        *col = d.blind_main(col, i as u32, &mut rng).map_err(invalid)?;
    }
    let mk = rng.leaves(Oracle::Main).map_err(invalid)?;
    let tree = commit::<H, _>(&main, n, b, W, Some(&mk));
    let (mut t, challenges) = key.start(air, public, tree.root())?;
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
        for (i, col) in aux.iter_mut().enumerate() {
            *col = d
                .blind_auxiliary(col, i as u32, &mut rng)
                .map_err(invalid)?;
        }
        let ak = rng.leaves(Oracle::Auxiliary).map_err(invalid)?;
        Some((commit::<H, _>(&aux, n, b, W, Some(&ak)), ak))
    };
    let aux_root = aux_tree.as_ref().map(|(tr, _)| tr.root());
    let composition = Composition::new(air, public, challenges, &mut t, aux_root)?;
    let empty = vec![];
    let mut trace = Polys {
        n,
        main: &main,
        fixed: &cache.fixed,
        aux: &aux,
        q: &empty,
    };
    let q = composition.quotient(&trace, d)?;
    let masked = d.mask_quotient(&q, &mut rng).map_err(invalid)?;
    let mut joint = Vec::from(masked.chunks);
    joint.push(masked.mask);
    trace.q = &joint[..CHUNKS];
    let qk = rng.leaves(Oracle::Quotient).map_err(invalid)?;
    let quotient = commit::<H, _>(&joint, n, b, W, Some(&qk));
    let stage = Ood::draw(&mut t, layer, quotient.root()).map_err(invalid)?;
    let z = stage.point();
    let ood = trace.ood::<A>(z);
    composition.check(n, z, &ood)?;
    let deep = Deep::new::<A, _>(stage, n, z, &ood)?;
    let word = deep.codeword::<A>(&trace, b, &joint[CHUNKS]);
    let (layers, final_poly) = fri::commit::<H>(&mut t, word, p, &mut rng)?;
    let nonce = t.grind(p.grinding);
    let ids = key.draws(&mut t, nonce)?;
    let queries = ids
        .into_iter()
        .map(|i| Query {
            main: fft::open(&tree, &main, i, b, W, Some(&mk)),
            fixed: cache.tree.as_ref().map(|tr| {
                fft::open(
                    tr,
                    &cache.fixed,
                    i % (key.period * b),
                    b,
                    W.pow((n / key.period) as u64),
                    None,
                )
            }),
            aux: aux_tree
                .as_ref()
                .map(|(tr, k)| fft::open(tr, &aux, i, b, W, Some(k))),
            quotient: fft::open(&quotient, &joint, i, b, W, Some(&qk)),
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

pub fn verify_blinded<A: Air, H: LeafHasher>(
    air: &A,
    key: &Key<H>,
    public: &[Fp],
    proof: &Proof<H>,
) -> Result<()> {
    let n = key.n;
    let p = key.params;
    let b = p.blowup;
    let (mut t, challenges) = key.start(air, public, proof.main)?;
    let composition = Composition::new(air, public, challenges, &mut t, proof.aux)?;
    let layer = profile(n, p)?;
    let stage = Ood::draw(&mut t, layer, proof.quotient).map_err(invalid)?;
    let z = stage.point();
    composition.check(n, z, &proof.ood)?;
    let deep = Deep::new::<A, _>(stage, n, z, &proof.ood)?;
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
            (r, t.squeeze_fp3())
        })
        .collect();
    t.absorb_fp3_slice(&proof.final_poly);
    for (i, q) in key
        .draws(&mut t, proof.nonce)?
        .into_iter()
        .zip(&proof.queries)
    {
        let index = position(i, n, b);
        q.main
            .authenticate(layer, Oracle::Main, proof.main, index, n * b)?;
        let mut row: Vec<_> = q.main.row.iter().copied().map(Fp3::lift).collect();
        match (key.root, &q.fixed) {
            (Some(d), Some(o)) => {
                let size = key.period * b;
                o.check(d, A::PREP_COLS, position(i % size, key.period, b), size)?;
                row.extend(o.row.iter().copied().map(Fp3::lift));
            }
            (None, None) => {}
            _ => return Err(Error::Shape),
        }
        let mut extend = |d, o: &Opening<H>, oracle| -> Result<()> {
            o.authenticate(layer, oracle, d, index, n * b)?;
            row.extend(o.row.as_chunks::<3>().0.iter().copied().map(Fp3));
            Ok(())
        };
        match (proof.aux, &q.aux) {
            (Some(d), Some(o)) => extend(d, o, Oracle::Auxiliary)?,
            (None, None) => {}
            _ => return Err(Error::Shape),
        }
        extend(proof.quotient, &q.quotient, Oracle::Quotient)?;
        let mask = row.pop().ok_or(Error::Shape)?;
        let x = W * root(n * b).pow(i as u64);
        fri::verify(
            layer,
            proof,
            &steps,
            q,
            i,
            deep.eta.mix(mask, deep.value::<A>(x, &row)),
        )?;
    }
    Ok(())
}
