//! Blinded adaptation of stark-core. Keep the trace domain and degree bound separate.
use crate::{
    CHUNKS, Capacity, Layer, LeafDomain, LeafHasher, LeafKey, Ood, ProofRng, Tree as Oracle,
};
use air::Field;
use pq_field::{Fp, Fp3, W};
use pq_hash::{GenericMerkleProof, Transcript};
use stark_core::{
    Air, Columns, Error, ExtField, ExtTranscript, Fft, Frame, Params, Result, Scalar,
    merkle_stream::StreamingMerkleTree, root,
};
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
pub use multiproof::OuterHasher;
fn invalid(_: crate::Error) -> Error {
    Error::Constraint
}
fn profile<E: ExtField>(n: usize, p: Params) -> Result<Layer> {
    // A reduced LDE only for the isolated fixture AIR below. The verifier
    // always supplies its own key and the production AIR cannot use this key.
    #[cfg(feature = "fixtures")]
    if E::LIMBS == 4 && n == 32768 && p == compact_v2_fixture_params() {
        return Ok(Layer::Fp4Compact128V2);
    }
    #[cfg(feature = "fixtures")]
    if E::LIMBS == 4 && n == 32768 && p == fixture_params() {
        return Ok(Layer::L2);
    }
    if E::LIMBS == 4 && n == 32768 {
        for layer in [Layer::Fp4Compact128, Layer::Fp4Compact128V2] {
            if p == layer.params_ext::<E>() {
                return Ok(layer);
            }
        }
    }
    if E::LIMBS == 4 && n == 16384 && p == Layer::SingleStatementL2.params_ext::<E>() {
        return Ok(Layer::SingleStatementL2);
    }
    if E::LIMBS == 4 {
        for layer in [Layer::FalconL0, Layer::FalconL1a] {
            if n == layer.degree_ext::<E>().n() && p == layer.params_ext::<E>() {
                return Ok(layer);
            }
        }
    }
    let layer = [
        Layer::L0,
        Layer::L1a,
        Layer::L1b(Capacity::C16),
        Layer::L1b(Capacity::C64),
        Layer::L1b(Capacity::C128),
        Layer::L2,
    ]
    .into_iter()
    .find(|l| l.degree_ext::<E>().n() == n && l.params_ext::<E>() == p)
    .ok_or(Error::Parameters)?;
    Ok(layer)
}
const fn width<A: Air<E>, E: ExtField>() -> usize {
    A::MAIN_COLS + A::PREP_COLS + A::AUX_COLS
}
/// Number of extension words in the current, quotient and shifted openings.
pub const fn ood_len<A: Air>() -> usize {
    ood_len_ext::<A, Fp3>()
}
pub const fn ood_len_ext<A: Air<E>, E: ExtField>() -> usize {
    width::<A, E>() + CHUNKS + A::NEXT_COLS.len()
}

#[cfg(feature = "fixtures")]
pub fn fixture_params() -> Params {
    Params {
        blowup: 2,
        grinding: 0,
        ..Layer::L2.params_ext::<pq_field::Fp4>()
    }
}
#[cfg(feature = "fixtures")]
pub fn compact_v2_fixture_params() -> Params {
    Params {
        blowup: 2,
        grinding: 8,
        ..Layer::Fp4Compact128V2.params_ext::<pq_field::Fp4>()
    }
}

fn check<A: Air<E>, H: LeafHasher, E: ExtField>(n: usize, p: Params) -> Result<Layer> {
    #[cfg(feature = "fixtures")]
    if (p == fixture_params() && A::DOMAIN != b"glaux.test.fp4.wrap")
        || (p == compact_v2_fixture_params() && A::DOMAIN != b"glaux.test.fp4.compact128.v2")
    {
        return Err(Error::Parameters);
    }
    let l = profile::<E>(n, p)?;
    let (_, fixed, _, next) = l.dimensions::<E>();
    if A::PREP_COLS != fixed
        || A::NEXT_COLS.len() != next
        || !H::supports(l)
        || A::MAX_DEGREE != 8
        || A::MAIN_COLS
            != LeafDomain::new_ext::<E>(l, Oracle::Main)
                .map_err(invalid)?
                .width()
        || A::AUX_COLS * E::LIMBS
            != LeafDomain::new_ext::<E>(l, Oracle::Auxiliary).map_or(0, |v| v.width())
        || A::NEXT_COLS.iter().any(|&i| i >= width::<A, E>())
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
    tree: Option<StreamingMerkleTree<H>>,
}
impl<H: LeafHasher> PreprocessedCommit<H> {
    pub fn new<A: Air>(n: usize, params: Params, fixed: Columns<Fp>) -> Result<Self> {
        Self::new_ext::<A, Fp3>(n, params, fixed)
    }
    pub fn new_ext<A: Air<E>, E: ExtField>(
        n: usize,
        params: Params,
        mut fixed: Columns<Fp>,
    ) -> Result<Self> {
        check::<A, H, E>(n, params)?;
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
            )?)
        };
        let key = Key {
            n,
            params,
            period,
            root: tree.as_ref().map(StreamingMerkleTree::root),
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
    fn authenticate<E: ExtField>(
        &self,
        l: Layer,
        tree: Oracle,
        d: H::Digest,
        i: usize,
        size: usize,
    ) -> Result<()> {
        LeafDomain::new_ext::<E>(l, tree)
            .map_err(invalid)?
            .verify(
                d,
                size,
                i as u32,
                match (l.unsalted(), self.salt) {
                    (true, None) => [0; 32],
                    (false, Some(s)) => s,
                    _ => return Err(Error::Shape),
                },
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
pub struct Proof<H: LeafHasher, E = Fp3> {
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
impl<H: LeafHasher, E: ExtField> Proof<H, E> {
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
impl<H: LeafHasher> Key<H> {
    /// Resolve a production quartic profile from trusted dimensions, parameters and backend.
    pub fn quartic_layer(&self) -> Result<Layer> {
        let layer = profile::<pq_field::Fp4>(self.n, self.params)?;
        let fixed = layer.dimensions::<pq_field::Fp4>().1 != 0;
        if !H::supports(layer)
            || self.root.is_some() != fixed
            || !self.period.is_power_of_two()
            || self.period > self.n
            || (!fixed && self.period != self.n)
            || self.params != layer.params_ext::<pq_field::Fp4>()
        {
            return Err(Error::Parameters);
        }
        Ok(layer)
    }

    /// Transcript immediately before absorbing the statement.
    pub fn prefix<A: Air>(&self) -> Result<H::Transcript> {
        self.prefix_ext::<A, Fp3>()
    }
    pub fn prefix_ext<A: Air<E>, E: ExtField>(&self) -> Result<H::Transcript> {
        let p = self.params;
        let layer = check::<A, H, E>(self.n, p)?;
        if (layer == Layer::Fp4Compact128V2 && self.period != self.n)
            || self.root.is_some() != (A::PREP_COLS > 0)
            || !self.period.is_power_of_two()
            || self.period > self.n
        {
            return Err(Error::Shape);
        }
        let label: &[u8] = match E::FIELD {
            stark_core::security::ChallengeField::Cubic => b"glaux.quorum.stark.zk.v1",
            stark_core::security::ChallengeField::Quartic if layer == Layer::SingleStatementL2 => {
                b"glaux.quorum.stark.zk.v1.fp4.single-l2"
            }
            stark_core::security::ChallengeField::Quartic if layer == Layer::Fp4Compact128V2 => {
                b"glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320"
            }
            stark_core::security::ChallengeField::Quartic if layer == Layer::Fp4Compact128 => {
                b"glaux.quorum.stark.zk.v1.fp4.compact128"
            }
            stark_core::security::ChallengeField::Quartic => b"glaux.quorum.stark.zk.v1.fp4",
            stark_core::security::ChallengeField::Base
            | stark_core::security::ChallengeField::Quadratic => return Err(Error::Parameters),
        };
        let mut t = H::Transcript::init(label);
        t.absorb_bytes(A::DOMAIN);
        for v in [
            layer.tag() as usize,
            layer.degree_ext::<E>().r(),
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
        if layer == Layer::Fp4Compact128V2 {
            let folds = layer.folds();
            t.absorb_bytes(&(folds.len() as u64).to_be_bytes());
            for &k in folds {
                t.absorb_bytes(&(k as u64).to_be_bytes());
            }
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
    fn draws(&self, t: &mut H::Transcript, pow_witness: u64) -> Result<Vec<usize>> {
        if !t.valid_nonce(pow_witness, self.params.grinding) {
            return Err(Error::Grinding);
        }
        t.absorb_bytes(&pow_witness.to_be_bytes());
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

pub type BlindedProof<H, E = Fp3> = Proof<H, E>;
pub fn prove_blinded<A: Air, H: LeafHasher>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    main: Columns<Fp>,
) -> Result<BlindedProof<H>> {
    prove_blinded_ext::<A, H, Fp3>(air, cache, public, main)
}

pub fn prove_blinded_ext<A: Air<E>, H: LeafHasher, E: ExtField>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    main: Columns<Fp>,
) -> Result<BlindedProof<H, E>>
where
    H::Transcript: ExtTranscript<E>,
{
    prove_slot_ext(air, cache, public, main, 0)
}
pub fn prove_slot<A: Air, H: LeafHasher>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    main: Columns<Fp>,
    slot: u32,
) -> Result<BlindedProof<H>> {
    prove_slot_ext::<A, H, Fp3>(air, cache, public, main, slot)
}

pub fn prove_slot_ext<A: Air<E>, H: LeafHasher, E: ExtField>(
    air: &A,
    cache: &PreprocessedCommit<H>,
    public: &[Fp],
    mut main: Columns<Fp>,
    slot: u32,
) -> Result<BlindedProof<H, E>>
where
    H::Transcript: ExtTranscript<E>,
{
    let key = cache.key;
    let n = key.n;
    let p = key.params;
    let b = p.blowup;
    let layer = check::<A, H, E>(n, p)?;
    let d = layer.degree_ext::<E>();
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
    let mk = rng.leaves_ext::<E>(Oracle::Main).map_err(invalid)?;
    let tree = commit::<H, _>(&main, n, b, W, Some(&mk))?;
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
        for (i, col) in aux.iter_mut().enumerate() {
            *col = d
                .blind_auxiliary(col, i as u32, &mut rng)
                .map_err(invalid)?;
        }
        let ak = rng.leaves_ext::<E>(Oracle::Auxiliary).map_err(invalid)?;
        Some((commit::<H, _>(&aux, n, b, W, Some(&ak))?, ak))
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
    let masked = d.mask_quotient_ext(&q, &mut rng).map_err(invalid)?;
    let mut joint = Vec::from(masked.chunks);
    joint.push(masked.mask);
    trace.q = &joint[..CHUNKS];
    let qk = rng.leaves_ext::<E>(Oracle::Quotient).map_err(invalid)?;
    let quotient = commit::<H, _>(&joint, n, b, W, Some(&qk))?;
    let stage = Ood::<_, E>::draw(&mut t, layer, quotient.root()).map_err(invalid)?;
    let z = stage.point();
    let ood = trace.ood::<A>(z);
    composition.check(n, z, &ood)?;
    let deep = Deep::new::<A, _>(stage, n, z, &ood)?;
    let word = deep.codeword::<A>(&trace, b, &joint[CHUNKS]);
    let (layers, final_poly) = fri::commit::<H, E>(&mut t, word, p, &mut rng)?;
    let nonce = t.grind(p.grinding);
    let ids = key.draws(&mut t, nonce)?;
    // Open by oracle so repeated draws and projected indices share a replay.
    // Every batch is returned in transcript order, including duplicates.
    let main_openings = fft::open_many(&tree, &main, &ids, b, W, Some(&mk))?;
    let quotient_openings = fft::open_many(&quotient, &joint, &ids, b, W, Some(&qk))?;
    let mut queries: Vec<_> = main_openings
        .into_iter()
        .zip(quotient_openings)
        .map(|(main, quotient)| Query {
            main,
            fixed: None,
            aux: None,
            quotient,
            fri: Vec::with_capacity(layers.len()),
        })
        .collect();
    if let Some(tr) = &cache.tree {
        let fixed_ids: Vec<_> = ids.iter().map(|i| i % (key.period * b)).collect();
        let offset = W.pow((n / key.period) as u64);
        let openings = fft::open_many(tr, &cache.fixed, &fixed_ids, b, offset, None)?;
        for (q, opening) in queries.iter_mut().zip(openings) {
            q.fixed = Some(opening);
        }
    }
    if let Some((tr, k)) = &aux_tree {
        let openings = fft::open_many(tr, &aux, &ids, b, W, Some(k))?;
        for (q, opening) in queries.iter_mut().zip(openings) {
            q.aux = Some(opening);
        }
    }
    for layer in &layers {
        for (q, opening) in queries.iter_mut().zip(layer.open_many(&ids)?) {
            q.fri.push(opening);
        }
    }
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
    verify_blinded_ext::<A, H, Fp3>(air, key, public, proof)
}

pub fn verify_blinded_ext<A: Air<E>, H: LeafHasher, E: ExtField>(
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
    let layer = profile::<E>(n, p)?;
    let stage = Ood::<_, E>::draw(&mut t, layer, proof.quotient).map_err(invalid)?;
    let z = stage.point();
    composition.check(n, z, &proof.ood)?;
    let deep = Deep::new::<A, _>(stage, n, z, &proof.ood)?;
    let rounds = fri::rounds(layer, n * b);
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
        q.main
            .authenticate::<E>(layer, Oracle::Main, proof.main, index, n * b)?;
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
        let mut extend = |d, o: &Opening<H>, oracle| -> Result<()> {
            o.authenticate::<E>(layer, oracle, d, index, n * b)?;
            row.extend(o.row.chunks_exact(E::LIMBS).map(E::from_row));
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

#[cfg(test)]
mod tests {
    use super::*;
    use pq_field::Fp4;
    use pq_hash::{K384, K384Transcript, Poseidon2K384, Poseidon2W12};

    #[test]
    fn streaming_l2_retained_bytes() {
        use pq_hash::{K320, StarkHasher};
        // Exercise the real allocations at full geometry without performing
        // millions of permutations. Only the digest type matters for layout.
        #[derive(Clone, Copy, Debug)]
        struct Layout<H>(core::marker::PhantomData<H>);
        impl<H: StarkHasher> StarkHasher for Layout<H> {
            type Digest = H::Digest;
            type Transcript = H::Transcript;
            fn hash_leaf(row: &[Fp]) -> Self::Digest {
                H::hash_leaf(row)
            }
            fn hash_pair(left: Self::Digest, _: Self::Digest) -> Self::Digest {
                left
            }
            fn encode(d: Self::Digest, out: &mut Vec<u8>) {
                H::encode(d, out)
            }
        }

        fn measure<H: LeafHasher, E: ExtField>(profile: Layer) {
            let n = profile.degree_ext::<E>().n();
            let b = profile.blowup_ext::<E>();
            let (_, fixed, aux, _) = profile.dimensions::<E>();
            let trees = 2 + usize::from(fixed > 0) + usize::from(aux > 0);
            let digest = H::hash_leaf(&[]);
            let build = |size, bits| {
                StreamingMerkleTree::<Layout<H>>::commit_from_hashes(size, bits, |_| digest)
                    .unwrap()
            };
            let tree = build(n * b, n.ilog2());
            let bytes = size_of::<H::Digest>();
            assert_eq!(tree.retained_bytes(), (2 * b - 1) * bytes);
            assert_eq!(tree.scratch_bytes(), n * bytes);
            assert_eq!(tree.full_tree_bytes(), (2 * n * b - 1) * bytes);
            assert!(100 * tree.retained_bytes() < tree.full_tree_bytes());

            let mut count = n * b;
            let mut full = trees * tree.full_tree_bytes();
            let mut retained = trees * tree.retained_bytes();
            for k in profile.folds() {
                count /= k;
                let round = build(count, fri::chunk_bits(count));
                assert!(round.scratch_bytes() <= tree.scratch_bytes());
                assert!(100 * round.retained_bytes() < round.full_tree_bytes());
                full += round.full_tree_bytes();
                retained += round.retained_bytes();
            }
            let peak = retained + tree.scratch_bytes();
            assert!(100 * peak < full);
            println!(
                "{profile:?} Fp{} n={n} b={b} trees={trees} full/tree={} retained/tree={} scratch={} full={full} retained={retained} peak={peak}",
                E::LIMBS,
                tree.full_tree_bytes(),
                tree.retained_bytes(),
                tree.scratch_bytes()
            );
        }
        measure::<K384, Fp3>(Layer::L2);
        measure::<K384, Fp4>(Layer::L2);
        measure::<K320, Fp4>(Layer::Fp4Compact128);
        measure::<K320, Fp4>(Layer::Fp4Compact128V2);
        measure::<K320, Fp4>(Layer::SingleStatementL2);
    }

    const L1B_NEXT: [usize; 40] = [
        252, 37, 38, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
        22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36,
    ];
    const L2_NEXT: [usize; 45] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44,
    ];

    struct QuarticL1bAir;
    impl Air<Fp4> for QuarticL1bAir {
        const DOMAIN: &'static [u8] = b"glaux.test.quartic.l1b";
        const MAIN_COLS: usize = 193;
        const PREP_COLS: usize = 59;
        const AUX_COLS: usize = 7;
        const NEXT_COLS: &'static [usize] = &L1B_NEXT;
        const NUM_CONSTRAINTS: usize = 2;
        const PUBLIC_INPUTS_LEN: usize = 1;
        const MAX_DEGREE: usize = 8;

        fn auxiliary(
            &self,
            main: &Columns<Fp>,
            _: &[Fp],
            [a, b]: [Fp4; 2],
        ) -> Result<Columns<Fp4>> {
            let n = main[0].len();
            let mut sum = Fp4::ZERO;
            let mut col = Vec::with_capacity(n);
            for (&x, &y) in main[0].iter().zip(&main[1]) {
                col.push(sum);
                let term = |v| (a + b.scale(v)).inv().ok_or(Error::Witness);
                sum += term(x)? - term(y)?;
            }
            let mut cols = vec![col];
            cols.resize_with(Self::AUX_COLS, || vec![Fp4::ZERO; n]);
            Ok(cols)
        }

        fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
            let scale = F::lift(f.public[0]);
            // Main[2] matches scaled periodic fixed[0].
            emit(f.current[2] - scale * f.current[Self::MAIN_COLS]);
            // Cyclic LogUp permutation between main[0] and main[1] in aux[0].
            let [a, b] = f.challenges;
            let x = a + b * f.current[0];
            let y = a + b * f.current[1];
            let aux0 = Self::MAIN_COLS + Self::PREP_COLS;
            emit((f.next[0] - f.current[aux0]) * x * y - (y - x));
        }
    }

    struct L2TestAir;
    impl<E: ExtField> Air<E> for L2TestAir {
        const DOMAIN: &'static [u8] = b"glaux.test.quartic.l2";
        const MAIN_COLS: usize = if E::LIMBS == 4 { 85 } else { 70 };
        const PREP_COLS: usize = 0;
        const AUX_COLS: usize = 0;
        const NEXT_COLS: &'static [usize] = if E::LIMBS == 4 {
            &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25,
            ]
        } else {
            &L2_NEXT
        };
        const NUM_CONSTRAINTS: usize = 2;
        const PUBLIC_INPUTS_LEN: usize = 1;
        const MAX_DEGREE: usize = 8;

        fn public_inputs_hash(&self) -> Option<[u8; 32]> {
            Some([0x5a; 32])
        }

        fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
            let scale = F::lift(f.public[0]);
            emit(f.current[1] - scale * f.current[0]);
            emit(f.current[2] - f.next[0]);
        }
    }

    #[test]
    fn quartic_l2_profile_prefix_and_rejections() {
        let p4 = Layer::L2.params_ext::<Fp4>();
        let p3 = Layer::L2.params_ext::<Fp3>();
        assert_eq!(p4.blowup, 2048);
        assert_eq!(p4.queries, 26);
        assert_eq!(p4.grinding, 32);
        assert_eq!(p4.arity, 8);
        assert_eq!(p4.final_len, 65);
        assert!(p4.dedup_queries);

        let cache4 = PreprocessedCommit::<K384>::new_ext::<L2TestAir, Fp4>(32768, p4, vec![])
            .expect("quartic L2 profile accepted");
        let cache3 = PreprocessedCommit::<K384>::new::<L2TestAir>(32768, p3, vec![])
            .expect("cubic L2 profile accepted");

        // Cross-field blowup and wrong backend must fail closed.
        assert!(matches!(
            PreprocessedCommit::<K384>::new_ext::<L2TestAir, Fp3>(32768, p4, vec![]),
            Err(Error::Parameters)
        ));
        assert!(matches!(
            PreprocessedCommit::<K384>::new_ext::<L2TestAir, Fp4>(32768, p3, vec![]),
            Err(Error::Parameters)
        ));
        assert!(matches!(
            PreprocessedCommit::<Poseidon2W12>::new_ext::<L2TestAir, Fp4>(32768, p4, vec![]),
            Err(Error::Parameters)
        ));

        // Quartic transcript domain is explicitly separated from cubic.
        let t4 = cache4.key().prefix_ext::<L2TestAir, Fp4>().unwrap();
        let t3 = cache3.key().prefix::<L2TestAir>().unwrap();
        assert_ne!(t4.state(), t3.state());

        let mut expected = K384Transcript::init(b"glaux.quorum.stark.zk.v1.fp4");
        expected.absorb_bytes(<L2TestAir as Air<Fp4>>::DOMAIN);
        for v in [
            Layer::L2.tag() as usize,
            Layer::L2.degree_ext::<Fp4>().r(),
            CHUNKS,
            32768,
            32768,
            p4.blowup,
            p4.queries,
            p4.dedup_queries as usize,
            p4.grinding as usize,
            p4.arity,
            p4.final_len,
            <L2TestAir as Air<Fp4>>::MAIN_COLS,
            <L2TestAir as Air<Fp4>>::PREP_COLS,
            <L2TestAir as Air<Fp4>>::AUX_COLS,
            <L2TestAir as Air<Fp4>>::MAX_DEGREE,
            <L2TestAir as Air<Fp4>>::NUM_CONSTRAINTS,
            <L2TestAir as Air<Fp4>>::PUBLIC_INPUTS_LEN,
            <L2TestAir as Air<Fp4>>::NEXT_COLS.len(),
        ]
        .iter()
        .chain(<L2TestAir as Air<Fp4>>::NEXT_COLS)
        {
            expected.absorb_bytes(&(*v as u64).to_be_bytes());
        }
        assert_eq!(t4.state(), expected.state());
    }

    #[test]
    fn quartic_blinded_l1b_c16_end_to_end_roundtrip() {
        let layer = Layer::L1b(Capacity::C16);
        let p = layer.params_ext::<Fp4>();
        let n = layer.degree_ext::<Fp4>().n();
        assert_eq!((n, p.blowup, p.queries, p.final_len), (65536, 64, 49, 129));

        let period = 4;
        let fixed_pattern = [Fp::from(1), Fp::from(2), Fp::from(3), Fp::from(4)];
        let mut fixed = vec![fixed_pattern.to_vec()];
        fixed.resize_with(QuarticL1bAir::PREP_COLS, || vec![Fp::ZERO; period]);
        let cache = PreprocessedCommit::<Poseidon2K384>::new_ext::<QuarticL1bAir, Fp4>(n, p, fixed)
            .unwrap();

        let scale = Fp::from(7);
        let public = [scale];
        let col0: Vec<_> = (0..n as u32).map(Fp::from).collect();
        let col1: Vec<_> = col0.iter().copied().rev().collect();
        let col2: Vec<_> = (0..n).map(|i| scale * fixed_pattern[i % period]).collect();
        let mut main = vec![col0, col1, col2];
        main.resize_with(QuarticL1bAir::MAIN_COLS, || vec![Fp::ZERO; n]);

        let proof: BlindedProof<Poseidon2K384, Fp4> =
            prove_blinded_ext(&QuarticL1bAir, &cache, &public, main).unwrap();
        let key = cache.key();
        verify_blinded_ext(&QuarticL1bAir, &key, &public, &proof).unwrap();

        assert_eq!(proof.final_poly.len(), 129);
        assert_eq!(proof.queries.len(), 49);
        assert_eq!(proof.fri.len(), 3);
        assert_eq!(proof.ood.len(), ood_len_ext::<QuarticL1bAir, Fp4>());
        assert!(proof.aux.is_some());
        assert_eq!(proof.queries[0].aux.as_ref().unwrap().row.len(), 7 * 4);
        assert_eq!(proof.queries[0].quotient.row.len(), (CHUNKS + 1) * 4);
        assert_eq!(proof.queries[0].fri[0].row.len(), 8 * 4);

        // Fourth-limb mutations across OOD, aux, quotient, FRI and final_poly must fail.
        let mut bad = proof.clone();
        bad.ood[0].0[3] += Fp::ONE;
        assert_eq!(
            verify_blinded_ext(&QuarticL1bAir, &key, &public, &bad),
            Err(Error::Constraint)
        );

        let mut bad = proof.clone();
        bad.queries[0].aux.as_mut().unwrap().row[3] += Fp::ONE;
        assert_eq!(
            verify_blinded_ext(&QuarticL1bAir, &key, &public, &bad),
            Err(Error::Merkle)
        );

        let mut bad = proof.clone();
        bad.queries[0].quotient.row[3] += Fp::ONE;
        assert_eq!(
            verify_blinded_ext(&QuarticL1bAir, &key, &public, &bad),
            Err(Error::Merkle)
        );

        let mut bad = proof.clone();
        bad.queries[0].fri[0].row[3] += Fp::ONE;
        assert_eq!(
            verify_blinded_ext(&QuarticL1bAir, &key, &public, &bad),
            Err(Error::Merkle)
        );

        let mut bad = proof.clone();
        bad.final_poly[0].0[3] += Fp::ONE;
        assert!(verify_blinded_ext(&QuarticL1bAir, &key, &public, &bad).is_err());

        assert!(verify_blinded_ext(&QuarticL1bAir, &key, &[Fp::from(8)], &proof).is_err());

        // Reject shape mismatch before committing trace trees.
        assert!(matches!(
            prove_blinded_ext::<QuarticL1bAir, Poseidon2K384, Fp4>(
                &QuarticL1bAir,
                &cache,
                &public,
                vec![],
            ),
            Err(Error::Shape)
        ));
    }

    #[test]
    #[ignore = "full quartic L2 (n=32768, B=2048, g=32) is computationally expensive"]
    fn quartic_blinded_l2_full_profile_roundtrip() {
        let p = Layer::L2.params_ext::<Fp4>();
        let n = Layer::L2.degree_ext::<Fp4>().n();
        assert_eq!((n, p.blowup, p.queries, p.final_len), (32768, 2048, 26, 65));

        let cache = PreprocessedCommit::<K384>::new_ext::<L2TestAir, Fp4>(n, p, vec![]).unwrap();
        let scale = Fp::from(11);
        let public = [scale];
        let col0: Vec<_> = (0..n as u32).map(Fp::from).collect();
        let col1: Vec<_> = col0.iter().map(|&v| v * scale).collect();
        let col2: Vec<_> = (0..n).map(|i| col0[(i + 1) % n]).collect();
        let mut main = vec![col0, col1, col2];
        main.resize_with(<L2TestAir as Air<Fp4>>::MAIN_COLS, || vec![Fp::ZERO; n]);

        let proof: BlindedProof<K384, Fp4> =
            prove_blinded_ext(&L2TestAir, &cache, &public, main).unwrap();
        let key = cache.key();
        verify_blinded_ext(&L2TestAir, &key, &public, &proof).unwrap();

        let wire = proof
            .to_multiproof_bytes(&L2TestAir, &key, &public)
            .unwrap();
        let decoded =
            Proof::<K384, Fp4>::from_multiproof_bytes(&L2TestAir, &key, &public, &wire).unwrap();
        assert_eq!(decoded.to_bytes(), proof.to_bytes());
        verify_blinded_ext(&L2TestAir, &key, &public, &decoded).unwrap();
    }

    #[test]
    fn compact_v2_draws_reject_short_pow_and_retry_duplicates() {
        use pq_hash::{K320, K320Transcript};

        let p = Layer::Fp4Compact128V2.params_ext::<Fp4>();
        let key = Key::<K320> {
            n: 32768,
            period: 32768,
            params: p,
            root: None,
        };
        let mut t = K320Transcript::init(b"glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320");
        t.absorb_bytes(b"glaux.quorum.wrap.l2.v2.fp4");
        for x in [
            11u64, 256, 8, 32768, 32768, 2048, 19, 1, 28, 8, 129, 85, 0, 0, 8, 123, 12, 26,
        ]
        .into_iter()
        .chain(0..12)
        .chain(71..85)
        .chain([3, 8, 8, 4])
        {
            t.absorb_bytes(&x.to_be_bytes());
        }
        // Nonce 7449395 passes 24 bits but must be rejected under g=28.
        let weak_pow = 7_449_395u64;
        assert!(t.valid_nonce(weak_pow, 24));
        let mut bad = t.clone();
        assert_eq!(key.draws(&mut bad, weak_pow), Err(Error::Grinding));
        // Valid 28-bit nonce yields 19 distinct 26-bit indices.
        let valid_pow = 38_202_934u64;
        let mut good = t.clone();
        let ids = key.draws(&mut good, valid_pow).unwrap();
        assert_eq!(ids.len(), 19);
        assert!(ids.iter().all(|&i| i < (1 << 26)));
        let unique: std::collections::HashSet<_> = ids.iter().copied().collect();
        assert_eq!(unique.len(), 19);

        // On a 5-bit domain (32 elements), 19 draws with dedup_queries=true must
        // collide at least once, retry, and return 19 distinct indices.
        let small = Key::<K320> {
            n: 16,
            period: 16,
            params: Params {
                blowup: 2,
                queries: 19,
                grinding: 0,
                arity: 8,
                dedup_queries: true,
                final_len: 1,
            },
            root: None,
        };
        let raw_key = Key::<K320> {
            params: Params {
                dedup_queries: false,
                ..small.params
            },
            ..small
        };
        let zero_pow = 0u64;
        let mut t_raw = K320Transcript::init(b"compact-v2-dedup-retry");
        let mut t_dedup = t_raw.clone();
        let raw = raw_key.draws(&mut t_raw, zero_pow).unwrap();
        let dedup = small.draws(&mut t_dedup, zero_pow).unwrap();
        let raw_unique: std::collections::HashSet<_> = raw.iter().copied().collect();
        let dedup_unique: std::collections::HashSet<_> = dedup.iter().copied().collect();
        assert!(
            raw_unique.len() < 19,
            "expected collision in 19 5-bit draws"
        );
        assert_eq!(dedup.len(), 19);
        assert_eq!(dedup_unique.len(), 19);
        assert_ne!(t_dedup.state(), t_raw.state());
    }
}
