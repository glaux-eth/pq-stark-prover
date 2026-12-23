//! K384 and K320 wire codec. Transcript order is restored after expanding each tree.
//! Positions and lengths are implicit. Sorting occurs after the coset rotation
//! or FRI reduction, so two draws can share a leaf in a later round.
use super::*;
use pq_hash::{K320, K384};
use std::collections::BTreeMap;

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    let (v, rest) = bytes.split_first_chunk().ok_or(Error::Shape)?;
    *bytes = rest;
    Ok(*v)
}
fn extensions<E: ExtField>(bytes: &mut &[u8], len: usize) -> Result<Vec<E>> {
    (0..len).map(|_| E::read(bytes)).collect()
}
pub trait OuterHasher: LeafHasher {
    const LAYER: Layer;
    fn read(bytes: &mut &[u8]) -> Result<Self::Digest>;
}
impl OuterHasher for K384 {
    const LAYER: Layer = Layer::L2;
    fn read(bytes: &mut &[u8]) -> Result<Self::Digest> {
        take(bytes)
    }
}
impl OuterHasher for K320 {
    const LAYER: Layer = Layer::Fp4Compact128;
    fn read(bytes: &mut &[u8]) -> Result<Self::Digest> {
        take(bytes)
    }
}

struct TreeSpec<H: OuterHasher> {
    layer: Layer,
    oracle: Option<Oracle>,
    root: H::Digest,
    width: usize,
    size: usize,
    ids: Vec<usize>,
}
impl<H: OuterHasher> TreeSpec<H> {
    // Encode leaves followed by only missing siblings, in ascending order at each level.
    fn encode<E: ExtField>(&self, openings: &[&Opening<H>], out: &mut Vec<u8>) -> Result<()> {
        let mut layer = BTreeMap::new();
        for (&id, &o) in self.ids.iter().zip(openings) {
            if let Some(tree) = self.oracle {
                o.authenticate::<E>(self.layer, tree, self.root, id, self.size)?;
            } else {
                o.check(self.root, self.width, id, self.size)?;
            }
            if let Some(prev) = layer.insert(id, o)
                && (prev.salt != o.salt
                    || prev.row != o.row
                    || prev.path.siblings != o.path.siblings)
            {
                return Err(Error::Merkle);
            }
        }
        for o in layer.values() {
            if let Some(s) = o.salt {
                out.extend(s);
            }
            out.extend(o.row.iter().flat_map(|x| x.to_be_bytes()));
        }
        for h in 0..self.size.ilog2() as usize {
            let mut next = BTreeMap::new();
            for (&i, &o) in &layer {
                if !layer.contains_key(&(i ^ 1)) {
                    H::encode(o.path.siblings[h], out);
                }
                next.insert(i / 2, o);
            }
            layer = next;
        }
        Ok(())
    }
    fn decode<E: ExtField>(&self, bytes: &mut &[u8]) -> Result<Vec<Opening<H>>> {
        let mut leaves = BTreeMap::new();
        for &i in &self.ids {
            leaves.entry(i).or_insert_with(|| Opening {
                salt: None,
                row: vec![],
                path: GenericMerkleProof { siblings: vec![] },
            });
        }
        let mut layer = BTreeMap::new();
        for (&i, o) in &mut leaves {
            o.salt = (self.layer == Layer::L2).then(|| take(bytes)).transpose()?;
            for _ in 0..self.width {
                o.row
                    .push(Fp::from_be_bytes_checked(take(bytes)?).ok_or(Error::Shape)?);
            }
            layer.insert(
                i,
                if let Some(tree) = self.oracle {
                    LeafDomain::new_ext::<E>(self.layer, tree)
                        .map_err(invalid)?
                        .hash::<H>(i as u32, o.salt.unwrap_or_default(), &o.row)
                        .map_err(invalid)?
                } else {
                    H::hash_leaf(&o.row)
                },
            );
        }
        for h in 0..self.size.ilog2() {
            let mut next = BTreeMap::new();
            for i in layer.keys().copied().collect::<Vec<_>>() {
                if let std::collections::btree_map::Entry::Vacant(e) = layer.entry(i ^ 1) {
                    e.insert(H::read(bytes)?);
                }
                if i & 1 == 0 || !next.contains_key(&(i / 2)) {
                    next.insert(i / 2, H::hash_pair(layer[&(i & !1)], layer[&(i | 1)]));
                }
            }
            for (&i, o) in &mut leaves {
                o.path.siblings.push(layer[&((i >> h) ^ 1)]);
            }
            layer = next;
        }
        if layer.get(&0) != Some(&self.root) {
            return Err(Error::Merkle);
        }
        Ok(self.ids.iter().map(|i| leaves[i].clone()).collect())
    }
}
impl<H: OuterHasher, E: ExtField> Proof<H, E>
where
    H::Transcript: ExtTranscript<E>,
{
    fn trees<A: Air<E>>(&self, air: &A, key: &Key<H>, public: &[Fp]) -> Result<Vec<TreeSpec<H>>> {
        let p = key.params;
        let layer = profile::<E>(key.n, p)?;
        let (mut t, _) = key.start::<A, E>(air, public, self.main)?;
        if !p.dedup_queries
            || self.aux.is_some() != (A::AUX_COLS != 0)
            || self.ood.len() != ood_len_ext::<A, E>()
            || self.fri.len() != layer.folds().len()
            || self.final_poly.len() != p.final_len
        {
            return Err(Error::Shape);
        }
        if let Some(d) = self.aux {
            t.absorb_digest(d);
        }
        E::squeeze(&mut t);
        Ood::<_, E>::draw(&mut t, layer, self.quotient).map_err(invalid)?;
        t.absorb_ext_slice(&self.ood);
        E::squeeze(&mut t);
        E::squeeze(&mut t);
        crate::Eta::new(E::squeeze(&mut t)).map_err(invalid)?;
        for &d in &self.fri {
            t.absorb_digest(d);
            E::squeeze(&mut t);
        }
        t.absorb_ext_slice(&self.final_poly);
        let ids = key.draws(&mut t, self.nonce)?;
        let trace = |oracle, root, width, n| TreeSpec {
            layer,
            oracle,
            root,
            width,
            size: n * p.blowup,
            ids: ids
                .iter()
                .map(|&i| position(i % (n * p.blowup), n, p.blowup))
                .collect(),
        };
        let mut trees = vec![
            trace(Some(Oracle::Main), self.main, A::MAIN_COLS, key.n),
            trace(
                Some(Oracle::Quotient),
                self.quotient,
                (CHUNKS + 1) * E::LIMBS,
                key.n,
            ),
        ];
        if let Some(root) = self.aux {
            trees.insert(
                1,
                trace(Some(Oracle::Auxiliary), root, A::AUX_COLS * E::LIMBS, key.n),
            );
        }
        if let Some(root) = key.root {
            trees.insert(1, trace(None, root, A::PREP_COLS, key.period));
        }
        let mut size = key.n * p.blowup;
        for (j, &root) in self.fri.iter().enumerate() {
            let k = layer.folds()[j];
            size /= k;
            trees.push(TreeSpec {
                layer,
                oracle: Some(Oracle::Fri(j as u8)),

                root,
                width: E::LIMBS * k,
                size,
                ids: ids.iter().map(|i| i % size).collect(),
            });
        }
        Ok(trees)
    }
    pub fn to_multiproof_bytes<A: Air<E>>(
        &self,
        air: &A,
        key: &Key<H>,
        public: &[Fp],
    ) -> Result<Vec<u8>> {
        let trees = self.trees(air, key, public)?;
        if self.queries.len() != key.params.queries {
            return Err(Error::Shape);
        }
        let mut cols = vec![Vec::new(); trees.len()];
        for q in &self.queries {
            if q.fixed.is_some() != key.root.is_some()
                || q.aux.is_some() != self.aux.is_some()
                || q.fri.len() != self.fri.len()
            {
                return Err(Error::Shape);
            }
            for (c, o) in cols.iter_mut().zip(
                core::iter::once(&q.main)
                    .chain(&q.fixed)
                    .chain(&q.aux)
                    .chain([&q.quotient])
                    .chain(&q.fri),
            ) {
                c.push(o);
            }
        }
        let mut out = Vec::new();
        self.write_header(&mut out);
        for (tree, col) in trees.iter().zip(cols) {
            tree.encode::<E>(&col, &mut out)?;
        }
        Ok(out)
    }
    /// Checks the wire, nonce and commitments. Call verify for the AIR and FRI checks.
    pub fn from_multiproof_bytes<A: Air<E>>(
        air: &A,
        key: &Key<H>,
        public: &[Fp],
        mut bytes: &[u8],
    ) -> Result<Self> {
        key.prefix_ext::<A, E>()?;
        let mut proof = Self {
            main: H::read(&mut bytes)?,
            aux: (A::AUX_COLS > 0).then(|| H::read(&mut bytes)).transpose()?,
            quotient: H::read(&mut bytes)?,
            ood: extensions(&mut bytes, ood_len_ext::<A, E>())?,
            fri: profile::<E>(key.n, key.params)?
                .folds()
                .iter()
                .map(|_| H::read(&mut bytes))
                .collect::<Result<_>>()?,
            final_poly: extensions(&mut bytes, key.params.final_len)?,
            nonce: u64::from_be_bytes(take(&mut bytes)?),
            queries: vec![],
        };
        let mut cols = proof
            .trees(air, key, public)?
            .iter()
            .map(|t| t.decode::<E>(&mut bytes).map(Vec::into_iter))
            .collect::<Result<Vec<_>>>()?;
        if !bytes.is_empty() {
            return Err(Error::Shape);
        }
        for _ in 0..key.params.queries {
            let mut row = cols.iter_mut().map(|c| c.next().unwrap());
            proof.queries.push(Query {
                main: row.next().unwrap(),
                fixed: key.root.and_then(|_| row.next()),
                aux: proof.aux.and_then(|_| row.next()),
                quotient: row.next().unwrap(),
                fri: row.collect(),
            });
        }
        Ok(proof)
    }
}
