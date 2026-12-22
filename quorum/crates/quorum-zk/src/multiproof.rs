//! K384 wire codec. Transcript order is restored after expanding each tree.
//! Positions and lengths are implicit. Sorting occurs after the coset rotation
//! or FRI reduction, so two draws can share a leaf in a later round.
use super::*;
use pq_hash::{K384, k384::Digest384};
use std::collections::BTreeMap;

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    let (v, rest) = bytes.split_first_chunk().ok_or(Error::Shape)?;
    *bytes = rest;
    Ok(*v)
}
fn extensions<E: ExtField>(bytes: &mut &[u8], len: usize) -> Result<Vec<E>> {
    (0..len).map(|_| E::read(bytes)).collect()
}
struct TreeSpec {
    oracle: Oracle,
    root: Digest384,
    width: usize,
    size: usize,
    ids: Vec<usize>,
}
impl TreeSpec {
    // Encode leaves followed by only missing siblings, in ascending order at each level.
    fn encode<E: ExtField>(&self, openings: &[&Opening<K384>], out: &mut Vec<u8>) -> Result<()> {
        let mut layer = BTreeMap::new();
        for (&id, &o) in self.ids.iter().zip(openings) {
            o.authenticate::<E>(Layer::L2, self.oracle, self.root, id, self.size)?;
            if let Some(prev) = layer.insert(id, o)
                && (prev.salt != o.salt
                    || prev.row != o.row
                    || prev.path.siblings != o.path.siblings)
            {
                return Err(Error::Merkle);
            }
        }
        for o in layer.values() {
            out.extend(o.salt.ok_or(Error::Shape)?);
            out.extend(o.row.iter().flat_map(|x| x.to_be_bytes()));
        }
        for h in 0..self.size.ilog2() as usize {
            let mut next = BTreeMap::new();
            for (&i, &o) in &layer {
                if !layer.contains_key(&(i ^ 1)) {
                    out.extend(o.path.siblings[h]);
                }
                next.insert(i / 2, o);
            }
            layer = next;
        }
        Ok(())
    }
    fn decode<E: ExtField>(&self, bytes: &mut &[u8]) -> Result<Vec<Opening<K384>>> {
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
            let salt = take(bytes)?;
            o.salt = Some(salt);
            for _ in 0..self.width {
                o.row
                    .push(Fp::from_be_bytes_checked(take(bytes)?).ok_or(Error::Shape)?);
            }
            layer.insert(
                i,
                LeafDomain::new_ext::<E>(Layer::L2, self.oracle)
                    .map_err(invalid)?
                    .hash::<K384>(i as u32, salt, &o.row)
                    .map_err(invalid)?,
            );
        }
        for h in 0..self.size.ilog2() {
            let mut next = BTreeMap::new();
            for i in layer.keys().copied().collect::<Vec<_>>() {
                if let std::collections::btree_map::Entry::Vacant(e) = layer.entry(i ^ 1) {
                    e.insert(take(bytes)?);
                }
                if i & 1 == 0 || !next.contains_key(&(i / 2)) {
                    next.insert(i / 2, K384::hash_pair(layer[&(i & !1)], layer[&(i | 1)]));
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
impl<E: ExtField> Proof<K384, E>
where
    pq_hash::K384Transcript: ExtTranscript<E>,
{
    fn trees<A: Air<E>>(&self, air: &A, key: &Key<K384>, public: &[Fp]) -> Result<Vec<TreeSpec>> {
        let p = key.params;
        let (mut t, _) = key.start::<A, E>(air, public, self.main)?;
        if !p.dedup_queries
            || self.aux.is_some() != (A::AUX_COLS != 0)
            || self.ood.len() != ood_len_ext::<A, E>()
            || self.fri.len() != Layer::L2.folds().len()
            || self.final_poly.len() != p.final_len
        {
            return Err(Error::Shape);
        }
        if let Some(d) = self.aux {
            t.absorb_digest(d);
        }
        E::squeeze(&mut t);
        Ood::<_, E>::draw(&mut t, Layer::L2, self.quotient).map_err(invalid)?;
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
            trace(Oracle::Main, self.main, A::MAIN_COLS, key.n),
            trace(
                Oracle::Quotient,
                self.quotient,
                (CHUNKS + 1) * E::LIMBS,
                key.n,
            ),
        ];
        let mut size = key.n * p.blowup;
        for (j, &root) in self.fri.iter().enumerate() {
            let k = Layer::L2.folds()[j];
            size /= k;
            trees.push(TreeSpec {
                oracle: Oracle::Fri(j as u8),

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
        key: &Key<K384>,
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
        key: &Key<K384>,
        public: &[Fp],
        mut bytes: &[u8],
    ) -> Result<Self> {
        key.prefix_ext::<A, E>()?;
        let mut proof = Self {
            main: take(&mut bytes)?,
            aux: (A::AUX_COLS > 0).then(|| take(&mut bytes)).transpose()?,
            quotient: take(&mut bytes)?,
            ood: extensions(&mut bytes, ood_len_ext::<A, E>())?,
            fri: Layer::L2
                .folds()
                .iter()
                .map(|_| take(&mut bytes))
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
