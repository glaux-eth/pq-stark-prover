//! K384 wire codec. Transcript order is restored after expanding each tree.
//! Positions and lengths are implicit. Sorting occurs after the coset rotation
//! or FRI reduction, so two draws can share a leaf in a later round.
use super::*;
use alloc::collections::BTreeMap;
use pq_hash::{K384, k384::Digest384};

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    let (v, rest) = bytes.split_first_chunk().ok_or(Error::Shape)?;
    *bytes = rest;
    Ok(*v)
}
fn cubic(bytes: &mut &[u8], len: usize) -> Result<Vec<Fp3>> {
    (0..len)
        .map(|_| Fp3::from_be_192(take(bytes)?).ok_or(Error::Shape))
        .collect()
}
struct TreeSpec {
    root: Digest384,
    width: usize,
    size: usize,
    ids: Vec<usize>,
}
impl TreeSpec {
    // Encode leaves followed by only missing siblings, in ascending order at each level.
    fn encode(&self, openings: &[&Opening<K384>], out: &mut Vec<u8>) -> Result<()> {
        let mut layer = BTreeMap::new();
        for (&id, &o) in self.ids.iter().zip(openings) {
            o.check(self.root, self.width, id, self.size)?;
            if let Some(prev) = layer.insert(id, o)
                && (prev.row != o.row || prev.path.siblings != o.path.siblings)
            {
                return Err(Error::Merkle);
            }
        }
        for o in layer.values() {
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
    fn decode(&self, bytes: &mut &[u8]) -> Result<Vec<Opening<K384>>> {
        let mut leaves = BTreeMap::new();
        for &i in &self.ids {
            leaves.entry(i).or_insert_with(|| Opening {
                row: vec![],
                path: GenericMerkleProof { siblings: vec![] },
            });
        }
        let mut layer = BTreeMap::new();
        for (&i, o) in &mut leaves {
            for _ in 0..self.width {
                o.row
                    .push(Fp::from_be_bytes_checked(take(bytes)?).ok_or(Error::Shape)?);
            }
            layer.insert(i, K384::hash_leaf(&o.row));
        }
        for h in 0..self.size.ilog2() {
            let mut next = BTreeMap::new();
            for i in layer.keys().copied().collect::<Vec<_>>() {
                if let alloc::collections::btree_map::Entry::Vacant(e) = layer.entry(i ^ 1) {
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
impl Proof<K384> {
    fn trees<A: Air>(&self, air: &A, key: &Key<K384>, public: &[Fp]) -> Result<Vec<TreeSpec>> {
        let p = key.params;
        let (mut t, _) = key.start(air, public, self.main)?;
        if !p.dedup_queries
            || self.aux.is_some() != (A::AUX_COLS != 0)
            || self.ood.len() != ood_len::<A>()
            || self.fri.len() != fri::rounds(key.n, p).len()
            || self.final_poly.len() != p.final_len
        {
            return Err(Error::Shape);
        }
        if let Some(d) = self.aux {
            t.absorb_digest(d);
        }
        t.squeeze_fp3();
        ood_point::<K384>(&mut t, self.quotient);
        t.absorb_fp3_slice(&self.ood);
        t.squeeze_fp3();
        t.squeeze_fp3();
        for &d in &self.fri {
            t.absorb_digest(d);
            t.squeeze_fp3();
        }
        t.absorb_fp3_slice(&self.final_poly);
        let ids = key.draws(&mut t, self.nonce)?;
        let trace = |root, width, n| TreeSpec {
            root,
            width,
            size: n * p.blowup,
            ids: ids
                .iter()
                .map(|&i| position(i % (n * p.blowup), n, p.blowup))
                .collect(),
        };
        let mut trees = vec![trace(self.main, A::MAIN_COLS, key.n)];
        if let Some(d) = key.root {
            trees.push(trace(d, A::PREP_COLS, key.period));
        }
        if let Some(d) = self.aux {
            trees.push(trace(d, 3 * A::AUX_COLS, key.n));
        }
        trees.push(trace(self.quotient, 3 * (A::MAX_DEGREE - 1), key.n));
        let mut degree = key.n;
        for &root in &self.fri {
            let k = p.arity.min(degree / p.final_len);
            degree /= k;
            let size = degree * p.blowup;
            trees.push(TreeSpec {
                root,
                width: 3 * k,
                size,
                ids: ids.iter().map(|i| i % size).collect(),
            });
        }
        Ok(trees)
    }
    pub fn to_multiproof_bytes<A: Air>(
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
            tree.encode(&col, &mut out)?;
        }
        Ok(out)
    }
    /// Checks the wire, nonce and commitments. Call verify for the AIR and FRI checks.
    pub fn from_multiproof_bytes<A: Air>(
        air: &A,
        key: &Key<K384>,
        public: &[Fp],
        mut bytes: &[u8],
    ) -> Result<Self> {
        key.prefix::<A>()?;
        let mut proof = Self {
            main: take(&mut bytes)?,
            aux: (A::AUX_COLS > 0).then(|| take(&mut bytes)).transpose()?,
            quotient: take(&mut bytes)?,
            ood: cubic(&mut bytes, ood_len::<A>())?,
            fri: fri::rounds(key.n, key.params)
                .iter()
                .map(|_| take(&mut bytes))
                .collect::<Result<_>>()?,
            final_poly: cubic(&mut bytes, key.params.final_len)?,
            nonce: u64::from_be_bytes(take(&mut bytes)?),
            queries: vec![],
        };
        let mut cols = proof
            .trees(air, key, public)?
            .iter()
            .map(|t| t.decode(&mut bytes).map(Vec::into_iter))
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
