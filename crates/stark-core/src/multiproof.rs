//! Wire codec for fixed byte digests (K384 and K320). Transcript order is restored after expanding each tree.
//! Positions and lengths are implicit. Sorting occurs after the coset rotation
//! or FRI reduction, so two draws can share a leaf in a later round.
use super::*;
use alloc::collections::BTreeMap;
#[cfg(test)]
use pq_hash::K384;

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    let (v, rest) = bytes.split_first_chunk().ok_or(Error::Shape)?;
    *bytes = rest;
    Ok(*v)
}
fn extensions<E: ExtField>(bytes: &mut &[u8], len: usize) -> Result<Vec<E>> {
    (0..len).map(|_| E::read(bytes)).collect()
}
struct TreeSpec<const N: usize> {
    root: [u8; N],
    width: usize,
    size: usize,
    ids: Vec<usize>,
}

/// Shared tree payload for authenticated openings in ascending leaf order.
pub(crate) fn encode_layer<H: StarkHasher>(
    depth: u32,
    mut layer: BTreeMap<usize, &Opening<H>>,
    out: &mut Vec<u8>,
) {
    for o in layer.values() {
        out.extend(o.row.iter().flat_map(|x| x.to_be_bytes()));
    }
    for h in 0..depth as usize {
        let mut next = BTreeMap::new();
        for (&i, &o) in &layer {
            if !layer.contains_key(&(i ^ 1)) {
                H::encode(o.path.siblings[h], out);
            }
            next.insert(i / 2, o);
        }
        layer = next;
    }
}

impl<const N: usize> TreeSpec<N> {
    // Encode leaves followed by only missing siblings, in ascending order at each level.
    fn encode<H: StarkHasher<Digest = [u8; N]>>(
        &self,
        openings: &[&Opening<H>],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let mut layer = BTreeMap::new();
        for (&id, &o) in self.ids.iter().zip(openings) {
            o.check(self.root, self.width, id, self.size)?;
            if let Some(prev) = layer.insert(id, o)
                && (prev.row != o.row || prev.path.siblings != o.path.siblings)
            {
                return Err(Error::Merkle);
            }
        }
        encode_layer(self.size.ilog2(), layer, out);
        Ok(())
    }
    fn decode<H: StarkHasher<Digest = [u8; N]>>(
        &self,
        bytes: &mut &[u8],
    ) -> Result<Vec<Opening<H>>> {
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
            layer.insert(i, H::hash_leaf(&o.row));
        }
        for h in 0..self.size.ilog2() {
            let mut next = BTreeMap::new();
            for i in layer.keys().copied().collect::<Vec<_>>() {
                if let alloc::collections::btree_map::Entry::Vacant(e) = layer.entry(i ^ 1) {
                    e.insert(take(bytes)?);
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
#[test]
fn streamed_payload_matches_k384_codec() {
    let rows: Vec<_> = (0..64u32).map(|i| vec![Fp::from(i), W]).collect();
    let full = Tree::<K384>::new(&rows).unwrap();
    let spec = TreeSpec {
        root: full.root(),
        width: 2,
        size: rows.len(),
        ids: vec![63, 23, 0, 1, 23, 8, 24, 7],
    };
    let openings: Vec<_> = spec
        .ids
        .iter()
        .map(|&i| Opening {
            row: rows[i].clone(),
            path: full.open(i).unwrap(),
        })
        .collect();
    let mut expected = Vec::new();
    spec.encode(&openings.iter().collect::<Vec<_>>(), &mut expected)
        .unwrap();
    let stream =
        merkle_stream::StreamingMerkleTree::<K384>::commit(spec.size, 3, |i| &rows[i]).unwrap();
    let payload = stream.multiproof(&spec.ids, |i| &rows[i]).unwrap();
    assert_eq!(payload, expected);
    let mut input = payload.as_slice();
    let decoded = spec.decode::<K384>(&mut input).unwrap();
    assert!(input.is_empty());
    for (got, want) in decoded.iter().zip(openings) {
        assert_eq!(got.row, want.row);
        assert_eq!(got.path.siblings, want.path.siblings);
    }
}

impl<const N: usize, H: StarkHasher<Digest = [u8; N]>, E: ExtField> Proof<H, E>
where
    H::Transcript: ExtTranscript<E>,
{
    fn trees<A: Air<E>>(&self, air: &A, key: &Key<H>, public: &[Fp]) -> Result<Vec<TreeSpec<N>>> {
        let p = key.params;
        let (mut t, _) = key.start::<A, E>(air, public, self.main)?;
        if !p.dedup_queries
            || self.aux.is_some() != (A::AUX_COLS != 0)
            || self.ood.len() != ood_len_ext::<A, E>()
            || self.fri.len() != fri::rounds(key.n, p).len()
            || self.final_poly.len() != p.final_len
        {
            return Err(Error::Shape);
        }
        if let Some(d) = self.aux {
            t.absorb_digest(d);
        }
        E::squeeze(&mut t);
        ood_point::<E, _>(&mut t, self.quotient);
        t.absorb_ext_slice(&self.ood);
        E::squeeze(&mut t);
        E::squeeze(&mut t);
        for &d in &self.fri {
            t.absorb_digest(d);
            E::squeeze(&mut t);
        }
        t.absorb_ext_slice(&self.final_poly);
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
            trees.push(trace(d, E::LIMBS * A::AUX_COLS, key.n));
        }
        trees.push(trace(self.quotient, E::LIMBS * (A::MAX_DEGREE - 1), key.n));
        let mut degree = key.n;
        for &root in &self.fri {
            let k = p.arity.min(degree / p.final_len);
            degree /= k;
            let size = degree * p.blowup;
            trees.push(TreeSpec {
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
            tree.encode(&col, &mut out)?;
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
            main: take(&mut bytes)?,
            aux: (A::AUX_COLS > 0).then(|| take(&mut bytes)).transpose()?,
            quotient: take(&mut bytes)?,
            ood: extensions(&mut bytes, ood_len_ext::<A, E>())?,
            fri: fri::rounds(key.n, key.params)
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
            .map(|t| t.decode::<H>(&mut bytes).map(Vec::into_iter))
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
