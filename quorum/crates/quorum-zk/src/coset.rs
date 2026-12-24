use super::*;
pub fn parallel<T: Send>(out: &mut [T], f: impl Fn(usize, &mut T) + Sync) {
    chunks(out, |start, part| {
        for (j, item) in part.iter_mut().enumerate() {
            f(start + j, item)
        }
    })
}
pub fn chunks<T: Send>(out: &mut [T], run: impl Fn(usize, &mut [T]) + Sync) {
    let run = &run;
    if out.len() >= 4 {
        let n = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(16);
        let chunk = out.len().div_ceil(n);
        std::thread::scope(|s| {
            for (i, part) in out.chunks_mut(chunk).enumerate() {
                s.spawn(move || run(i * chunk, part));
            }
        });
        return;
    }
    run(0, out);
}
pub fn horner<F: Field>(coeff: &[F], x: F) -> F {
    coeff.iter().rev().fold(F::default(), |acc, &c| acc * x + c)
}
pub fn unshift<E: ExtField>(v: &mut [E], offset: Fp) {
    let mut power = Fp::ONE;
    let step = offset.inv().unwrap();
    for x in v {
        *x = x.scale(power);
        power *= step;
    }
}
pub fn interpolate<F: Scalar>(cols: &mut Columns<F>, n: usize) -> Result<()> {
    if cols.iter().any(|c| c.len() != n) {
        return Err(Error::Shape);
    }
    let fft = Fft::new(n, true);
    parallel(cols, |_, col| fft.apply(col));
    Ok(())
}
pub fn coset<F: Scalar>(cols: &[Vec<F>], fft: &Fft, shift: Fp, out: &mut Columns<F>) {
    let mut power = Fp::ONE;
    let factors: Vec<_> = (0..1usize << cols[0].len().ilog2())
        .map(|_| {
            let x = power;
            power *= shift;
            x
        })
        .collect();
    let high = shift.pow(factors.len() as u64);
    out.resize_with(cols.len(), Vec::new);
    parallel(out, |j, col| {
        col.clear();
        col.extend(cols[j].iter().zip(&factors).map(|(&x, &s)| x.scale(s)));
        for (i, &v) in cols[j][factors.len()..].iter().enumerate() {
            col[i] = col[i] + v.scale(high * factors[i]);
        }
        fft.apply(col);
    });
}
/// Natural index i = coset + B * row. Commit in coset order.
pub fn position(i: usize, n: usize, b: usize) -> usize {
    (i % b) * n + i / b
}
// A physical chunk is exactly one coset. Keep the FFT plan and column
// buffers for this pass only, including when opening a cached fixed tree.
struct Cosets<'a, F> {
    cols: &'a [Vec<F>],
    n: usize,
    fft: Fft,
    step: Fp,
    offset: Fp,
    key: Option<&'a LeafKey>,
    values: Columns<F>,
}

fn append_row<F: Scalar>(values: &[Vec<F>], i: usize, row: &mut Vec<Fp>) {
    for col in values {
        col[i].append(row);
    }
}

impl<'a, F: Scalar> Cosets<'a, F> {
    fn new(cols: &'a [Vec<F>], n: usize, b: usize, offset: Fp, key: Option<&'a LeafKey>) -> Self {
        Self {
            cols,
            n,
            fft: Fft::new(n, false),
            step: root(n * b),
            offset,
            key,
            values: Vec::new(),
        }
    }

    fn fill<H: LeafHasher>(&mut self, start: usize, hashes: &mut Vec<H::Digest>) -> Result<()> {
        let shift = self.offset * self.step.pow((start / self.n) as u64);
        coset(self.cols, &self.fft, shift, &mut self.values);
        hashes.resize(self.n, H::hash_leaf(&[]));
        chunks(hashes, |base, part| {
            let mut row = Vec::with_capacity(self.cols.len() * size_of::<F>() / size_of::<Fp>());
            for (i, h) in part.iter_mut().enumerate() {
                row.clear();
                append_row(&self.values, base + i, &mut row);
                *h = self.key.map_or_else(
                    || H::hash_leaf(&row),
                    |k| {
                        k.hash::<H>((start + base + i) as u32, &row)
                            .expect("checked profile")
                    },
                );
            }
        });
        Ok(())
    }
}

pub fn commit<H: LeafHasher, F: Scalar>(
    cols: &[Vec<F>],
    n: usize,
    b: usize,
    offset: Fp,
    key: Option<&LeafKey>,
) -> Result<StreamingMerkleTree<H>> {
    let mut pass = Cosets::new(cols, n, b, offset, key);
    StreamingMerkleTree::<H>::commit_from_chunks(n * b, n.ilog2(), |start, hashes| {
        pass.fill::<H>(start, hashes)
    })
}

pub fn open_many<H: LeafHasher, F: Scalar>(
    tree: &StreamingMerkleTree<H>,
    cols: &[Vec<F>],
    ids: &[usize],
    b: usize,
    offset: Fp,
    key: Option<&LeafKey>,
) -> Result<Vec<Opening<H>>> {
    let n = 1usize << cols[0].len().ilog2();
    let mut pass = Cosets::new(cols, n, b, offset, key);
    let indices: Vec<_> = ids.iter().map(|&i| position(i, n, b)).collect();
    let mut rows = vec![Vec::new(); ids.len()];
    let paths = tree.open_chunks(&indices, |start, hashes, slots| {
        pass.fill::<H>(start, hashes)?;
        for &slot in slots {
            append_row(&pass.values, indices[slot] - start, &mut rows[slot]);
        }
        Ok(())
    })?;
    Ok(indices
        .into_iter()
        .zip(rows)
        .zip(paths)
        .map(|((i, row), path)| Opening {
            salt: key.and_then(|k| k.opening_salt(i as u32)),
            row,
            path,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_field::Fp4;
    use pq_hash::{GenericMerkleTree, K320, K384, Poseidon2K384, Poseidon2W12};

    fn parity<H: LeafHasher, F: Scalar>(cols: Columns<F>, offset: Fp, key: Option<&LeafKey>) {
        let (n, b) = (16, 8);
        let tree = commit::<H, _>(&cols, n, b, offset, key).unwrap();
        // Independent legacy evaluation in natural order, then coset-major storage.
        let row = |id: usize| {
            let x = offset * root(n * b).pow(id as u64);
            let mut row = vec![];
            for col in &cols {
                col.iter()
                    .rev()
                    .fold(F::default(), |v, &c| v.scale(x) + c)
                    .append(&mut row);
            }
            row
        };
        let leaves = (0..n * b)
            .map(|p| {
                let payload = row(p / n + b * (p % n));
                match key {
                    Some(k) => k.hash::<H>(p as u32, &payload).unwrap(),
                    None => H::hash_leaf(&payload),
                }
            })
            .collect();
        let full = GenericMerkleTree::<H>::from_hashes(leaves).unwrap();
        assert_eq!(tree.root(), full.root());
        assert_eq!(tree.retained_bytes(), (2 * b - 1) * size_of::<H::Digest>());
        let ids = [n * b - 1, 0, 3, 3 + b, 3, b, 0, n * b - 1];
        let openings = open_many(&tree, &cols, &ids, b, offset, key).unwrap();
        assert_eq!(openings.len(), ids.len());
        for (id, opening) in ids.into_iter().zip(openings) {
            let p = (id % b) * n + id / b;
            assert_eq!(opening.row, row(id));
            assert_eq!(opening.salt, key.and_then(|k| k.opening_salt(p as u32)));
            assert_eq!(opening.path.siblings, full.open(p).unwrap().siblings);
        }
    }

    fn profile<H: LeafHasher, E: ExtField>(layer: Layer) {
        let mut rng = ProofRng::from_seed(layer, 3, [0x71; 32]);
        let main = rng.leaves_ext::<E>(Oracle::Main).unwrap();
        let base_cols = |width, len| {
            (0..width)
                .map(|c| {
                    (0..len)
                        .map(|i| Fp::from((c * len + i + 1) as u32))
                        .collect()
                })
                .collect()
        };
        parity::<H, _>(base_cols(main.domain().width(), 19), W, Some(&main));
        let (_, fixed, aux, _) = layer.dimensions::<E>();
        if fixed > 0 {
            parity::<H, _>(base_cols(fixed, 16), W.pow(4), None);
        }
        for oracle in [Oracle::Auxiliary, Oracle::Quotient] {
            if aux == 0 && oracle == Oracle::Auxiliary {
                continue;
            }
            let key = rng.leaves_ext::<E>(oracle).unwrap();
            let cols = (0..key.domain().width() / E::LIMBS)
                .map(|c| {
                    (0..19)
                        .map(|i| E::from_fn(|j| Fp::from((c * 100 + i * 4 + j + 1) as u32)))
                        .collect()
                })
                .collect();
            parity::<H, _>(cols, W, Some(&key));
        }
    }

    #[test]
    fn streaming_cosets_match_full_trees() {
        profile::<K384, Fp3>(Layer::L2);
        profile::<K384, Fp4>(Layer::L2);
        profile::<K320, Fp4>(Layer::Fp4Compact128);
        profile::<K320, Fp4>(Layer::Fp4Compact128V2);
        profile::<K320, Fp4>(Layer::SingleStatementL2);
        profile::<Poseidon2W12, Fp3>(Layer::L0);
        profile::<Poseidon2W12, Fp3>(Layer::L1a);
        profile::<Poseidon2K384, Fp4>(Layer::L1b(Capacity::C16));
    }

    #[test]
    fn streaming_rejects_changed_polynomial() {
        let mut cols = vec![vec![Fp::ONE; 19]];
        let tree = commit::<K384, _>(&cols, 16, 8, W, None).unwrap();
        cols[0][18] += Fp::ONE;
        assert_eq!(
            open_many(&tree, &cols, &[7, 0, 7], 8, W, None).unwrap_err(),
            Error::Merkle
        );
    }
}
