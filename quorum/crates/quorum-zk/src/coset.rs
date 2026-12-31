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
// A physical chunk is exactly one coset, and a retained group is an aligned
// part of one. Keep the FFT plan and column buffers for this pass only,
// including when opening a cached fixed tree.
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

    /// Evaluate every column on one coset.
    fn evaluate(&mut self, id: usize) {
        let shift = self.offset * self.step.pow(id as u64);
        coset(self.cols, &self.fft, shift, &mut self.values);
    }

    /// Hash `count` consecutive leaves of the evaluated coset, from physical
    /// index `start`, into an empty buffer.
    fn hash<H: LeafHasher>(&self, start: usize, count: usize, hashes: &mut Vec<H::Digest>) {
        let first = start % self.n;
        hashes.resize(count, H::hash_leaf(&[]));
        let run = |base: usize, part: &mut [H::Digest]| {
            let mut row = Vec::with_capacity(self.cols.len() * size_of::<F>() / size_of::<Fp>());
            for (i, h) in part.iter_mut().enumerate() {
                row.clear();
                append_row(&self.values, first + base + i, &mut row);
                *h = self.key.map_or_else(
                    || H::hash_leaf(&row),
                    |k| {
                        k.hash::<H>((start + base + i) as u32, &row)
                            .expect("checked profile")
                    },
                );
            }
        };
        // One retained group is too little work to pay for thread spawns.
        if count > 1 << GROUP_BITS {
            chunks(hashes, run);
        } else {
            run(0, hashes);
        }
    }
}

const GROUP_BITS: u32 = 4;
/// Leaves per retained group, as a power of two. Retaining the levels above
/// 16-leaf groups costs about one sixteenth of the full tree. At low blowup the draws
/// touch about half of the cosets, so this avoids most of the hashing in the
/// second pass. The L2 profiles touch only a few cosets out of 512 or more,
/// and keep just the coset roots to preserve their memory bound.
fn group_bits(n: usize, b: usize) -> u32 {
    if b <= 64 && n * b <= 1 << 24 {
        GROUP_BITS.min(n.ilog2())
    } else {
        n.ilog2()
    }
}

pub fn commit<H: LeafHasher, F: Scalar>(
    cols: &[Vec<F>],
    n: usize,
    b: usize,
    offset: Fp,
    key: Option<&LeafKey>,
) -> Result<StreamingMerkleTree<H>> {
    commit_grouped(cols, n, b, offset, key, group_bits(n, b))
}

fn commit_grouped<H: LeafHasher, F: Scalar>(
    cols: &[Vec<F>],
    n: usize,
    b: usize,
    offset: Fp,
    key: Option<&LeafKey>,
    group_bits: u32,
) -> Result<StreamingMerkleTree<H>> {
    let mut pass = Cosets::new(cols, n, b, offset, key);
    StreamingMerkleTree::<H>::commit_grouped(n * b, n.ilog2(), group_bits, |start, hashes| {
        pass.evaluate(start / n);
        pass.hash::<H>(start, n, hashes);
        Ok(())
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
    let mut evaluated = None;
    let paths = tree.open_chunks(&indices, |start, hashes, slots| {
        // Groups arrive in ascending order, so each touched coset is
        // evaluated once even when several of its groups are opened.
        let id = start / n;
        if evaluated != Some(id) {
            pass.evaluate(id);
            evaluated = Some(id);
        }
        pass.hash::<H>(start, tree.group_len(), hashes);
        for &slot in slots {
            append_row(&pass.values, indices[slot] % n, &mut rows[slot]);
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

    // The reference tree retains coset roots only and replays whole cosets.
    #[test]
    fn retained_groups_match_whole_coset_replay() {
        fn check<H: LeafHasher, E: ExtField>(layer: Layer) {
            let (n, b) = (64usize, 8);
            let mut rng = ProofRng::from_seed(layer, 3, [0x71; 32]);
            let salted = rng.leaves_ext::<E>(Oracle::Main).unwrap();
            let cols: Columns<Fp> = (0..salted.domain().width())
                .map(|c| {
                    (0..n + 3)
                        .map(|i| Fp::from((c * 67 + i + 1) as u32))
                        .collect()
                })
                .collect();
            // Repeats, neighbours, several groups of one coset, and both ends.
            let ids = [n * b - 1, 0, 3, 3 + b, 3, b, 3 + 40 * b, 0, n * b - 1];
            for key in [Some(&salted), None] {
                let plain = commit_grouped::<H, _>(&cols, n, b, W, key, n.ilog2()).unwrap();
                let expected = open_many(&plain, &cols, &ids, b, W, key).unwrap();
                for bits in [0, 1, GROUP_BITS, 5] {
                    let tree = commit_grouped::<H, _>(&cols, n, b, W, key, bits).unwrap();
                    assert_eq!(tree.root(), plain.root());
                    assert_eq!(
                        tree.retained_bytes(),
                        (2 * ((n * b) >> bits) - 1) * size_of::<H::Digest>()
                    );
                    let openings = open_many(&tree, &cols, &ids, b, W, key).unwrap();
                    assert_eq!(openings.len(), expected.len());
                    for (got, want) in openings.iter().zip(&expected) {
                        assert_eq!(got.salt, want.salt);
                        assert_eq!(got.row, want.row);
                        assert_eq!(got.path.siblings, want.path.siblings);
                    }
                }
            }
        }
        check::<K384, Fp4>(Layer::L2);
        check::<K320, Fp4>(Layer::SingleStatementL2);
        check::<Poseidon2W12, Fp3>(Layer::L0);
        check::<Poseidon2W12, Fp4>(Layer::L1a);
        check::<Poseidon2K384, Fp4>(Layer::L1b(Capacity::C16));
    }

    #[test]
    fn only_low_blowup_profiles_retain_groups() {
        fn retains<E: ExtField>(layer: Layer) -> bool {
            let n = layer.degree_ext::<E>().n();
            group_bits(n, layer.blowup_ext::<E>()) == GROUP_BITS
        }
        for layer in [
            Layer::L0,
            Layer::L1a,
            Layer::L1b(Capacity::C16),
            Layer::L1b(Capacity::C64),
        ] {
            assert!(retains::<Fp3>(layer) && retains::<Fp4>(layer), "{layer:?}");
        }
        // The documented memory bound of the outer profiles stays intact.
        assert!(!retains::<Fp3>(Layer::L2));
        for layer in [
            Layer::L2,
            Layer::Fp4Compact128,
            Layer::Fp4Compact128V2,
            Layer::SingleStatementL2,
            Layer::L1b(Capacity::C128),
        ] {
            assert!(!retains::<Fp4>(layer), "{layer:?}");
        }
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
