use super::*;
pub trait Scalar: Field + Send + Sync {
    fn transform(fft: &Fft, v: &mut [Self]);
    fn scale(self, v: Fp) -> Self;
    fn weighted(self, weight: Fp3) -> Fp3;
    fn append(self, out: &mut Vec<Fp>);
}
impl Scalar for Fp {
    fn transform(fft: &Fft, v: &mut [Self]) {
        fft.apply(v)
    }
    fn scale(self, v: Fp) -> Self {
        self * v
    }
    fn weighted(self, weight: Fp3) -> Fp3 {
        weight.mul_base(self)
    }
    fn append(self, out: &mut Vec<Fp>) {
        out.push(self)
    }
}
impl Scalar for Fp3 {
    fn transform(fft: &Fft, v: &mut [Self]) {
        fft.apply(v)
    }
    fn scale(self, v: Fp) -> Self {
        self.mul_base(v)
    }
    fn weighted(self, weight: Fp3) -> Fp3 {
        self * weight
    }
    fn append(self, out: &mut Vec<Fp>) {
        out.extend(self.0)
    }
}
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
pub fn unshift(v: &mut [Fp3], offset: Fp) {
    let mut power = Fp::ONE;
    let step = offset.inv().unwrap();
    for x in v {
        *x = x.mul_base(power);
        power *= step;
    }
}
pub fn interpolate<F: Scalar>(cols: &mut Columns<F>, n: usize) -> Result<()> {
    if cols.iter().any(|c| c.len() != n) {
        return Err(Error::Shape);
    }
    let fft = Fft::new(n, true);
    parallel(cols, |_, col| F::transform(&fft, col));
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
        F::transform(fft, col);
    });
}
/// Natural index i = coset + B * row. Commit in coset order.
pub fn position(i: usize, n: usize, b: usize) -> usize {
    (i % b) * n + i / b
}
pub fn commit<H: LeafHasher, F: Scalar>(
    cols: &[Vec<F>],
    n: usize,
    b: usize,
    offset: Fp,
    key: Option<&LeafKey>,
) -> Tree<H> {
    let fft = Fft::new(n, false);
    let mut buf = Vec::new();
    let mut leaves = Vec::with_capacity(n * b);
    let step = root(n * b);
    let mut shift = offset;
    for _ in 0..b {
        coset(cols, &fft, shift, &mut buf);
        let start = leaves.len();
        leaves.resize(start + n, H::hash_leaf(&[]));
        chunks(&mut leaves[start..], |base, part| {
            let mut row = Vec::with_capacity(cols.len() * core::mem::size_of::<F>() / 8);
            for (i, h) in part.iter_mut().enumerate() {
                row.clear();
                for c in &buf {
                    c[base + i].append(&mut row);
                }
                *h = key.map_or_else(
                    || H::hash_leaf(&row),
                    |k| {
                        k.hash::<H>((start + base + i) as u32, &row)
                            .expect("checked profile")
                    },
                );
            }
        });
        shift *= step;
    }
    Tree::<H>::from_hashes(leaves).unwrap()
}
pub fn open<H: LeafHasher, F: Scalar>(
    tree: &Tree<H>,
    cols: &[Vec<F>],
    i: usize,
    b: usize,
    offset: Fp,
    key: Option<&LeafKey>,
) -> Opening<H> {
    let n = 1usize << cols[0].len().ilog2();
    let x = offset * root(n * b).pow(i as u64);
    let mut row = Vec::new();
    for col in cols {
        col.iter()
            .rev()
            .fold(F::default(), |v, &c| v.scale(x) + c)
            .append(&mut row);
    }
    Opening {
        salt: key.map(|k| k.blinding(position(i, n, b) as u32)),
        row,
        path: tree.open(position(i, n, b)).unwrap(),
    }
}
