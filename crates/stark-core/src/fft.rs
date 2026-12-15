use super::*;
use pq_field::TWO_ADIC_GENERATORS;

pub fn root(n: usize) -> Fp {
    TWO_ADIC_GENERATORS[n.ilog2() as usize]
}

pub trait Scalar: Field + Send + Sync {
    fn scale(self, v: Fp) -> Self;
    fn weighted(self, weight: Fp3) -> Fp3;
    fn append(self, out: &mut Vec<Fp>);
}
impl Scalar for Fp {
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
    #[cfg(feature = "std")]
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
pub struct Fft {
    twiddle: Vec<Fp>,
    normalization: Option<Fp>,
}
impl Fft {
    pub fn new(n: usize, inverse: bool) -> Self {
        let mut g = root(n);
        if inverse {
            g = g.inv().unwrap();
        }
        let mut twiddle = vec![Fp::ONE; n];
        for i in 1..n.ilog2() {
            let half = 1 << i;
            let step = g.pow((n / (2 * half)) as u64);
            for j in half + 1..2 * half {
                twiddle[j] = twiddle[j - 1] * step;
            }
        }
        Self {
            twiddle,
            normalization: inverse.then(|| Fp::from(n as u32).inv().unwrap()),
        }
    }
    pub fn apply<F: Scalar>(&self, v: &mut [F]) {
        let n = v.len();
        debug_assert_eq!(n, self.twiddle.len());
        if n == 1 {
            return;
        }
        for i in 0..n {
            let j = i.reverse_bits() >> (usize::BITS - n.ilog2());
            if i < j {
                v.swap(i, j);
            }
        }
        for i in 0..n.ilog2() {
            let h = 1 << i;
            for block in v.chunks_exact_mut(2 * h) {
                let (l, r) = block.split_at_mut(h);
                for ((a, b), &w) in l.iter_mut().zip(r).zip(&self.twiddle[h..2 * h]) {
                    let t = b.scale(w);
                    *b = *a - t;
                    *a = *a + t;
                }
            }
        }
        if let Some(s) = self.normalization {
            for x in v {
                *x = x.scale(s);
            }
        }
    }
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
pub type Columns<F> = Vec<Vec<F>>;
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
    let factors: Vec<_> = (0..fft.twiddle.len())
        .map(|_| {
            let x = power;
            power *= shift;
            x
        })
        .collect();
    out.resize_with(cols.len(), Vec::new);
    parallel(out, |j, col| {
        col.clear();
        col.extend(cols[j].iter().zip(&factors).map(|(&x, &s)| x.scale(s)));
        fft.apply(col);
    });
}
/// Natural index i = coset + B * row. Commit in coset order.
pub fn position(i: usize, n: usize, b: usize) -> usize {
    (i % b) * n + i / b
}
pub fn commit<H: StarkHasher, F: Scalar>(
    cols: &[Vec<F>],
    n: usize,
    b: usize,
    offset: Fp,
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
                *h = H::hash_leaf(&row);
            }
        });
        shift *= step;
    }
    Tree::<H>::from_hashes(leaves).unwrap()
}
pub fn open<H: StarkHasher, F: Scalar>(
    tree: &Tree<H>,
    cols: &[Vec<F>],
    i: usize,
    b: usize,
    offset: Fp,
) -> Opening<H> {
    let n = cols[0].len();
    let x = offset * root(n * b).pow(i as u64);
    let mut row = Vec::new();
    for col in cols {
        col.iter()
            .rev()
            .fold(F::default(), |v, &c| v.scale(x) + c)
            .append(&mut row);
    }
    Opening {
        row,
        path: tree.open(position(i, n, b)).unwrap(),
    }
}
