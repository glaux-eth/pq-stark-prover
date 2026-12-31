use super::*;
use pq_field::TWO_ADIC_GENERATORS;

pub fn root(n: usize) -> Fp {
    TWO_ADIC_GENERATORS[n.ilog2() as usize]
}

pub trait Scalar: Field + Send + Sync {
    fn scale(self, v: Fp) -> Self;
    fn append(self, out: &mut Vec<Fp>);
}
impl Scalar for Fp {
    fn scale(self, v: Fp) -> Self {
        self * v
    }
    fn append(self, out: &mut Vec<Fp>) {
        out.push(self)
    }
}
pub fn parallel<T: Send>(out: &mut [T], f: impl Fn(usize, &mut T) + Sync) {
    chunks(out, |start, part| {
        for (j, item) in part.iter_mut().enumerate() {
            f(start + j, item)
        }
    })
}
/// Shorter slices always run on the calling thread.
const MIN_PARALLEL: usize = 4;
#[cfg(feature = "std")]
pub fn workers() -> usize {
    std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(16)
}
pub fn chunks<T: Send>(out: &mut [T], run: impl Fn(usize, &mut [T]) + Sync) {
    #[cfg(feature = "std")]
    if out.len() >= MIN_PARALLEL {
        return chunks_on(out, workers(), run);
    }
    run(0, out);
}
/// Split into at most `workers` contiguous parts, one thread each.
#[cfg(feature = "std")]
pub fn chunks_on<T: Send>(out: &mut [T], workers: usize, run: impl Fn(usize, &mut [T]) + Sync) {
    if workers <= 1 || out.is_empty() {
        return run(0, out);
    }
    let run = &run;
    let chunk = out.len().div_ceil(workers);
    std::thread::scope(|s| {
        for (i, part) in out.chunks_mut(chunk).enumerate() {
            s.spawn(move || run(i * chunk, part));
        }
    });
}
/// Evaluate every item, in parallel when possible. Results keep input order.
pub fn map<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> U + Sync) -> Vec<U> {
    let mut out: Vec<Option<U>> = items.iter().map(|_| None).collect();
    parallel(&mut out, |i, slot| *slot = Some(f(&items[i])));
    out.into_iter()
        .map(|v| v.expect("every slot is filled"))
        .collect()
}
fn bit_reverse<F>(v: &mut [F]) {
    let shift = usize::BITS - v.len().ilog2();
    for i in 0..v.len() {
        let j = i.reverse_bits() >> shift;
        if i < j {
            v.swap(i, j);
        }
    }
}
#[inline]
fn butterflies<F: Scalar>(l: &mut [F], r: &mut [F], twiddle: &[Fp]) {
    for ((a, b), &w) in l.iter_mut().zip(r).zip(twiddle) {
        let t = b.scale(w);
        *b = *a - t;
        *a = *a + t;
    }
}
/// Smallest block worth a thread in a split transform.
#[cfg(feature = "std")]
const MIN_BLOCK_BITS: u32 = 14;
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
    /// Transform on the calling thread, for use inside column-parallel passes.
    pub fn apply<F: Scalar>(&self, v: &mut [F]) {
        debug_assert_eq!(v.len(), self.twiddle.len());
        if v.len() == 1 {
            return;
        }
        bit_reverse(v);
        self.stages(v);
        if let Some(s) = self.normalization {
            for x in v {
                *x = x.scale(s);
            }
        }
    }
    /// Same output as [`Self::apply`], split over threads when the transform is
    /// large. Call it outside other parallel passes to avoid nested spawns.
    pub fn apply_threaded<F: Scalar>(&self, v: &mut [F]) {
        #[cfg(feature = "std")]
        {
            let tasks = (v.len() >> MIN_BLOCK_BITS).min(1 << workers().ilog2());
            if tasks > 1 {
                return self.apply_split(v, tasks);
            }
        }
        self.apply(v);
    }
    /// One of `columns` transforms in a [`parallel`] pass, which stays on the
    /// calling thread when there are too few columns.
    fn apply_column<F: Scalar>(&self, v: &mut [F], columns: usize) {
        if columns < MIN_PARALLEL {
            self.apply_threaded(v);
        } else {
            self.apply(v);
        }
    }
    /// All butterfly stages within one bit-reversed block. The twiddles of a
    /// stage depend only on its half-width, so any aligned block can run alone.
    fn stages<F: Scalar>(&self, v: &mut [F]) {
        for i in 0..v.len().ilog2() {
            let h = 1 << i;
            for block in v.chunks_exact_mut(2 * h) {
                let (l, r) = block.split_at_mut(h);
                butterflies(l, r, &self.twiddle[h..2 * h]);
            }
        }
    }
    /// Run the stages inside `tasks` blocks independently, then split each
    /// remaining stage into `tasks` equal runs of disjoint butterflies.
    #[cfg(feature = "std")]
    fn apply_split<F: Scalar>(&self, v: &mut [F], tasks: usize) {
        let n = v.len();
        debug_assert_eq!(n, self.twiddle.len());
        debug_assert!(tasks.is_power_of_two() && 2 * tasks <= n);
        bit_reverse(v);
        let block = n / tasks;
        std::thread::scope(|s| {
            for part in v.chunks_exact_mut(block) {
                s.spawn(move || self.stages(part));
            }
        });
        let run = block / 2;
        let mut h = block;
        while h < n {
            let twiddle = &self.twiddle[h..2 * h];
            std::thread::scope(|s| {
                for pair in v.chunks_exact_mut(2 * h) {
                    let (l, r) = pair.split_at_mut(h);
                    for ((l, r), w) in l
                        .chunks_exact_mut(run)
                        .zip(r.chunks_exact_mut(run))
                        .zip(twiddle.chunks_exact(run))
                    {
                        s.spawn(move || butterflies(l, r, w));
                    }
                }
            });
            h *= 2;
        }
        if let Some(s) = self.normalization {
            chunks_on(v, tasks, |_, part| {
                for x in part {
                    *x = x.scale(s);
                }
            });
        }
    }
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
pub type Columns<F> = Vec<Vec<F>>;
pub fn interpolate<F: Scalar>(cols: &mut Columns<F>, n: usize) -> Result<()> {
    if cols.iter().any(|c| c.len() != n) {
        return Err(Error::Shape);
    }
    let fft = Fft::new(n, true);
    let columns = cols.len();
    parallel(cols, |_, col| fft.apply_column(col, columns));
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
        fft.apply_column(col, cols.len());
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

#[cfg(test)]
fn check_transforms<F: Scalar + PartialEq + core::fmt::Debug>(value: impl Fn(u32) -> F) {
    for d in [1u32, 2, 4, 7, 12, 16] {
        let n = 1usize << d;
        let input: Vec<F> = (0..n as u32).map(&value).collect();
        for inverse in [false, true] {
            let fft = Fft::new(n, inverse);
            let mut serial = input.clone();
            fft.apply(&mut serial);
            if d <= 7 {
                // Direct evaluation of the definition.
                let g = if inverse {
                    root(n).inv().unwrap()
                } else {
                    root(n)
                };
                let scale = fft.normalization.unwrap_or(Fp::ONE);
                for (i, &v) in serial.iter().enumerate() {
                    assert_eq!(v, horner(&input, F::lift(g.pow(i as u64))).scale(scale));
                }
            }
            #[cfg(feature = "std")]
            for tasks in [1usize, 2, 4, 8, 16] {
                if 2 * tasks <= n {
                    let mut split = input.clone();
                    fft.apply_split(&mut split, tasks);
                    assert_eq!(split, serial, "n={n} inverse={inverse} tasks={tasks}");
                }
            }
            let mut threaded = input.clone();
            fft.apply_threaded(&mut threaded);
            assert_eq!(threaded, serial, "n={n} inverse={inverse}");
        }
    }
}
#[test]
fn split_transforms_match_serial() {
    use pq_field::Fp4;
    // Mix small values with values next to the modulus.
    let word = |i: u32| {
        if i.is_multiple_of(3) {
            -Fp::from(i)
        } else {
            Fp::from(i).pow(5) + W
        }
    };
    check_transforms(word);
    check_transforms(|i| Fp3([word(i), word(i + 1), word(i + 2)]));
    check_transforms(|i| Fp4([word(i), word(i + 1), word(i + 2), word(i + 3)]));
}
#[test]
fn few_columns_match_single_transforms() {
    let n = 1usize << 15;
    let cols: Columns<Fp> = (1..=5u32)
        .map(|c| (0..n as u32).map(|i| Fp::from(i) * Fp::from(c)).collect())
        .collect();
    let fft = Fft::new(n, false);
    let inverse = Fft::new(n, true);
    for count in [1, 3, 4, 5] {
        let mut out = Vec::new();
        coset(&cols[..count], &fft, W, &mut out);
        let mut coeff = cols[..count].to_vec();
        interpolate(&mut coeff, n).unwrap();
        for (j, col) in cols[..count].iter().enumerate() {
            let mut power = Fp::ONE;
            let mut expected = col.clone();
            for x in &mut expected {
                *x *= power;
                power *= W;
            }
            fft.apply(&mut expected);
            assert_eq!(out[j], expected);
            let mut expected = col.clone();
            inverse.apply(&mut expected);
            assert_eq!(coeff[j], expected);
        }
    }
}
