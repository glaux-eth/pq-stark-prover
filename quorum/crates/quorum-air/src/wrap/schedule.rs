//! Slot j routes the output of permutation j into permutation j+1.
//! Query controls repeat every 256 slots. The other selectors are sparse
//! public polynomials on the 8192 phase-three points.
//!
//! The query table has the following ranges (half-open).
//! * 0..7 segment start, leaf head, continuation, path, first edge,
//!   index weight and root check
//! * 7..25 root, padding mask and required padding, six words each
//! * 25..61 two sets of six cubic DEEP weights
//! * 61..65 extension row, DEEP check, FRI check and last fold
//! * 65 fixed root, 66..70 data pairs, 70..72 butterfly levels,
//!   72..76 round selectors, 76 short group, 77 lane stride, 78 square
//!
//! Sparse columns carry activation, index, point and three final limbs.
use super::*;
use quorum_zk::{Budget, CHUNKS, Layer};

pub const Q: usize = 79;
pub const S: usize = 6;
pub const K: usize = 30;
pub const RESIDUALS: usize = 116;
const STRIDE: usize = Budget::L2_QUERY_STRIDE;
pub const T: usize = L1bSchedule::FP3_V051.reserved_slots();
pub fn ext(p: &[Fp], i: usize) -> Fp3 {
    Fp3(p[i..i + 3].try_into().unwrap())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LeafHead {
    SaltedPrefix,
    CapacityLane6,
}

/// Static L2 opening geometry. Only Fp3 v0.5.1 drives the live AIR and witness.
#[derive(Clone, Copy, Debug)]
pub struct L1bSchedule {
    pub period: usize,
    pub params: Params,
    main: usize,
    limbs: usize,
    head: LeafHead,
}

impl L1bSchedule {
    pub const FP3_V051: Self = Self {
        period: L1B_PERIOD,
        params: L1_PARAMS,
        main: L1B_MAIN,
        limbs: 3,
        head: LeafHead::SaltedPrefix,
    };

    /// Pre-flight only. Widen four registers in each of two arithmetic lanes
    /// (docs/fp4-profile-spec.md). The domain tag initializes capacity lane 6
    /// on the first payload block. This assumes a future binding of index,
    /// width and salt without the separate six-word Fp3 prefix permutation.
    pub const FP4_V060: Self = Self {
        period: 16_384,
        params: Params {
            blowup: 64,
            queries: 49,
            grinding: 24,
            arity: 8,
            final_len: 129,
            dedup_queries: false,
        },
        main: L1B_MAIN + 2 * 4,
        limbs: 4,
        head: LeafHead::CapacityLane6,
    };

    pub(super) fn layout(self, capacity: Capacity) -> Vec<(usize, usize)> {
        // Doubling the period and the unmasked final length together retains
        // the pinned fold product. C128 ends at 128 rows without a fifth tree.
        self.layout_with_folds(capacity, Layer::L1b(capacity.zk_capacity()).folds())
    }

    fn layout_with_folds(self, capacity: Capacity, folds: &[usize]) -> Vec<(usize, usize)> {
        let mut n = capacity.m() * self.period;
        let depth = |rows: usize| (rows * self.params.blowup).ilog2() as usize;
        let mut trees = vec![
            (self.main, depth(n)),
            (L1B_FIXED, depth(self.period)),
            (self.limbs * L1B_AUX, depth(n)),
            (self.limbs * (CHUNKS + 1), depth(n)),
        ];
        for &arity in folds {
            n /= arity;
            trees.push((self.limbs * arity, depth(n)));
        }
        assert_eq!(n + 1, self.params.final_len);
        trees
    }

    /// Count the segment start, optional non-fixed heads, padded six-word
    /// payload blocks, authentication paths and one root check per tree.
    fn count_slots(self, trees: &[(usize, usize)]) -> usize {
        let mut slots = 1;
        for (tree, &(words, depth)) in trees.iter().enumerate() {
            slots += usize::from(tree != 1 && self.head == LeafHead::SaltedPrefix);
            slots += words / 6 + 1 + depth + 1;
        }
        slots
    }

    pub fn slots(self, capacity: Capacity) -> usize {
        self.count_slots(&self.layout(capacity))
    }

    /// Whole windows are reserved even when the last slots are idle.
    pub const fn reserved_slots(self) -> usize {
        self.params.queries * STRIDE
    }
}

pub struct Table {
    pub q: Vec<[Fp; Q]>,
    pub s: Vec<[Fp; S]>,
    pub constants: [Fp; K],
    pub slots: usize,

    cache: Vec<[Fp; Q]>,
    sparse: Vec<[Fp; S]>,
    index: Vec<(u64, usize)>,
}
fn cubic(v: &mut [Fp], i: usize, x: Fp3) {
    v[i..i + 3].copy_from_slice(&x.0);
}
#[derive(Default)]
pub struct L1Derived {
    pub z: Fp3,
    pub rho: Fp3,
    pub linear: Fp3,
    pub eta: Fp3,
    pub beta: [Fp3; 4],
    pub draws: [u32; 28],
}
impl Table {
    pub(super) fn new<const M: usize>(p: &[Fp; CONTEXT], d: &L1Derived) -> Result<Self> {
        let key = l1b_key::<M>()?;
        let mut q = vec![[Fp::ZERO; Q]; STRIDE];
        let mut s = vec![[Fp::ZERO; S]; 8192];
        let capacity = Capacity::from_m(M)?;
        let layer = Layer::L1b(capacity.zk_capacity());
        let schedule = L1bSchedule::FP3_V051;
        let layout = schedule.layout(capacity);
        if schedule.count_slots(&layout) > STRIDE {
            return Err(Error::Parameters);
        }
        let fold_product = layer.folds().iter().product::<usize>();
        let rho = d.rho;
        let mut weights = [Fp3::ONE; L1B_OOD];
        for i in 1..L1B_OOD {
            weights[i] = weights[i - 1] * rho;
        }
        let mut constants = [Fp::ZERO; K];
        let z = d.z;
        cubic(&mut constants, 0, z);
        cubic(&mut constants, 3, z.mul_base(root(key.n)));
        cubic(&mut constants, 6, d.linear);
        cubic(&mut constants, 27, d.eta);
        let openings = cubic_words(&p[OOD_START..FINAL_START]);
        let (current, shifted) = openings.split_at(CURRENT_OPENINGS);
        let horner = |values: &[Fp3]| values.iter().rev().fold(Fp3::ZERO, |a, &v| a * rho + v);
        cubic(&mut constants, 9, horner(current));
        cubic(
            &mut constants,
            12,
            weights[CURRENT_OPENINGS] * horner(shifted),
        );
        for (j, &b) in d.beta.iter().enumerate() {
            cubic(&mut constants, 15 + 3 * j, b);
        }
        let mut next = [Fp3::ZERO; CURRENT_OPENINGS];
        for (i, &j) in QuorumL1bAir::<M>::NEXT_COLS.iter().enumerate() {
            next[j] = weights[CURRENT_OPENINGS + i];
        }
        let mut r = 1;
        q[0][0] = Fp::ONE;
        for (tree, &(len, depth)) in layout.iter().enumerate() {
            // q4 marks a prefix on head rows and M on continuation rows.
            // q5 carries tag - 1 on heads. q77 is free on path rows.
            if tree != 1 {
                let tag = crate::leaf_domain(layer, tree)?.tag();
                q[r][1] = Fp::ONE;
                q[r][4] = Fp::ONE;
                q[r][5] = Fp::from(tag - 1);
                q[r][14] = Fp::ONE;
                q[r][20] = fp(len as u64);
                r += 1;
            }
            let start = r;
            for j in (0..=len).step_by(6) {
                let a = &mut q[r];
                a[if j == 0 && tree == 1 { 1 } else { 2 }] = Fp::ONE;
                for k in 0..6 {
                    if j + k >= len {
                        a[13 + k] = Fp::ONE;
                        a[19 + k] = fp((j + k == len) as u64);
                    } else if tree == 3 && j == 24 {
                        a[4] = Fp::ONE;
                    } else if tree < 4 {
                        let l = [0, L1B_MAIN, L1B_AUX_START, L1B_AUX_START + L1B_AUX][tree];
                        if tree < 2 || k % 3 == 0 {
                            let col = l + if tree < 2 { j + k } else { (j + k) / 3 };
                            cubic(a, 25 + 3 * k, weights[col]);
                            cubic(a, 43 + 3 * k, next[col]);
                        }
                    }
                }
                if tree >= 2 {
                    a[61] = Fp::ONE;
                }
                r += 1;
            }
            for h in 0..depth {
                q[r][3] = Fp::ONE;
                if tree != 1 {
                    q[r][77] = fp(1 << h);
                }
                q[r][4] = fp((h == 0) as u64);
                q[r][5] = fp(1 << if tree < 4 { (h + 6) % depth } else { h });
                r += 1;
            }
            q[r][6] = Fp::ONE;
            let digest = match tree {
                0 => &p[..6],
                1 => &key.root.unwrap()[..],
                2 => &p[6..12],
                3 => &p[12..18],
                _ => &p[18 + 6 * (tree - 4)..24 + 6 * (tree - 4)],
            };
            q[r][7..13].copy_from_slice(digest);
            if tree == 3 {
                q[r][62] = Fp::ONE;
            }
            if tree >= 4 {
                q[r][63] = Fp::ONE;
            }
            if tree + 1 == layout.len() {
                q[r][64] = Fp::ONE;
            }
            if tree == 1 {
                q[r][65] = Fp::ONE;
            }
            if tree >= 4 {
                let short = len == 12;
                let pairs = len / 6;
                let last = start + pairs + usize::from(!short);
                for i in 0..pairs {
                    q[start + i][66 + if short { 2 * i + 1 } else { i }] = Fp::ONE;
                }
                if !short {
                    q[last - 1][70] = Fp::ONE;
                }
                q[last][71] = Fp::ONE;
                for row in &mut q[start..=last] {
                    row[72 + tree - 4] = Fp::ONE;
                    row[76] = fp(short as u64);
                }
                q[r][77] = fp(1 << depth);
                for row in &mut q[last..last + if short { 2 } else { 3 }] {
                    row[78] = Fp::ONE;
                }
            }
            for (j, &draw) in d.draws.iter().enumerate() {
                let base = STRIDE * j;
                let id = u64::from(draw);
                if tree == 0 {
                    let x = W * root(key.n * L1_PARAMS.blowup).pow(id);
                    let point = x.pow(fold_product as u64);
                    let last = (0..L1_PARAMS.final_len).rev().fold(Fp3::ZERO, |a, i| {
                        a.mul_base(point) + ext(p, FINAL_START + 3 * i)
                    });
                    s[base][0] = Fp::ONE;
                    s[base][1] = fp(id);
                    s[base][2] = x;
                    cubic(&mut s[base], 3, last);
                } else if tree == 1 {
                    s[base + r][1] = fp(id % (1 << depth));
                }
            }
            r += 1;
        }
        Ok(Self {
            q,
            s,
            constants,
            slots: r,

            cache: vec![],
            sparse: vec![],
            index: vec![],
        })
    }
}

fn square_n<F: Field>(mut x: F, n: u32) -> F {
    for _ in 0..n {
        x = x * x;
    }
    x
}
fn coefficients<const N: usize>(table: &[[Fp; N]]) -> Vec<Vec<Fp>> {
    let inv = Fft::new(table.len(), true);
    (0..N)
        .map(|j| {
            let mut v = table.iter().map(|r| r[j]).collect::<Vec<_>>();
            inv.apply(&mut v);
            v
        })
        .collect()
}
fn expand<const N: usize>(table: &[[Fp; N]]) -> Vec<[Fp; N]> {
    let size = table.len() * 64;
    let fft = Fft::new(size, false);
    let mut out = vec![[Fp::ZERO; N]; size];
    let shift = (W * root(ROWS).inv().unwrap().pow(3)).pow((8192 / table.len()) as u64);
    for (i, mut col) in coefficients(table).into_iter().enumerate() {
        let mut u = Fp::ONE;
        for v in &mut col {
            *v *= u;
            u *= shift;
        }
        col.resize(size, Fp::ZERO);
        fft.apply(&mut col);
        for (r, v) in out.iter_mut().zip(col) {
            r[i] = v;
        }
    }
    out
}
fn interpolate<F: Field, const N: usize>(table: &[[Fp; N]], x: F) -> [F; N] {
    let cols = coefficients(table);
    core::array::from_fn(|i| {
        cols[i]
            .iter()
            .rev()
            .fold(F::default(), |a, &v| a * x + F::lift(v))
    })
}
impl Table {
    pub fn cache(&mut self) {
        self.cache = expand(&self.q);
        self.sparse = expand(&self.s);
        let g = root(ROWS * 16);
        let mut x = W;
        for i in 0..ROWS * 16 {
            self.index.push((x.as_u64(), i));
            x *= g;
        }
        self.index.sort_unstable();
    }
    pub fn eval<F: Field>(&self, x: F) -> ([F; 4], [F; Q], [F; S]) {
        let u = square_n(x, 13);
        let phase = core::array::from_fn(|i| {
            let a = u * F::lift(root(4).inv().unwrap().pow(i as u64));
            (F::lift(Fp::ONE) + a) * (F::lift(Fp::ONE) + a * a) * F::lift(fp(4).inv().unwrap())
        });
        if let Some(v) = x.as_base()
            && let Ok(i) = self.index.binary_search_by_key(&v.as_u64(), |a| a.0)
        {
            let j = self.index[i].1;
            return (
                phase,
                self.cache[j % 16384].map(F::lift),
                self.sparse[j].map(F::lift),
            );
        }
        let x = x * F::lift(root(ROWS).inv().unwrap().pow(3));
        (
            phase,
            interpolate(&self.q, square_n(x, 5)),
            interpolate(&self.s, x),
        )
    }
}
type Triple<F> = [F; 3];
fn triple<F: Field>(v: &[F], i: usize) -> Triple<F> {
    v[i..i + 3].try_into().unwrap()
}
fn add<F: Field>(a: Triple<F>, b: Triple<F>) -> Triple<F> {
    core::array::from_fn(|i| a[i] + b[i])
}
fn sub<F: Field>(a: Triple<F>, b: Triple<F>) -> Triple<F> {
    core::array::from_fn(|i| a[i] - b[i])
}
fn mul<F: Field>([a, b, c]: Triple<F>, [x, y, z]: Triple<F>) -> Triple<F> {
    let t = b * z + c * y;
    [
        a * x + t + t,
        a * y + b * x + c * z + c * z,
        a * z + b * y + c * x,
    ]
}
fn scale<F: Field>(a: Triple<F>, v: F) -> Triple<F> {
    a.map(|x| x * v)
}
// Only the first four trees contribute to DEEP.
pub(super) fn contributions<F: Field>(data: [F; 6], q: &[F]) -> [Triple<F>; 2] {
    [25, 43].map(|start| {
        let mut sum = [F::default(); 3];
        for (i, &word) in data.iter().enumerate() {
            sum = add(sum, scale(triple(q, start + 3 * i), word));
        }
        for i in [0, 3] {
            let high = [F::default(), q[61] * data[i + 1], q[61] * data[i + 2]];
            sum = add(sum, mul(high, triple(q, start + 3 * i)));
        }
        sum
    })
}

fn butterfly<F: Field>(lo: Triple<F>, hi: Triple<F>, r: Triple<F>) -> Triple<F> {
    add(add(lo, hi), mul(sub(lo, hi), r))
}

pub fn evaluate<F: Field>(
    f: &Frame<'_, F>,
    phase: [F; 4],
    q: &[F],
    s: &[F],
    k: &[F],
    mut emit: impl FnMut(F),
) {
    let c = f.current;
    let n = f.next;
    p2w12_4row::eval(c, n, phase, &mut emit);
    let one = F::lift(Fp::ONE);
    let t = phase[3];
    let active = c[42];
    let gate = t * active;
    let bit = c[53];
    let out = &c[24..36];
    let data = core::array::from_fn(|i| n[i] - q[2] * out[i]);
    emit(n[18] - active - t * (s[0] - q[0] * active));
    emit(bit * (one - bit));
    emit(n[19] - c[43] - gate * (q[3] * q[5] * bit - q[6] * c[43]) + t * q[0] * c[43]);
    let proj = c[69];
    emit(
        n[44] - proj + t * q[0] * proj
            - gate * (q[1] * q[4] * (data[0] - proj) - q[3] * q[77] * bit),
    );
    emit(gate * q[6] * proj);
    // Path bits already range-check the low index. The checked lane
    // bits supply the high part removed by this round.
    let id = c[54];
    let x = c[55];
    let [b0, b1, b2] = triple(c, 59);
    let two = one + one;
    let lane = b0 + two * (b1 + two * b2);
    emit(gate * (q[6] * c[43] - (q[6] - q[65]) * id + q[6] * q[77] * lane - q[65] * s[1]));
    emit(n[29] - id - t * (q[0] * (s[1] - id) + q[63] * (c[43] - id)));
    emit(n[30] - x - t * (s[2] - q[0] * x + q[78] * (x * x - x)));
    for i in 0..3 {
        emit(n[31 + i] - c[56 + i] - t * (s[3 + i] - q[0] * c[56 + i]));
    }
    // A round begins just after the DEEP check or the previous root.
    let load = t * (q[62] + q[63]);
    for i in 0..3 {
        let v = c[59 + i];
        emit(v * (one - v));
        emit((one - load) * (n[34 + i] - v));
    }
    emit(t * q[76] * b2);
    let inv = c[68];
    emit((one - load) * (n[43] - inv));
    let g = F::lift(root(8));
    let g2 = g * g;
    let omega = g + q[76] * (g2 - g);
    let omega2 = g2 + q[76] * (F::default() - one - g2);
    let twist = (one + b0 * (omega - one)) * (one + b1 * (omega2 - one)) * (one - two * b2);
    // inv = root(k)^lane / x. Cross multiplication avoids an extra wire.
    emit(gate * (q[66] + q[76] * q[67]) * (x * inv - twist));
    for i in 0..6 {
        emit(gate * (q[13 + i] * data[i] - q[19 + i]));
        emit(
            gate * (q[1] * (n[6 + i] - if i == 0 { one + q[5] } else { F::default() })
                + q[2] * (n[6 + i] - out[6 + i])),
        );
        let digest = out[i] + (one - q[4]) * c[36 + i];
        emit(gate * q[3] * (n[i] + bit * (n[6 + i] - n[i]) - digest));
        emit(gate * (q[6] * (out[i] + c[36 + i]) - q[7 + i]));
    }
    let a = triple(c, 44);
    let b = triple(c, 47);
    let e = triple(c, 50);
    let en = triple(n, 26);
    let [da, db] = contributions(data, q);
    let x = [x, F::default(), F::default()];
    let u = sub(x, triple(k, 0));
    let v = sub(x, triple(k, 3));
    // Cross multiply the two DEEP denominators. The point is in the
    // base field and z has a nonzero quadratic coefficient.
    let deep = sub(
        mul(mul(u, v), sub(en, triple(c, 62))),
        mul(
            mul(triple(k, 27), add(x, triple(k, 6))),
            add(mul(sub(a, triple(k, 9)), v), mul(sub(b, triple(k, 12)), u)),
        ),
    );
    let beta = (0..4).fold([F::default(); 3], |v, j| {
        add(v, scale(triple(k, 15 + 3 * j), q[72 + j]))
    });
    let ratio = scale(beta, inv);
    let square = mul(ratio, ratio);
    let first = triple(c, 62);
    let second = triple(c, 65);
    let lo = triple(&data, 0);
    let hi = triple(&data, 3);
    let selected = add(lo, scale(sub(hi, lo), b0));
    let low = one - b1;
    let high = one - b2;
    let which = high * (q[66] * low + q[67] * (b1 + q[76] * (low - b1)))
        + b2 * (q[68] * low + q[69] * b1)
        + q[76] * q[69] * b1;
    let gi = F::lift(root(8).inv().unwrap());
    let gi2 = gi * gi;
    // The short group uses slots 1 and 3. The second butterfly
    // level of an eight-element group also uses the fourth root.
    let u = one + q[69] * (one - q[76]) * (gi2 - one);
    let v = gi + (q[76] + q[70]) * (gi2 - gi);
    let r = add(scale(ratio, u * (q[68] + q[69])), scale(square, q[70]));
    let left = add(scale(first, q[68] + q[70]), scale(a, q[69]));
    let right = add(scale(second, q[68] + q[70]), scale(b, q[69]));
    let f0 = butterfly(left, add(scale(lo, q[68] + q[69]), scale(a, q[70])), r);
    let f1 = butterfly(
        right,
        add(scale(hi, q[68] + q[69]), scale(b, q[70])),
        scale(r, v),
    );
    let last_ratio = add(scale(square, q[76]), scale(mul(first, first), one - q[76]));
    let last = scale(
        butterfly(a, b, last_ratio),
        F::lift(fp(8).inv().unwrap()) * (one + q[76]),
    );
    for i in 0..3 {
        let reset = t * q[0] + gate * (q[62] + q[63]);
        let ab = q[69] + q[70];
        emit(
            n[20 + i] - a[i] + reset * a[i]
                - gate
                    * (da[i]
                        + q[67] * (lo[i] - a[i])
                        + ab * (f0[i] - a[i])
                        + q[71] * (last[i] - a[i])),
        );
        emit(
            n[23 + i] - b[i] + reset * b[i]
                - gate * (db[i] + q[67] * (hi[i] - b[i]) + ab * (f1[i] - b[i])),
        );
        emit(
            n[37 + i] - first[i] + gate * q[64] * first[i]
                - gate
                    * ((q[66] + q[2] * q[4]) * (lo[i] - first[i])
                        + q[68] * (f0[i] - first[i])
                        + q[70] * (square[i] - first[i])),
        );
        emit(
            n[40 + i] - second[i] + gate * q[64] * second[i]
                - gate * (q[66] * (hi[i] - second[i]) + q[68] * (f1[i] - second[i])),
        );
        emit((one - reset) * (en[i] - e[i]) + t * q[0] * en[i] + gate * q[63] * (en[i] - a[i]));
        emit(gate * q[62] * deep[i]);
        emit(gate * which * (selected[i] - e[i]));
        emit(gate * q[64] * (a[i] - c[56 + i]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_fp4_windows_fit_every_capacity() {
        let schedule = L1bSchedule::FP4_V060;
        assert_eq!(schedule.period, 16_384);
        assert_eq!(schedule.head, LeafHead::CapacityLane6);
        assert_eq!(schedule.params.final_len, 129);
        for (m, slots) in [(4, 215), (16, 244), (32, 253)] {
            let capacity = Capacity::from_m(m).unwrap();
            let used = schedule.slots(capacity);
            assert_eq!(used, slots, "M={m}");
            assert!(used <= STRIDE);
            let folds = Layer::L1b(capacity.zk_capacity()).folds();
            let degree = quorum_zk::Degree::new(
                m * schedule.period,
                schedule.params.queries,
                folds.iter().product(),
            )
            .unwrap();
            assert_eq!(degree.final_len(folds), Ok(schedule.params.final_len));
        }
        assert_eq!(
            schedule.layout(Capacity::C128),
            [
                (193, 25),
                (59, 20),
                (28, 25),
                (36, 25),
                (32, 22),
                (32, 19),
                (32, 16),
                (32, 13)
            ]
        );
    }

    #[test]
    fn squeeze_l2_reserves_whole_windows() {
        let schedule = L1bSchedule::FP4_V060;
        let slots = (1 << 15) / 2; // Two rows per Squeeze-L2 permutation.
        assert_eq!(slots, 16_384);
        assert_eq!((schedule.params.queries, STRIDE), (49, 256));
        assert_eq!(schedule.reserved_slots(), 12_544);
        assert!(schedule.reserved_slots() <= slots);
        assert_eq!(slots - schedule.reserved_slots(), 3_840);
    }

    #[test]
    fn uncompacted_fp4_exceeds_the_periodic_stride() {
        let compact = L1bSchedule::FP4_V060;
        let capacity = Capacity::C128;
        let prefixed = L1bSchedule {
            head: LeafHead::SaltedPrefix,
            ..compact
        };
        assert_eq!(prefixed.slots(capacity), compact.slots(capacity) + 7);

        let mut original = prefixed;
        original.params.final_len = 65;
        let mut folds = Layer::L1b(capacity.zk_capacity()).folds().to_vec();
        folds.push(2);
        let trees = original.layout_with_folds(capacity, &folds);
        assert_eq!(trees.last(), Some(&(8, 12)));
        let used = original.count_slots(&trees);
        assert_eq!(used, prefixed.slots(capacity) + 16);
        assert_eq!(used, 276);
        assert!(used > STRIDE);
    }
}
