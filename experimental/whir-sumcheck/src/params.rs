//! Finite interactive error accounting. See README for the argument and sources.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub log_size: u8,
    pub log_blowup: u8,
    pub digest: u8,
    pub target: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct Layer {
    pub size: usize,
    pub width: usize,
    pub rows: usize,
    pub queries: usize,
    pub limb_bytes: usize,
    pub agreement: usize,
    pub list: u128,
    pub exceptions: u128,
}

// Upper bounds in units of 2^-240. Each factor is a small numerator over
// a power of two. Products fit in 256 + 32 bits, including the carry.
#[derive(Default, Clone, Copy)]
struct Bound([u64; 4]);
impl Bound {
    const ONE: Self = Self([0, 0, 0, 1 << 48]);
    fn scale(&mut self, n: usize, d: usize) {
        debug_assert!(d.is_power_of_two() && d > 1);
        let mut carry = (d - 1) as u128;
        for x in &mut self.0 {
            let v = *x as u128 * n as u128 + carry;
            *x = v as u64;
            carry = v >> 64;
        }
        assert!(carry < d as u128);
        let s = d.trailing_zeros();
        for x in self.0.iter_mut().rev() {
            let next = *x;
            *x = (*x >> s) | ((carry as u64) << (64 - s));
            carry = next as u128;
        }
    }
    fn add(&mut self, b: Self) {
        let mut carry = 0u128;
        for (x, y) in self.0.iter_mut().zip(b.0) {
            let t = *x as u128 + y as u128 + carry;
            *x = t as u64;
            carry = t >> 64;
        }
        assert_eq!(carry, 0);
    }
    fn bits(self) -> f64 {
        let units = self
            .0
            .into_iter()
            .rev()
            .fold(0., |s, x| s * 2f64.powi(64) + x as f64);
        240. - units.log2()
    }
    fn below(self, bits: u8) -> bool {
        let shift = 240 - bits as usize;
        self.0[shift / 64 + 1..].iter().all(|&x| x == 0) && self.0[shift / 64] < 1 << (shift % 64)
    }
}

impl Params {
    pub fn header(self) -> [u8; 4] {
        [self.log_size, self.log_blowup, self.digest, self.target]
    }
    pub fn valid(self) -> bool {
        (15..=20).contains(&self.log_size)
            && matches!(self.log_blowup, 2 | 3)
            && matches!(self.digest, 32 | 40 | 48)
            && matches!(self.target, 128 | 160)
    }
    pub fn layers(self) -> Vec<Layer> {
        assert!(self.valid());
        let mut layers = Vec::new();
        let mut left = self.log_size;
        while left > 1 {
            let k = (left - 1).min(4);
            let size = 1usize << left;
            let width = 1usize << k;
            let b = if layers.is_empty() {
                self.log_blowup
            } else {
                2 + 2 * layers.len() as u8
            };
            let dim = size / width;
            let rows = dim << b;
            let queries = (2 * (self.target as usize + 3)).div_ceil(b as usize);
            let d = dim - 1;
            // A = ceil(sqrt(n*(D+1))). Thus m <= max(D+1,3)
            // by rationalizing sqrt(D)/(2*(sqrt(D+1)-sqrt(D))).
            let agreement = (rows * dim - 1).isqrt() + 1;
            let list = (rows * (agreement - d) / (agreement * agreement - rows * d)) as u128;
            let twice_t = 2 * dim.max(3) as u128 + 1;
            let exceptions = ((rows as u128).pow(2) * twice_t.pow(3)).div_ceil(3 * d as u128);
            layers.push(Layer {
                size,
                width,
                rows,
                queries,
                limb_bytes: if layers.is_empty() { 8 } else { 32 },
                agreement,
                list,
                exceptions,
            });
            left -= k;
        }
        layers
    }
    pub fn johnson_bits(self) -> f64 {
        let mut total = Bound::default();
        let mut numerator = 0;
        let mut previous = 0;
        for l in self.layers() {
            let mut query = Bound::ONE;
            for _ in 0..l.queries {
                query.scale(l.agreement - 1, l.rows);
            }
            total.add(query);
            // OOD separation, random combination, and binary folds.
            numerator += l.list * (l.list - 1) / 2 * (l.size - 1) as u128;
            numerator += l.list * (previous + 3);
            numerator += l.width.ilog2() as u128 * (l.exceptions + 3 * l.list);
            previous = l.queries as u128;
        }
        // Both |F| and the OOD sampling set have > 2^255 elements.
        let units = numerator.div_ceil(1 << 15);
        total.add(Bound([units as u64, (units >> 64) as u64, 0, 0]));
        assert!(total.below(self.target));
        total.bits()
    }
    /// Exact expectation under uniform independent query draws, evaluated in f64.
    pub fn expected_bytes(self) -> f64 {
        self.size_with(|n, q| n as f64 * (1. - (1. - 1. / n as f64).powi(q as i32)))
    }

    /// Maximum over all possible draws. The row payload exceeds the digest
    /// size, so increasing occupancy at any height cannot reduce the total.
    pub fn max_bytes(self) -> usize {
        self.size_with(|n, q| n.min(q) as f64) as usize
    }

    fn size_with(self, occupancy: impl Fn(usize, usize) -> f64) -> f64 {
        let h = self.digest as f64;
        let mut bytes = 64.; // terminal pair
        for (i, l) in self.layers().into_iter().enumerate() {
            if i != 0 {
                bytes += h + 32.;
            } // root and OOD answer
            bytes += (8 + 128 * l.width.ilog2()) as f64;
            let occupied = |n| occupancy(n, l.queries);
            bytes += occupied(l.rows) * (l.width * l.limb_bytes) as f64;
            let mut n = l.rows;
            while n > 1 {
                bytes += h * (2. * occupied(n / 2) - occupied(n));
                n /= 2;
            }
        }
        bytes
    }
}
