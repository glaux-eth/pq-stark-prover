#![forbid(unsafe_code)]
pub mod params;
mod wire;
use params::{Layer, Params};
use pq_field::{Fp, Fp4 as F, TWO_ADIC_GENERATORS};
use wire::*;

fn bind(table: &mut Vec<F>, r: F) {
    for i in 0..table.len() / 2 {
        let a = table[2 * i];
        table[i] = a + r * (table[2 * i + 1] - a);
    }
    table.truncate(table.len() / 2);
}
pub fn evaluate(mut table: Vec<F>, r: &[F]) -> F {
    assert_eq!(table.len(), 1 << r.len());
    for &x in r {
        bind(&mut table, x);
    }
    table[0]
}
fn univariate(values: &[F], x: F) -> F {
    values.iter().rev().fold(F::ZERO, |s, &y| s * x + y)
}

// Sum f^2 + beta*f^3 + w*f over the remaining Boolean suffix.
// Send coefficients in ascending order, including the redundant linear term.
fn cubic(f: &[F], w: &[F], beta: F) -> [F; 4] {
    let mut p = [F::ZERO; 4];
    for (a, b) in f.as_chunks::<2>().0.iter().zip(w.as_chunks::<2>().0) {
        let (x, d, y, e) = (a[0], a[1] - a[0], b[0], b[1] - b[0]);
        let xx = x * x;
        let dd = d * d;
        let xd = x * d;
        let bx = beta * x;
        let bd = beta * d;
        p[0] = p[0] + xx + bx * xx + x * y;
        p[1] = p[1] + xd + xd + (bx + bx + bx) * xd + x * e + d * y;
        p[2] = p[2] + dd + (bx + bx + bx) * dd + d * e;
        p[3] += bd * dd;
    }
    p
}

pub struct Proof {
    pub statement: Vec<u8>,
    pub bytes: Vec<u8>,
}

/// Retain the oracle and its OOD answer across arbitrary opening points.
pub struct Commitment {
    params: Params,
    table: Vec<F>,
    tree: Tree,
    public: Vec<u8>,
}

pub fn commit(p: Params, input: &[Fp]) -> Commitment {
    let l = p.layers()[0];
    assert_eq!(input.len(), l.size);
    let table: Vec<_> = input.iter().copied().map(F::from).collect();
    let h = p.digest as usize;
    let tree = Tree::new(h, l, &table);
    let mut public = p.header().to_vec();
    public.extend(tree.root());
    let z = Transcript::new(h, &public).draw(true);
    public.extend(univariate(&table, z).to_be_bytes());
    Commitment {
        params: p,
        table,
        tree,
        public,
    }
}

impl Commitment {
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    pub fn open(&self, point: &[F]) -> Proof {
        let p = self.params;
        assert_eq!(point.len(), p.log_size as usize);
        let layers = p.layers();
        let h = p.digest as usize;
        let mut f = self.table.clone();
        let mut statement = self.public.clone();
        for degree in [2, 3] {
            let sum = f.iter().fold(F::ZERO, |s, x| s + x.pow(degree));
            statement.extend(sum.to_be_bytes());
        }
        statement.extend(evaluate(f.clone(), point).to_be_bytes());
        for x in point {
            statement.extend(x.to_be_bytes());
        }
        let mut bytes = vec![];
        let mut tr = Transcript::new(h, &statement[..4 + h]);
        let z = tr.draw(true);
        tr.absorb(&statement[4 + h..]);
        let beta = tr.draw(false);
        // Tensor of the multilinear equality polynomials, least significant bit first.
        let mut weights = vec![F::ZERO; f.len()];
        weights[0] = beta.pow(3);
        for (i, &x) in point.iter().enumerate() {
            let n = 1 << i;
            for j in 0..n {
                let v = weights[j] * x;
                weights[j + n] = v;
                weights[j] -= v;
            }
        }
        add_weights(&mut weights, z, beta * beta);
        let mut current = None;
        for (i, &l) in layers.iter().enumerate() {
            for _ in 0..l.width.ilog2() {
                let poly = cubic(&f, &weights, beta).map(F::to_be_bytes);
                bytes.extend(poly.as_flattened());
                tr.absorb(poly.as_flattened());
                let r = tr.draw(false);
                bind(&mut f, r);
                bind(&mut weights, r);
            }
            // Commit to the new code (or reveal its two terminal coefficients)
            // before selecting any coordinates in the old code.
            let next = layers.get(i + 1).map(|&n| Tree::new(h, n, &f));
            let z = if let Some(t) = &next {
                bytes.extend(t.root());
                tr.absorb(t.root());
                let z = tr.draw(true);
                let y = univariate(&f, z).to_be_bytes();
                bytes.extend(y);
                tr.absorb(&y);
                z
            } else {
                let end = [f[0].to_be_bytes(), f[1].to_be_bytes()];
                bytes.extend(end.as_flattened());
                tr.absorb(end.as_flattened());
                F::ZERO
            };
            let nonce = (0u64..).find(|&n| tr.grind(n)[0] == 0).unwrap();
            tr.0 = tr.grind(nonce);
            bytes.extend(nonce.to_be_bytes());
            let ids = tr.queries(l);
            current
                .as_ref()
                .unwrap_or(&self.tree)
                .open(&ids, &mut bytes);
            if let Some(t) = next {
                current = Some(t);
                let gamma = tr.draw(false);
                add_weights(&mut weights, z, gamma);
                let w = TWO_ADIC_GENERATORS[l.rows.ilog2() as usize];
                let mut factor = gamma;
                for id in ids {
                    factor *= gamma;
                    add_weights(&mut weights, F::from(w.pow(id as u64)), factor);
                }
            }
        }
        Proof { statement, bytes }
    }
}

fn add_weights(w: &mut [F], x: F, mut factor: F) {
    for y in w {
        *y += factor;
        factor *= x;
    }
}

pub fn verify(p: Params, statement: &[u8], proof: &[u8]) -> bool {
    check(p, statement, proof).is_some()
}
fn check(p: Params, statement: &[u8], mut proof: &[u8]) -> Option<()> {
    if !p.valid() || !statement.starts_with(&p.header()) {
        return None;
    }
    let h = p.digest as usize;
    let mut public = &statement[4..];
    let mut root = take(&mut public, h)?.to_vec();
    let mut tr = Transcript::new(h, &statement[..4 + h]);
    let z = tr.draw(true);
    tr.absorb(public);
    let y = field(&mut public)?;
    let (sq, cube, value) = (
        field(&mut public)?,
        field(&mut public)?,
        field(&mut public)?,
    );
    let point = (0..p.log_size)
        .map(|_| field(&mut public))
        .collect::<Option<Vec<_>>>()?;
    if !public.is_empty() {
        return None;
    }
    let beta = tr.draw(false);
    let mut claim = sq + beta * cube + beta * beta * y + beta.pow(3) * value;
    let mut terms = vec![(0, z, beta * beta)];
    let mut r = vec![];
    for l in p.layers() {
        let start = r.len();
        for _ in 0..l.width.ilog2() {
            let mut message = take(&mut proof, 128)?;
            tr.absorb(message);
            let poly = [
                field(&mut message)?,
                field(&mut message)?,
                field(&mut message)?,
                field(&mut message)?,
            ];
            if poly[0] + univariate(&poly, F::ONE) != claim {
                return None;
            }
            let alpha = tr.draw(false);
            claim = univariate(&poly, alpha);
            r.push(alpha);
        }
        let terminal = l.size == 2 * l.width;
        let (z, y, new_root) = if terminal {
            let end = take(&mut proof, 64)?;
            tr.absorb(end);
            let mut pair = end;
            (field(&mut pair)?, field(&mut pair)?, vec![])
        } else {
            let next = take(&mut proof, h)?;
            tr.absorb(next);
            let z = tr.draw(true);
            let y = field(&mut proof)?;
            tr.absorb(&y.to_be_bytes());
            (z, y, next.to_vec())
        };
        tr.0 = tr.grind(u64::from_be_bytes(take(&mut proof, 8)?.try_into().ok()?));
        if tr.0[0] != 0 {
            return None;
        }
        let ids = tr.queries(l);
        let values = authenticate(&mut proof, l, &root, &ids, &r[start..])?;
        if terminal {
            if !proof.is_empty() || values.iter().any(|&(x, v)| z + x * y != v) {
                return None;
            }
            let mut sum = z.square() * (F::ONE + beta * z) + y.square() * (F::ONE + beta * y);
            let eq = r.iter().zip(&point).fold(beta.pow(3), |c, (&a, &b)| {
                c * ((F::ONE - a) * (F::ONE - b) + a * b)
            });
            sum += eq * (z + (y - z) * point[r.len()]);
            for (offset, mut x, mut c) in terms {
                for &a in &r[offset..] {
                    c *= F::ONE + a * (x - F::ONE);
                    x = x.square();
                }
                sum += c * (z + x * y);
            }
            return (sum == claim).then_some(());
        }
        root = new_root;
        let gamma = tr.draw(false);
        let mut factor = F::ONE;
        for (x, v) in std::iter::once((z, y)).chain(values) {
            factor *= gamma;
            claim += factor * v;
            terms.push((r.len(), x, factor));
        }
    }
    None
}

pub fn sample(log_size: u8) -> Vec<Fp> {
    let mut state = 123456789u64;
    (0..1usize << log_size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            Fp::from_u128_reduced(state as u128)
        })
        .collect()
}

pub fn sample_point(log_size: u8) -> Vec<F> {
    sample(7)
        .as_chunks::<4>()
        .0
        .iter()
        .take(log_size as usize)
        .copied()
        .map(F)
        .collect()
}
