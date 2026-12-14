use super::*;
use fft::{Transform, powers, root, scale};
use merkle::Tree;

#[derive(Clone, Copy)]
pub struct Round {
    pub layer: u8,
    pub size: usize,
    pub arity: usize,
    pub offset: Fp,
}
pub fn rounds(n: usize, b: usize) -> Vec<Round> {
    let mut list = Vec::new();
    let mut degree = n;
    let mut offset = W;
    while degree > 16 {
        let arity = if degree >= 256 {
            16
        } else if degree >= 128 {
            8
        } else {
            4
        };
        list.push(Round {
            layer: 2 + list.len() as u8,
            size: degree * b,
            arity,
            offset,
        });
        degree /= arity;
        offset = offset.pow(arity as u64);
    }
    list
}
impl Round {
    pub fn count(self) -> usize {
        self.size / self.arity
    }
    pub fn indices(self, q: &[usize]) -> Vec<usize> {
        let mut ids: Vec<_> = q.iter().map(|&i| i % self.count()).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
    fn group(self, data: &[Fp2], i: usize) -> [Fp2; 16] {
        let mut values = [Fp2::ZERO; 16];
        for (j, v) in values[..self.arity].iter_mut().enumerate() {
            *v = data[i + j * self.count()];
        }
        values
    }
    fn encode(self, data: &[Fp2], i: usize) -> Vec<u8> {
        encode(&self.group(data, i)[..self.arity])
    }
    pub fn challenge(self, t: &mut KeccakTranscript, hash: Digest) -> Fp2 {
        t.absorb(6, &hash).unwrap();
        t.challenge_fp2(19, self.layer)
    }
    pub fn next_offset(self) -> Fp {
        self.offset.pow(self.arity as u64)
    }
}

pub fn interpolate(inv: &Transform, values: &mut [Fp2], point: Fp2) -> Fp2 {
    inv.apply(values);
    horner(values, point)
}
pub struct Layer {
    round: Round,
    data: Vec<Fp2>,
    tree: Tree,
}
impl Layer {
    pub fn open(&self, q: &[usize], out: &mut Vec<u8>) {
        self.tree.open(
            &self.round.indices(q),
            |i| self.round.encode(&self.data, i),
            out,
        );
    }
}

#[cfg(test)]
pub enum Fault {
    Fixed,
    FirstFold,
    FinalPolynomial,
}

pub fn commit(
    mut data: Vec<Fp2>,
    rounds: &[Round],
    b: usize,
    t: &mut KeccakTranscript,
    out: &mut Vec<u8>,
    #[cfg(test)] fault: Option<Fault>,
) -> Vec<Layer> {
    let mut layers = Vec::new();
    for &r in rounds {
        let tree = Tree::new(r.layer, r.count(), |i| r.encode(&data, i));
        out.extend(tree.root());
        let beta = r.challenge(t, tree.root());
        let xs = powers(
            r.offset.inv().unwrap(),
            root(r.size).inv().unwrap(),
            r.count(),
        );
        let inv = Transform::new(r.arity, true);
        let mut next = vec![Fp2::ZERO; r.count()];
        parallel(&mut next, |i, v| {
            let mut group = r.group(&data, i);
            *v = interpolate(&inv, &mut group[..r.arity], scale(beta, xs[i]));
        });
        #[cfg(test)]
        if layers.is_empty() && matches!(fault, Some(Fault::FirstFold)) {
            // Shift the entire next polynomial by one before committing it.
            // Every query sees the mismatch and later folds retain their degree bound.
            assert_eq!(r.arity, 16);
            assert!(rounds.len() > 1);
            for v in &mut next {
                *v += Fp2::ONE;
            }
        }
        layers.push(Layer {
            round: r,
            data,
            tree,
        });
        data = next;
    }
    let size = data.len();
    Transform::new(size, true).apply(&mut data);
    let offset = rounds.last().unwrap().next_offset();
    data.truncate(size / b);
    for (x, w) in data
        .iter_mut()
        .zip(powers(Fp::ONE, offset.inv().unwrap(), size / b))
    {
        *x = scale(*x, w);
    }
    #[cfg(test)]
    if matches!(fault, Some(Fault::FinalPolynomial)) {
        // Change the constant term before transcript absorption and grinding.
        data[0] += Fp2::ONE;
    }
    let bytes = encode(&data);
    t.absorb(7, &bytes).unwrap();
    out.extend(bytes);
    layers
}

pub fn check(
    input: &mut Reader,
    rounds: &[Round],
    commits: &[(Digest, Fp2)],
    q: &[usize],
    mut expected: Vec<Fp2>,
    poly: &[Fp2],
) -> Result<()> {
    for (&r, &(hash, beta)) in rounds.iter().zip(commits) {
        let ids = r.indices(q);
        let leaves = merkle::read(input, hash, r.layer, r.count(), 16 * r.arity, &ids)?;
        let inv = Transform::new(r.arity, true);
        for (&i, want) in q.iter().zip(&mut expected) {
            let base = i % r.count();
            let mut values =
                Reader(&leaves[ids.binary_search(&base).unwrap()]).extensions(r.arity)?;
            if values[i % r.size / r.count()] != *want {
                return Err(Error::Fri);
            }
            let x = r.offset * root(r.size).pow(base as u64);
            *want = interpolate(&inv, &mut values, scale(beta, x.inv().unwrap()));
        }
    }
    let r = *rounds.last().unwrap();
    for (&i, v) in q.iter().zip(expected) {
        let x = r.next_offset() * root(r.count()).pow(i as u64);
        if horner(poly, Fp2::lift(x)) != v {
            return Err(Error::Fri);
        }
    }
    Ok(())
}

#[test]
fn folds_match_coefficient_splitting() {
    // Directly evaluate sum_j beta^j P_j(x^a) for P(X) = sum_j X^j P_j(X^a).
    let beta = Fp2([Fp::from(53), Fp::from(41)]);
    let x = W * root(256).pow(13);
    for a in [4, 8, 16] {
        let poly: Vec<_> = (1..=3 * a)
            .map(|i| Fp2([Fp::from(i as u32), Fp::ONE]))
            .collect();
        let mut group: Vec<_> = (0..a)
            .map(|i| horner(&poly, Fp2::lift(x * root(a).pow(i as u64))))
            .collect();
        let expected = poly.chunks(a).rev().fold(Fp2::ZERO, |acc, block| {
            scale(acc, x.pow(a as u64)) + horner(block, beta)
        });
        assert_eq!(
            interpolate(
                &Transform::new(a, true),
                &mut group,
                scale(beta, x.inv().unwrap())
            ),
            expected
        );
    }
}
