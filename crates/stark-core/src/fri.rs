use super::*;
use fft::{Fft, horner, parallel, unshift};

#[derive(Clone, Copy)]
pub struct Round {
    size: usize,
    k: usize,
    offset: Fp,
}
pub fn rounds(n: usize, p: Params) -> Vec<Round> {
    let mut list = Vec::new();
    let mut degree = n;
    let mut offset = W;
    while degree > p.final_len {
        let k = p.arity.min(degree / p.final_len);
        list.push(Round {
            size: degree * p.blowup,
            k,
            offset,
        });
        degree /= k;
        offset = offset.pow(k as u64);
    }
    list
}
impl Round {
    fn count(self) -> usize {
        self.size / self.k
    }
    fn group(self, data: &[Fp3], i: usize) -> [Fp3; 4] {
        let mut group = [Fp3::ZERO; 4];
        for (j, v) in group[..self.k].iter_mut().enumerate() {
            *v = data[i + j * self.count()];
        }
        group
    }
    fn row(self, data: &[Fp3], i: usize) -> Vec<Fp> {
        self.group(data, i)[..self.k]
            .iter()
            .flat_map(|x| x.0)
            .collect()
    }
    fn point(self, i: usize) -> Fp {
        self.offset * root(self.size).pow(i as u64)
    }
    fn fold(self, inv: &Fft, mut group: [Fp3; 4], beta: Fp3, inverse_x: Fp) -> Fp3 {
        inv.apply(&mut group[..self.k]);
        horner(&group[..self.k], beta.mul_base(inverse_x))
    }
}
pub struct Layer<H: StarkHasher> {
    tree: Tree<H>,
    data: Vec<Fp3>,
    round: Round,
}
impl<H: StarkHasher> Layer<H> {
    pub fn root(&self) -> H::Digest {
        self.tree.root()
    }
    pub fn open(&self, i: usize) -> Opening<H> {
        let base = i % self.round.count();
        Opening {
            row: self.round.row(&self.data, base),
            path: self.tree.open(base).unwrap(),
        }
    }
}
pub fn commit<H: StarkHasher>(
    t: &mut H::Transcript,
    mut data: Vec<Fp3>,
    p: Params,
) -> Result<(Vec<Layer<H>>, Vec<Fp3>)> {
    let mut layers = Vec::new();
    let mut offset = W;
    for r in rounds(data.len() / p.blowup, p) {
        let mut hashes = vec![H::hash_leaf(&[]); r.count()];
        parallel(&mut hashes, |i, d| *d = H::hash_leaf(&r.row(&data, i)));
        let tree = Tree::<H>::from_hashes(hashes).unwrap();
        t.absorb_digest(tree.root());
        let beta = t.squeeze_fp3();
        let inv = Fft::new(r.k, true);
        let mut next = vec![Fp3::ZERO; r.count()];
        let ratio = root(r.size).inv().unwrap();
        let initial = r.offset.inv().unwrap();
        fft::chunks(&mut next, |start, part| {
            let mut inverse_x = initial * ratio.pow(start as u64);
            for (j, v) in part.iter_mut().enumerate() {
                *v = r.fold(&inv, r.group(&data, start + j), beta, inverse_x);
                inverse_x *= ratio;
            }
        });
        layers.push(Layer {
            tree,
            data,
            round: r,
        });
        data = next;
        offset = offset.pow(r.k as u64);
    }
    Fft::new(data.len(), true).apply(&mut data);
    if data[p.final_len..].iter().any(|&x| x != Fp3::ZERO) {
        return Err(Error::Fri);
    }
    data.truncate(p.final_len);
    unshift(&mut data, offset);
    for &v in &data {
        t.absorb_fp3(v);
    }
    Ok((layers, data))
}
pub fn verify<H: StarkHasher>(
    proof: &Proof<H>,
    steps: &[(Round, Fp3)],
    q: &Query<H>,
    i: usize,
    mut value: Fp3,
) -> Result<()> {
    if q.fri.len() != steps.len() {
        return Err(Error::Shape);
    }
    let mut point = Fp::ONE;
    for ((&(r, beta), &d), opening) in steps.iter().zip(&proof.fri).zip(&q.fri) {
        let base = i % r.count();
        opening.check(d, 3 * r.k, base, r.count())?;
        let mut group = [Fp3::ZERO; 4];
        for (dst, &v) in group.iter_mut().zip(opening.row.as_chunks::<3>().0) {
            *dst = Fp3(v);
        }
        if group[(i % r.size) / r.count()] != value {
            return Err(Error::Fri);
        }
        let x = r.point(base);
        value = r.fold(&Fft::new(r.k, true), group, beta, x.inv().unwrap());
        point = x.pow(r.k as u64);
    }
    if horner(&proof.final_poly, Fp3::lift(point)) != value {
        return Err(Error::Fri);
    }
    Ok(())
}

#[test]
fn fold_matches_coefficient_grouping() {
    for k in [2, 4] {
        let round = Round {
            size: 32,
            k,
            offset: W,
        };
        let coeff: Vec<_> = (0..16u32)
            .map(|i| Fp3([Fp::from(i), Fp::ONE, Fp::from(7 * i)]))
            .collect();
        let beta = Fp3([W, Fp::ONE, Fp::ONE]);
        let folded: Vec<_> = coeff.chunks(k).map(|part| horner(part, beta)).collect();
        let data: Vec<_> = (0..32)
            .map(|i| horner(&coeff, Fp3::lift(round.point(i))))
            .collect();
        for i in 0..round.count() {
            let x = round.point(i);
            let result = round.fold(
                &Fft::new(k, true),
                round.group(&data, i),
                beta,
                x.inv().unwrap(),
            );
            assert_eq!(result, horner(&folded, Fp3::lift(x.pow(k as u64))));
        }
    }
}
