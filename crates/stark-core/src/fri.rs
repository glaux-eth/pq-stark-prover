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
    fn group<E: ExtField>(self, data: &[E], i: usize) -> [E; 8] {
        let mut group = [E::ZERO; 8];
        for (j, v) in group[..self.k].iter_mut().enumerate() {
            *v = data[i + j * self.count()];
        }
        group
    }
    fn row<E: ExtField>(self, data: &[E], i: usize) -> Vec<Fp> {
        let mut row = Vec::with_capacity(E::LIMBS * self.k);
        for x in &self.group(data, i)[..self.k] {
            x.append(&mut row);
        }
        row
    }
    fn point(self, i: usize) -> Fp {
        self.offset * root(self.size).pow(i as u64)
    }
    fn fold<E: ExtField>(self, inv: &Fft, mut group: [E; 8], beta: E, inverse_x: Fp) -> E {
        inv.apply(&mut group[..self.k]);
        horner(&group[..self.k], beta.scale(inverse_x))
    }
}
pub struct Layer<H: StarkHasher, E: ExtField> {
    tree: Tree<H>,
    data: Vec<E>,
    round: Round,
}
impl<H: StarkHasher, E: ExtField> Layer<H, E> {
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
type Commitment<H, E> = (Vec<Layer<H, E>>, Vec<E>);

pub fn commit<H: StarkHasher, E: ExtField>(
    t: &mut H::Transcript,
    mut data: Vec<E>,
    p: Params,
) -> Result<Commitment<H, E>>
where
    H::Transcript: ExtTranscript<E>,
{
    let mut layers = Vec::new();
    let mut offset = W;
    for r in rounds(data.len() / p.blowup, p) {
        let mut hashes = vec![H::hash_leaf(&[]); r.count()];
        parallel(&mut hashes, |i, d| *d = H::hash_leaf(&r.row(&data, i)));
        let tree = Tree::<H>::from_hashes(hashes).unwrap();
        t.absorb_digest(tree.root());
        let beta = E::squeeze(t);
        let inv = Fft::new(r.k, true);
        let mut next = vec![E::ZERO; r.count()];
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
    Fft::new(data.len(), true).apply_threaded(&mut data);
    if data[p.final_len..].iter().any(|&x| x != E::ZERO) {
        return Err(Error::Fri);
    }
    data.truncate(p.final_len);
    unshift(&mut data, offset);
    t.absorb_ext_slice(&data);
    Ok((layers, data))
}
pub fn verify<H: StarkHasher, E: ExtField>(
    proof: &Proof<H, E>,
    steps: &[(Round, E)],
    q: &Query<H>,
    i: usize,
    mut value: E,
) -> Result<()> {
    if q.fri.len() != steps.len() {
        return Err(Error::Shape);
    }
    let mut point = Fp::ONE;
    for ((&(r, beta), &d), opening) in steps.iter().zip(&proof.fri).zip(&q.fri) {
        let base = i % r.count();
        opening.check(d, E::LIMBS * r.k, base, r.count())?;
        let mut group = [E::ZERO; 8];
        for (dst, v) in group.iter_mut().zip(opening.row.chunks_exact(E::LIMBS)) {
            *dst = E::from_row(v);
        }
        if group[(i % r.size) / r.count()] != value {
            return Err(Error::Fri);
        }
        let x = r.point(base);
        value = r.fold(&Fft::new(r.k, true), group, beta, x.inv().unwrap());
        point = x.pow(r.k as u64);
    }
    if horner(&proof.final_poly, E::lift(point)) != value {
        return Err(Error::Fri);
    }
    Ok(())
}

#[test]
fn fold_matches_coefficient_grouping() {
    for k in [2, 4, 8] {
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

#[test]
fn quartic_fold_matches_coefficients() {
    use pq_field::Fp4;
    for k in [2, 4, 8] {
        let r = Round {
            size: 32,
            k,
            offset: W,
        };
        let beta = Fp4([W, Fp::ONE, W, -W]);
        let coeff: Vec<_> = (0..16u32)
            .map(|i| Fp4([Fp::from(i), W, -W, Fp::from(i + 2)]))
            .collect();
        let grouped: Vec<_> = coeff.chunks(k).map(|part| horner(part, beta)).collect();
        let data: Vec<_> = (0..32)
            .map(|i| horner(&coeff, Fp4::lift(r.point(i))))
            .collect();
        for i in 0..r.count() {
            let x = r.point(i);
            let actual = r.fold(
                &Fft::new(k, true),
                r.group(&data, i),
                beta,
                x.inv().unwrap(),
            );
            assert_eq!(actual, horner(&grouped, Fp4::lift(x.pow(k as u64))));
        }
    }
}
