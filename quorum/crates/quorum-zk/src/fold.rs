use super::*;
use fft::{horner, parallel, unshift};

#[derive(Clone, Copy)]
pub struct Round {
    size: usize,
    k: usize,
    offset: Fp,
}
pub fn rounds(layer: crate::Layer, mut size: usize) -> Vec<Round> {
    let mut list = Vec::new();
    let mut offset = W;
    for &k in layer.folds() {
        list.push(Round { size, k, offset });
        size /= k;
        offset = offset.pow(k as u64);
    }
    list
}
impl Round {
    fn count(self) -> usize {
        self.size / self.k
    }
    fn group<E: ExtField>(self, data: &[E], i: usize) -> [E; 16] {
        let mut group = [E::ZERO; 16];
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
    fn fold<E: ExtField>(self, inv: &Fft, mut group: [E; 16], beta: E, inverse_x: Fp) -> E {
        inv.apply(&mut group[..self.k]);
        horner(&group[..self.k], beta.scale(inverse_x))
    }
}
pub struct Layer<H: LeafHasher, E: ExtField> {
    tree: Tree<H>,
    key: LeafKey,
    data: Vec<E>,
    round: Round,
}
impl<H: LeafHasher, E: ExtField> Layer<H, E> {
    pub fn root(&self) -> H::Digest {
        self.tree.root()
    }
    pub fn open(&self, i: usize) -> Opening<H> {
        let base = i % self.round.count();
        Opening {
            salt: self.key.opening_salt(base as u32),
            row: self.round.row(&self.data, base),
            path: self.tree.open(base).unwrap(),
        }
    }
}
type Commitment<H, E> = (Vec<Layer<H, E>>, Vec<E>);

pub fn commit<H: LeafHasher, E: ExtField>(
    t: &mut H::Transcript,
    mut data: Vec<E>,
    p: Params,
    rng: &mut ProofRng,
) -> Result<Commitment<H, E>>
where
    H::Transcript: ExtTranscript<E>,
{
    let mut layers = Vec::new();
    let mut offset = W;
    for r in rounds(rng.layer, data.len()) {
        let key = rng
            .leaves_ext::<E>(Oracle::Fri(layers.len() as u8))
            .map_err(invalid)?;
        let mut hashes = vec![H::hash_leaf(&[]); r.count()];
        parallel(&mut hashes, |i, d| {
            *d = key.hash::<H>(i as u32, &r.row(&data, i)).unwrap()
        });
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
            key,
            tree,
            data,
            round: r,
        });
        data = next;
        offset = offset.pow(r.k as u64);
    }
    Fft::new(data.len(), true).apply(&mut data);
    if data[p.final_len..].iter().any(|&x| x != E::ZERO) {
        return Err(Error::Fri);
    }
    data.truncate(p.final_len);
    unshift(&mut data, offset);
    t.absorb_ext_slice(&data);
    Ok((layers, data))
}
pub fn verify<H: LeafHasher, E: ExtField>(
    layer: crate::Layer,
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
    for (j, ((&(r, beta), &d), opening)) in steps.iter().zip(&proof.fri).zip(&q.fri).enumerate() {
        let base = i % r.count();
        opening.authenticate::<E>(layer, Oracle::Fri(j as u8), d, base, r.count())?;
        let mut group = [E::ZERO; 16];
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
fn quartic_masked_fri_matches_authenticated_inputs() {
    use crate::{Degree, Error as ZkError, Eta};
    use pq_field::Fp4;
    use pq_hash::{Poseidon2W12, Poseidon2W12Transcript};

    let layer = crate::Layer::L0;
    let d = Degree::new(256, 2, 30).unwrap();
    let mut rng = ProofRng::from_seed(layer, 2, [17; 32]);
    let c = Fp4([W, -W, Fp::ONE, W]);
    let aux = d.blind_auxiliary(&[c], 0, &mut rng).unwrap();
    assert_eq!(horner(&aux, Fp4::ONE), c);
    assert_ne!(aux[d.n()].0[3], Fp::ZERO);
    let joint = d
        .mask_quotient_ext(&[c], &mut rng)
        .unwrap()
        .commit::<Poseidon2W12>(&mut rng)
        .unwrap();
    let mut t = Poseidon2W12Transcript::init(b"quartic-blinding");
    let mut replay = t.clone();
    replay.absorb_digest(joint.root());
    let stage = Ood::<_, Fp4>::draw(&mut t, layer, joint.root()).unwrap();
    let z = stage.point();
    assert_eq!(z, replay.squeeze_fp4());
    let u = joint.ood_values(z);
    let composition = (z.pow(d.n() as u64) - Fp4::ONE) * c;
    d.check_identity(z, composition, &u).unwrap();
    let mut altered = u;
    altered[7].0[3] += Fp::ONE;
    assert_eq!(
        d.check_identity(z, composition, &altered),
        Err(ZkError::Identity)
    );
    let bad_z = Fp4([W, W, W, Fp::ZERO]);
    assert_eq!(
        d.check_identity(
            bad_z,
            (bad_z.pow(256) - Fp4::ONE) * c,
            &joint.ood_values(bad_z)
        ),
        Err(ZkError::Identity)
    );
    assert_eq!(Eta::new(Fp4::ZERO), Err(ZkError::ZeroEta));
    let current = [c; 294];
    let next = [Fp4::ZERO; 99];
    let challenges = stage.finish(&current, &u, &next).unwrap();
    let ood = [current.as_slice(), &u, &next].concat();
    replay.absorb_fp4_slice(&ood);
    assert_eq!(challenges.weight, replay.squeeze_fp4());
    assert_eq!(challenges.linear, replay.squeeze_fp4());
    assert_eq!(challenges.eta, Eta::new(replay.squeeze_fp4()).unwrap());
    assert_eq!(t.state(), replay.state());

    // Exercise all four authenticated rounds on a reduced coset.
    let mut p = layer.params_ext::<Fp4>();
    let size = d.n() * p.blowup;
    p.final_len = d.k().div_ceil(layer.folds().iter().product());
    let mut word = vec![c; size];
    joint.mask_codeword(challenges.eta, &mut word).unwrap();
    let i = size - 17;
    let mut opening = joint.open(i).unwrap();
    let input = opening
        .fri_input(layer, d, joint.root(), i, challenges.eta, |_| c)
        .unwrap();
    assert_eq!(word[i], input);
    opening.mask.0[3] += Fp::ONE;
    assert_eq!(
        opening.fri_input(layer, d, joint.root(), i, challenges.eta, |_| panic!()),
        Err(ZkError::Authentication)
    );
    let (layers, final_poly) = commit::<Poseidon2W12, _>(&mut t, word, p, &mut rng).unwrap();
    let roots: Vec<_> = layers.iter().map(Layer::root).collect();
    let steps: Vec<_> = rounds(layer, size)
        .into_iter()
        .zip(&roots)
        .map(|(r, &root)| {
            replay.absorb_digest(root);
            (r, replay.squeeze_fp4())
        })
        .collect();
    replay.absorb_fp4_slice(&final_poly);
    assert_eq!(t.state(), replay.state());
    let mut q = Query {
        main: layers[0].open(i),
        fixed: None,
        aux: None,
        quotient: layers[0].open(i),
        fri: layers.iter().map(|l| l.open(i)).collect(),
    };
    let proof = Proof {
        main: joint.root(),
        aux: None,
        quotient: joint.root(),
        ood,
        fri: roots,
        final_poly,
        nonce: 0,
        queries: vec![],
    };
    verify(layer, &proof, &steps, &q, i, input).unwrap();
    assert_eq!(
        verify(layer, &proof, &steps, &q, i, input + c),
        Err(Error::Fri)
    );
    q.fri[1].row[3] += Fp::ONE;
    assert_eq!(
        verify(layer, &proof, &steps, &q, i, input),
        Err(Error::Merkle)
    );
}
