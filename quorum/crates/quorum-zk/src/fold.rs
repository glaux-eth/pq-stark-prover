use super::*;
use fft::{horner, unshift};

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
    fn hash<H: LeafHasher, E: ExtField>(self, key: &LeafKey, data: &[E], i: usize) -> H::Digest {
        key.hash::<H>(i as u32, &self.row(data, i))
            .expect("checked profile")
    }
    /// Fill one empty chunk buffer, splitting the leaf hashes over threads.
    fn hash_chunk<H: LeafHasher, E: ExtField>(
        self,
        key: &LeafKey,
        data: &[E],
        start: usize,
        out: &mut Vec<H::Digest>,
    ) {
        out.resize(1 << chunk_bits(self.count()), H::hash_leaf(&[]));
        fft::parallel(out, |i, d| *d = self.hash::<H, E>(key, data, start + i));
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
    tree: StreamingMerkleTree<H>,
    key: LeafKey,
    data: Vec<E>,
    round: Round,
}
impl<H: LeafHasher, E: ExtField> Layer<H, E> {
    pub fn root(&self) -> H::Digest {
        self.tree.root()
    }
    pub fn open_many(&self, ids: &[usize]) -> Result<Vec<Opening<H>>> {
        let bases: Vec<_> = ids.iter().map(|i| i % self.round.count()).collect();
        let paths = self.tree.open_chunks(&bases, |start, out, _| {
            self.round
                .hash_chunk::<H, E>(&self.key, &self.data, start, out);
            Ok(())
        })?;
        Ok(bases
            .into_iter()
            .zip(paths)
            .map(|(base, path)| Opening {
                salt: self.key.opening_salt(base as u32),
                row: self.round.row(&self.data, base),
                path,
            })
            .collect())
    }
}
// Bound scratch and replay work even for the first, multi-million-leaf round.
pub(super) fn chunk_bits(count: usize) -> u32 {
    count.ilog2().min(12)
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
        let bits = chunk_bits(r.count());
        let tree = StreamingMerkleTree::<H>::commit_from_chunks(r.count(), bits, |start, out| {
            r.hash_chunk::<H, E>(&key, &data, start, out);
            Ok(())
        })?;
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
    Fft::new(data.len(), true).apply_threaded(&mut data);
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
    let fri: Vec<_> = layers
        .iter()
        .map(|l| l.open_many(&[i]).unwrap().remove(0))
        .collect();
    let mut q = Query {
        main: fri[0].clone(),
        fixed: None,
        aux: None,
        quotient: fri[0].clone(),
        fri,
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

#[test]
fn streaming_fri_matches_full_layers() {
    use pq_field::Fp4;
    use pq_hash::{GenericMerkleTree, K320, K384, Poseidon2K384, Poseidon2W12};

    fn check<H: LeafHasher, E: ExtField>(profile: crate::Layer)
    where
        H::Transcript: ExtTranscript<E>,
    {
        let mut rng = ProofRng::from_seed(profile, 1, [9; 32]);
        let mut t = H::Transcript::init(b"fri-parity");
        let size = 1 << 17;
        let mut word = vec![E::ZERO; size];
        for (i, v) in word[..40].iter_mut().enumerate() {
            *v = E::from_fn(|j| Fp::from((4 * i + j + 1) as u32));
        }
        Fft::new(size, false).apply(&mut word);
        let (mut layers, _) =
            commit::<H, E>(&mut t, word, profile.params_ext::<E>(), &mut rng).unwrap();
        for layer in &mut layers {
            let count = layer.round.count();
            let ids = [size - 1, 0, count + 1, count - 1, 1, 0];
            let row = |i: usize| {
                (0..layer.round.k)
                    .flat_map(|j| layer.data[i + j * count].limbs().iter().copied())
                    .collect::<Vec<_>>()
            };
            let full = GenericMerkleTree::<H>::from_hashes(
                (0..count)
                    .map(|i| layer.key.hash::<H>(i as u32, &row(i)).unwrap())
                    .collect(),
            )
            .unwrap();
            assert_eq!(layer.root(), full.root());
            let openings = layer.open_many(&ids).unwrap();
            assert_eq!(openings.len(), ids.len());
            for (id, opening) in ids.into_iter().zip(openings) {
                let i = id % count;
                assert_eq!(opening.salt, layer.key.opening_salt(i as u32));
                assert_eq!(opening.row, row(i));
                assert_eq!(opening.path.siblings, full.open(i).unwrap().siblings);
            }
            layer.data[2] += E::ONE;
            assert_eq!(layer.open_many(&[0]).unwrap_err(), Error::Merkle);
        }
    }

    check::<K384, Fp3>(crate::Layer::L2);
    check::<K384, Fp4>(crate::Layer::L2);
    check::<K320, Fp4>(crate::Layer::Fp4Compact128);
    check::<K320, Fp4>(crate::Layer::Fp4Compact128V2);
    check::<K320, Fp4>(crate::Layer::SingleStatementL2);
    check::<Poseidon2W12, Fp3>(crate::Layer::L1a);
    check::<Poseidon2K384, Fp4>(crate::Layer::L1b(Capacity::C16));
}

// The first quartic L2 round has 8,388,608 salted leaves. Neither pass may
// hash them on the calling thread.
#[test]
fn streaming_fri_hashes_leaves_on_workers() {
    use pq_field::Fp4;
    use pq_hash::{K384, K384Transcript, StarkHasher};
    use std::{
        collections::HashSet,
        sync::Mutex,
        thread::{self, ThreadId},
    };

    static CALLS: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());

    #[derive(Clone, Copy, Debug)]
    struct Traced;
    impl StarkHasher for Traced {
        type Digest = <K384 as StarkHasher>::Digest;
        type Transcript = K384Transcript;
        fn hash_leaf(row: &[Fp]) -> Self::Digest {
            K384::hash_leaf(row)
        }
        fn hash_pair(left: Self::Digest, right: Self::Digest) -> Self::Digest {
            K384::hash_pair(left, right)
        }
        fn encode(d: Self::Digest, out: &mut Vec<u8>) {
            K384::encode(d, out)
        }
    }
    impl LeafHasher for Traced {
        fn supports(layer: crate::Layer) -> bool {
            K384::supports(layer)
        }
        fn blinded_leaf(
            tag: u32,
            index: u32,
            blinding: crate::LeafBlinding,
            payload: &[Fp],
        ) -> core::result::Result<Self::Digest, crate::Error> {
            CALLS.lock().unwrap().push(thread::current().id());
            K384::blinded_leaf(tag, index, blinding, payload)
        }
    }

    let caller = thread::current().id();
    let profile = crate::Layer::L2;
    let mut rng = ProofRng::from_seed(profile, 1, [9; 32]);
    let mut t = K384Transcript::init(b"fri-workers");
    let word = vec![Fp4::ONE; 1 << 16];
    let (layers, _) =
        commit::<Traced, Fp4>(&mut t, word, profile.params_ext::<Fp4>(), &mut rng).unwrap();
    let calls = std::mem::take(&mut *CALLS.lock().unwrap());
    assert_eq!(calls.len(), 8192 + 1024 + 128);
    assert!(!calls.contains(&caller));

    // One touched chunk, hashed once by every available worker.
    layers[0].open_many(&[5, 0, 5]).unwrap();
    let calls = std::mem::take(&mut *CALLS.lock().unwrap());
    assert_eq!(calls.len(), 4096);
    assert!(!calls.contains(&caller));
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(16);
    let parts = 4096usize.div_ceil(4096usize.div_ceil(workers));
    assert_eq!(calls.into_iter().collect::<HashSet<_>>().len(), parts);
}

#[test]
fn compact_v2_fold_against_direct_dft() {
    use pq_field::Fp4;
    assert_eq!(root(1 << 26).pow(1 << 23), root(8));
    assert_eq!(root(8).pow(2).as_u64(), 1 << 48);
    let beta = Fp4([2, 3, 5, 7].map(Fp::from));
    let mut seed = 43u32;
    for r in rounds(crate::Layer::Fp4Compact128V2, 1 << 26) {
        let k = r.k;
        let omega = root(8).pow((8 / k) as u64);
        let inv = Fft::new(k, true);
        let scale = Fp::from(k as u32).inv().unwrap();
        for case in 0..k + 10 {
            let mut row = [Fp4::ZERO; 16];
            if case < k {
                row[case] = Fp4::ONE;
            } else if case == k + 1 {
                row[..k].fill(Fp4([-Fp::ONE; 4]));
            } else if case > k + 1 {
                for y in &mut row[..k] {
                    *y = Fp4(core::array::from_fn(|_| {
                        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                        Fp::from(seed)
                    }));
                }
            }
            let mut coeff = vec![Fp4::ZERO; k];
            for (j, a) in coeff.iter_mut().enumerate() {
                for (l, y) in row[..k].iter().enumerate() {
                    *a += y.scale(scale * omega.pow(((k - j) * l) as u64));
                }
            }
            for lane in 0..k {
                let x = r.point(37 + lane * r.count());
                let z = beta.scale(x.inv().unwrap() * omega.pow(lane as u64));
                let expected = coeff.iter().rev().fold(Fp4::ZERO, |v, &a| v * z + a);
                let actual = r.fold(&inv, row, beta, r.point(37).inv().unwrap());
                assert_eq!(actual, expected);
                assert_eq!(x.pow(k as u64), r.point(37).pow(k as u64));
                if case == k + 2 {
                    assert_ne!(
                        actual,
                        r.fold(&inv, row, beta.scale(omega), r.point(37).inv().unwrap())
                    );
                }
            }
        }
    }
}
