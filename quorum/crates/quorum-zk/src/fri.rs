use crate::{
    CHUNKS, ChunkValues, Degree, Error, Layer, LeafBlinding, LeafDomain, LeafHasher, LeafKey,
    MaskedQuotient, ProofRng, Tree,
};
use pq_field::{Fp, Fp3, W};
use pq_hash::{GenericMerkleProof, GenericMerkleTree, Transcript};
use stark_core::{Fft, root};

/// Commit U_0,...,U_7,M together. A natural LDE draw i maps to leaf
/// (i % B)*n + i/B, the same ordering as the transparent trace.
pub struct QuotientCommitment<H: LeafHasher> {
    polynomials: MaskedQuotient,
    leaves: LeafKey,
    tree: GenericMerkleTree<H>,
}

fn domain_size(d: Degree, layer: Layer) -> Result<usize, Error> {
    d.n()
        .checked_mul(layer.blowup())
        .filter(|&v| v <= u32::MAX as usize)
        .ok_or(Error::Parameters)
}

fn projected(d: Degree, layer: Layer, draw: usize) -> Result<u32, Error> {
    if draw >= domain_size(d, layer)? {
        return Err(Error::Shape);
    }
    let b = layer.blowup();
    Ok(((draw % b) * d.n() + draw / b) as u32)
}

fn payload(u: ChunkValues, m: Fp3) -> [Fp; 27] {
    let mut row = [Fp::ZERO; 27];
    for (out, x) in row
        .as_chunks_mut::<3>()
        .0
        .iter_mut()
        .zip(u.into_iter().chain([m]))
    {
        out.copy_from_slice(&x.0);
    }
    row
}

impl MaskedQuotient {
    pub fn commit<H: LeafHasher>(self, rng: &mut ProofRng) -> Result<QuotientCommitment<H>, Error> {
        if rng.layer != self.layer || !H::supports(self.layer) {
            return Err(Error::Parameters);
        }
        let leaves = rng.leaves(Tree::Quotient)?;
        let n = self.degree.n();
        let size = domain_size(self.degree, self.layer)?;
        let mut hashes = Vec::with_capacity(size);
        let fft = Fft::new(n, false);
        let mut columns = vec![vec![Fp3::ZERO; n]; CHUNKS + 1];
        let step = root(size);
        let mut shift = W;
        for _ in 0..self.layer.blowup() {
            // Reduce modulo X^n - shift^n on this coset. Truncating at n
            // would silently drop every high masking coefficient.
            let shift_n = shift.pow(n as u64);
            for (values, poly) in columns
                .iter_mut()
                .zip(self.chunks.iter().chain([&self.mask]))
            {
                values.copy_from_slice(&poly[..n]);
                for (v, &high) in values.iter_mut().zip(&poly[n..]) {
                    *v += high.mul_base(shift_n);
                }
                let mut power = Fp::ONE;
                for v in values.iter_mut() {
                    *v = v.mul_base(power);
                    power *= shift;
                }
                fft.apply(values);
            }
            for i in 0..n {
                let row = payload(std::array::from_fn(|j| columns[j][i]), columns[CHUNKS][i]);
                hashes.push(leaves.hash::<H>(hashes.len() as u32, &row)?);
            }
            shift *= step;
        }
        let tree = GenericMerkleTree::from_hashes(hashes).ok_or(Error::Shape)?;
        Ok(QuotientCommitment {
            polynomials: self,
            leaves,
            tree,
        })
    }
}

impl<H: LeafHasher> QuotientCommitment<H> {
    pub fn root(&self) -> H::Digest {
        self.tree.root()
    }

    pub fn ood_values(&self, z: Fp3) -> ChunkValues {
        self.polynomials.values(z)
    }

    pub fn open(&self, draw: usize) -> Result<QuotientOpening<H>, Error> {
        let polys = &self.polynomials;
        let index = projected(polys.degree, polys.layer, draw)?;
        let x = W * root(domain_size(polys.degree, polys.layer)?).pow(draw as u64);
        Ok(QuotientOpening {
            blinding: self.leaves.blinding(index),
            chunks: polys.values(Fp3::from_base(x)),
            mask: polys.mask_at(x),
            path: self.tree.open(index as usize).ok_or(Error::Shape)?,
        })
    }

    /// Apply the first FRI input mask in natural LDE order.
    pub fn mask_codeword(&self, eta: Eta, deep: &mut [Fp3]) -> Result<(), Error> {
        let polys = &self.polynomials;
        if deep.len() != domain_size(polys.degree, polys.layer)? {
            return Err(Error::Shape);
        }
        let mut mask = vec![Fp3::ZERO; deep.len()];
        let mut power = Fp::ONE;
        for (v, &c) in mask.iter_mut().zip(&polys.mask) {
            *v = c.mul_base(power);
            power *= W;
        }
        Fft::new(deep.len(), false).apply(&mut mask);
        for (v, m) in deep.iter_mut().zip(mask) {
            *v = eta.mix(m, *v);
        }
        Ok(())
    }
}

pub struct QuotientOpening<H: LeafHasher> {
    pub blinding: LeafBlinding,
    pub chunks: ChunkValues,
    pub mask: Fp3,
    pub path: GenericMerkleProof<H>,
}

impl<H: LeafHasher> QuotientOpening<H> {
    /// Authenticate the entire row before supplying U to DEEP. The returned
    /// value must equal the corresponding lane of the first FRI group.
    pub fn fri_input(
        &self,
        layer: Layer,
        d: Degree,
        root: H::Digest,
        draw: usize,
        eta: Eta,
        deep: impl FnOnce(&ChunkValues) -> Fp3,
    ) -> Result<Fp3, Error> {
        let index = projected(d, layer, draw)?;
        LeafDomain::new(layer, Tree::Quotient)?.verify(
            root,
            domain_size(d, layer)?,
            index,
            self.blinding,
            &payload(self.chunks, self.mask),
            &self.path,
        )?;
        Ok(eta.mix(self.mask, deep(&self.chunks)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eta(Fp3);

impl Eta {
    pub fn new(value: Fp3) -> Result<Self, Error> {
        if value == Fp3::ZERO {
            return Err(Error::ZeroEta);
        }
        Ok(Self(value))
    }
    pub fn mix(self, mask: Fp3, deep: Fp3) -> Fp3 {
        mask + self.0 * deep
    }
}

pub struct DeepChallenges {
    pub weight: Fp3,
    pub linear: Fp3,
    pub eta: Eta,
}

/// Borrows the transcript from the joint commitment through OOD absorption.
pub struct Ood<'a, T: Transcript> {
    transcript: &'a mut T,
    layer: Layer,
    z: Fp3,
}

impl<'a, T: Transcript> Ood<'a, T> {
    pub fn draw(transcript: &'a mut T, layer: Layer, joint_root: T::Digest) -> Result<Self, Error> {
        transcript.absorb_digest(joint_root);
        let z = transcript.squeeze_fp3();
        // Preserve the existing first-try predicate for recursive replay.
        if z.0[2] == Fp::ZERO {
            return Err(Error::Sampling);
        }
        Ok(Self {
            transcript,
            layer,
            z,
        })
    }

    pub fn point(&self) -> Fp3 {
        self.z
    }

    /// Absorb one vector in current/U/NEXT order. M has no OOD claim.
    pub fn finish(
        self,
        current: &[Fp3],
        chunks: &ChunkValues,
        next: &[Fp3],
    ) -> Result<DeepChallenges, Error> {
        let widths = match self.layer {
            Layer::L0 => (216 + 66 + 12, 99),
            Layer::L1a => (185 + 62 + 7, 38),
            Layer::L1b(_) => (185 + 59 + 7, 38),
            Layer::L2 => (70, 45),
        };
        if (current.len(), next.len()) != widths {
            return Err(Error::Shape);
        }
        let t = self.transcript;
        t.absorb_fp3_slice(&[current, chunks, next].concat());
        Ok(DeepChallenges {
            weight: t.squeeze_fp3(),
            linear: t.squeeze_fp3(),
            eta: Eta::new(t.squeeze_fp3())?,
        })
    }
}
