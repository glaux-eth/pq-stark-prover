use crate::{
    CHUNKS, ChunkValues, Degree, Error, Layer, LeafBlinding, LeafDomain, LeafHasher, LeafKey,
    MaskedQuotient, ProofRng, Tree,
};
use pq_field::{Fp, Fp3, W};
use pq_hash::{GenericMerkleProof, GenericMerkleTree, Transcript};
use stark_core::{ExtField, ExtTranscript, Fft, root};

/// Commit U_0,...,U_7,M together. A natural LDE draw i maps to leaf
/// (i % B)*n + i/B, the same ordering as the transparent trace.
pub struct QuotientCommitment<H: LeafHasher, E = Fp3> {
    polynomials: MaskedQuotient<E>,
    leaves: LeafKey,
    tree: GenericMerkleTree<H>,
}

fn domain_size<E: ExtField>(d: Degree, layer: Layer) -> Result<usize, Error> {
    d.n()
        .checked_mul(layer.blowup_ext::<E>())
        .filter(|&v| v <= u32::MAX as usize)
        .ok_or(Error::Parameters)
}

fn projected<E: ExtField>(d: Degree, layer: Layer, draw: usize) -> Result<u32, Error> {
    if draw >= domain_size::<E>(d, layer)? {
        return Err(Error::Shape);
    }
    let b = layer.blowup_ext::<E>();
    Ok(((draw % b) * d.n() + draw / b) as u32)
}

fn payload<E: ExtField>(u: ChunkValues<E>, m: E) -> Vec<Fp> {
    let mut row = Vec::with_capacity((CHUNKS + 1) * E::LIMBS);
    for value in u.into_iter().chain([m]) {
        value.append(&mut row);
    }
    row
}

impl<E: ExtField> MaskedQuotient<E> {
    pub fn commit<H: LeafHasher>(
        self,
        rng: &mut ProofRng,
    ) -> Result<QuotientCommitment<H, E>, Error> {
        if rng.layer != self.layer || !H::supports(self.layer) {
            return Err(Error::Parameters);
        }
        let leaves = rng.leaves_ext::<E>(Tree::Quotient)?;
        let n = self.degree.n();
        let size = domain_size::<E>(self.degree, self.layer)?;
        let mut hashes = Vec::with_capacity(size);
        let fft = Fft::new(n, false);
        let mut columns = vec![vec![E::ZERO; n]; CHUNKS + 1];
        let step = root(size);
        let mut shift = W;
        for _ in 0..self.layer.blowup_ext::<E>() {
            // Reduce modulo X^n - shift^n on this coset. Truncating at n
            // would silently drop every high masking coefficient.
            let shift_n = shift.pow(n as u64);
            for (values, poly) in columns
                .iter_mut()
                .zip(self.chunks.iter().chain([&self.mask]))
            {
                values.copy_from_slice(&poly[..n]);
                for (v, &high) in values.iter_mut().zip(&poly[n..]) {
                    *v += high.scale(shift_n);
                }
                let mut power = Fp::ONE;
                for v in values.iter_mut() {
                    *v = v.scale(power);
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

impl<H: LeafHasher, E: ExtField> QuotientCommitment<H, E> {
    pub fn root(&self) -> H::Digest {
        self.tree.root()
    }

    pub fn ood_values(&self, z: E) -> ChunkValues<E> {
        self.polynomials.values(z)
    }

    pub fn open(&self, draw: usize) -> Result<QuotientOpening<H, E>, Error> {
        let polys = &self.polynomials;
        let index = projected::<E>(polys.degree, polys.layer, draw)?;
        let x = W * root(domain_size::<E>(polys.degree, polys.layer)?).pow(draw as u64);
        Ok(QuotientOpening {
            blinding: self.leaves.blinding(index),
            chunks: polys.values(E::lift(x)),
            mask: polys.mask_at(x),
            path: self.tree.open(index as usize).ok_or(Error::Shape)?,
        })
    }

    /// Apply the first FRI input mask in natural LDE order.
    pub fn mask_codeword(&self, eta: Eta<E>, deep: &mut [E]) -> Result<(), Error> {
        let polys = &self.polynomials;
        if deep.len() != domain_size::<E>(polys.degree, polys.layer)? {
            return Err(Error::Shape);
        }
        let mut mask = vec![E::ZERO; deep.len()];
        let mut power = Fp::ONE;
        for (v, &c) in mask.iter_mut().zip(&polys.mask) {
            *v = c.scale(power);
            power *= W;
        }
        Fft::new(deep.len(), false).apply(&mut mask);
        for (v, m) in deep.iter_mut().zip(mask) {
            *v = eta.mix(m, *v);
        }
        Ok(())
    }
}

pub struct QuotientOpening<H: LeafHasher, E = Fp3> {
    pub blinding: LeafBlinding,
    pub chunks: ChunkValues<E>,
    pub mask: E,
    pub path: GenericMerkleProof<H>,
}

impl<H: LeafHasher, E: ExtField> QuotientOpening<H, E> {
    /// Authenticate the entire row before supplying U to DEEP. The returned
    /// value must equal the corresponding lane of the first FRI group.
    pub fn fri_input(
        &self,
        layer: Layer,
        d: Degree,
        root: H::Digest,
        draw: usize,
        eta: Eta<E>,
        deep: impl FnOnce(&ChunkValues<E>) -> E,
    ) -> Result<E, Error> {
        let index = projected::<E>(d, layer, draw)?;
        LeafDomain::new_ext::<E>(layer, Tree::Quotient)?.verify(
            root,
            domain_size::<E>(d, layer)?,
            index,
            self.blinding,
            &payload(self.chunks, self.mask),
            &self.path,
        )?;
        Ok(eta.mix(self.mask, deep(&self.chunks)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eta<E = Fp3>(E);

impl<E: ExtField> Eta<E> {
    pub fn new(value: E) -> Result<Self, Error> {
        if value == E::ZERO {
            return Err(Error::ZeroEta);
        }
        Ok(Self(value))
    }
    pub fn mix(self, mask: E, deep: E) -> E {
        mask + self.0 * deep
    }
}

pub struct DeepChallenges<E = Fp3> {
    pub weight: E,
    pub linear: E,
    pub eta: Eta<E>,
}

/// Borrows the transcript from the joint commitment through OOD absorption.
pub struct Ood<'a, T: Transcript, E = Fp3> {
    transcript: &'a mut T,
    layer: Layer,
    z: E,
}

impl<'a, E: ExtField, T: ExtTranscript<E>> Ood<'a, T, E> {
    pub fn draw(transcript: &'a mut T, layer: Layer, joint_root: T::Digest) -> Result<Self, Error> {
        transcript.absorb_digest(joint_root);
        let z = E::squeeze(transcript);
        // Preserve the existing first-try predicate for recursive replay.
        if !z.valid_ood() {
            return Err(Error::Sampling);
        }
        Ok(Self {
            transcript,
            layer,
            z,
        })
    }

    pub fn point(&self) -> E {
        self.z
    }

    /// Absorb one vector in current/U/NEXT order. M has no OOD claim.
    pub fn finish(
        self,
        current: &[E],
        chunks: &ChunkValues<E>,
        next: &[E],
    ) -> Result<DeepChallenges<E>, Error> {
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
        t.absorb_ext_slice(&[current, chunks, next].concat());
        Ok(DeepChallenges {
            weight: E::squeeze(t),
            linear: E::squeeze(t),
            eta: Eta::new(E::squeeze(t))?,
        })
    }
}
