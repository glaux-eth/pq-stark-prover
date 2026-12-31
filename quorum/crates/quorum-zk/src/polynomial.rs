use crate::{Degree, Error, ProofRng, Tree, random::Purpose};
use pq_field::{Fp, Fp3, W};
use stark_core::{ExtField, Fft};
use std::ops::SubAssign;

pub const CHUNKS: usize = 8;
pub type ChunkValues<E = Fp3> = [E; CHUNKS];

/// All coefficient vectors here are in ascending order.
fn blind<F: Copy + Default + SubAssign>(
    d: Degree,
    trace: &[F],
    mut draw: impl FnMut() -> F,
) -> Result<Vec<F>, Error> {
    if trace.len() > d.n {
        return Err(Error::Degree);
    }
    let mut out = trace.to_vec();
    out.resize(d.k(), F::default());
    for i in 0..d.r {
        let v = draw();
        out[i] -= v;
        out[d.n + i] = v;
    }
    Ok(out)
}

impl Degree {
    pub fn blind_main(
        self,
        trace: &[Fp],
        column: u32,
        rng: &mut ProofRng,
    ) -> Result<Vec<Fp>, Error> {
        let mut stream = rng.derive(Tree::Main, Purpose::Trace, column).stream(0);
        blind(self, trace, || stream.fp())
    }

    pub fn blind_auxiliary<E: ExtField>(
        self,
        trace: &[E],
        column: u32,
        rng: &mut ProofRng,
    ) -> Result<Vec<E>, Error> {
        let mut stream = rng
            .derive(Tree::Auxiliary, Purpose::Trace, column)
            .stream(0);
        blind(self, trace, || stream.extension::<E>())
    }

    /// Interpolate C from W * root(16n)^i, then divide exactly by X^n - 1.
    /// The caller must enforce the symbolic AIR degree at most eight.
    pub fn quotient<E: ExtField>(self, mut composition: Vec<E>) -> Result<Vec<E>, Error> {
        let n = self.n;
        if composition.len() != 16 * n {
            return Err(Error::Shape);
        }
        Fft::new(16 * n, true).apply_threaded(&mut composition);
        let bound = 8 * self.k();
        if composition[bound..].iter().any(|&v| v != E::ZERO) {
            return Err(Error::Degree);
        }
        composition.truncate(bound);
        let mut power = Fp::ONE;
        let step = W.inv().unwrap();
        for c in &mut composition {
            *c = c.scale(power);
            power *= step;
        }
        // Descending synthetic division leaves the remainder in [0,n)
        // and the quotient in [n,8K).
        for i in (n..bound).rev() {
            let leading = composition[i];
            composition[i - n] += leading;
        }
        if composition[..n].iter().any(|&v| v != E::ZERO) {
            return Err(Error::Remainder);
        }
        composition.drain(..n);
        Ok(composition)
    }

    /// A single draw of each coefficient is written with both signs across
    /// adjacent stride-n chunks. No incoming S for U_0 or outgoing S for U_7.
    pub fn mask_quotient(self, q: &[Fp3], rng: &mut ProofRng) -> Result<MaskedQuotient, Error> {
        self.mask_quotient_ext(q, rng)
    }

    pub fn mask_quotient_ext<E: ExtField>(
        self,
        q: &[E],
        rng: &mut ProofRng,
    ) -> Result<MaskedQuotient<E>, Error> {
        if q.len() > CHUNKS * self.n || q.iter().skip(self.quotient_bound()).any(|&v| v != E::ZERO)
        {
            return Err(Error::Degree);
        }
        let mut chunks: [Vec<E>; CHUNKS] = std::array::from_fn(|_| vec![E::ZERO; self.k()]);
        for (u, coeffs) in chunks.iter_mut().zip(q.chunks(self.n)) {
            u[..coeffs.len()].copy_from_slice(coeffs);
        }
        for i in 0..CHUNKS - 1 {
            let mut stream = rng
                .derive(Tree::Quotient, Purpose::Chunk, i as u32)
                .stream(0);
            for j in 0..self.r {
                let s = stream.extension::<E>();
                chunks[i][self.n + j] = s;
                chunks[i + 1][j] -= s;
            }
        }
        let mut stream = rng.derive(Tree::Quotient, Purpose::FriMask, 0).stream(0);
        let mask = (0..self.k()).map(|_| stream.extension::<E>()).collect();
        Ok(MaskedQuotient {
            degree: self,
            layer: rng.layer,
            chunks,
            mask,
        })
    }

    pub fn recombine<E: ExtField>(self, x: E, values: &ChunkValues<E>) -> E {
        evaluate(values, x.pow(self.n as u64))
    }

    pub fn check_identity<E: ExtField>(
        self,
        z: E,
        composition: E,
        values: &ChunkValues<E>,
    ) -> Result<(), Error> {
        let zn = z.pow(self.n as u64);
        if z.as_base().is_some()
            || (E::FIELD == stark_core::security::ChallengeField::Quartic && !z.valid_ood())
            || composition != (zn - E::ONE) * evaluate(values, zn)
        {
            return Err(Error::Identity);
        }
        Ok(())
    }
}

pub(crate) fn evaluate<E: ExtField>(coeffs: &[E], x: E) -> E {
    coeffs.iter().rev().fold(E::ZERO, |acc, &c| acc * x + c)
}

/// Prover-private coefficients. Only U has out-of-domain claims.
pub struct MaskedQuotient<E = Fp3> {
    pub(crate) degree: Degree,
    pub(crate) layer: crate::Layer,
    pub(crate) chunks: [Vec<E>; CHUNKS],
    pub(crate) mask: Vec<E>,
}

impl<E: ExtField> MaskedQuotient<E> {
    pub fn chunks(&self) -> &[Vec<E>; CHUNKS] {
        &self.chunks
    }

    pub fn values(&self, x: E) -> ChunkValues<E> {
        self.chunks.each_ref().map(|u| evaluate(u, x))
    }

    pub fn mask_at(&self, x: Fp) -> E {
        evaluate(&self.mask, E::lift(x))
    }
}
