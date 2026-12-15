//! P2SPX signature AIR with a cached period-SLOT program.
use super::*;
use air::{FIXED, PublicSlot, RoundConstants, SLOT, SignatureWitness, WIDTH};
use pq_hash::Poseidon2W12;
use pq_sig::Signature;

pub const SIG_PARAMS: Params = Params {
    blowup: 16,
    queries: 46,
    dedup_queries: false,
    grinding: 23,
    arity: 8,
    final_len: 64,
};
pub type SigProof = Proof<Poseidon2W12>;
pub type SigCache = PreprocessedCommit<Poseidon2W12>;
pub type SigKey = Key<Poseidon2W12>;

pub struct SigAir<const N: usize>(RoundConstants);
const MASK: [usize; WIDTH] = {
    let mut m = [0; WIDTH];
    let mut i = 0;
    while i < WIDTH {
        m[i] = i;
        i += 1;
    }
    m
};
impl<const N: usize> Air for SigAir<N> {
    const DOMAIN: &'static [u8] = b"glaux.p2spx.sig.v2";
    const MAIN_COLS: usize = WIDTH;
    const PREP_COLS: usize = FIXED;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = &MASK;
    const NUM_CONSTRAINTS: usize = 242;
    const PUBLIC_INPUTS_LEN: usize = 12 * N;
    const MAX_DEGREE: usize = 8;
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        let mut y = f.x;
        for _ in 0..(N * SLOT / 32).ilog2() {
            y = y * y;
        }
        let rc = self.0.constants(y);
        // The public polynomial interpolates the N values at the slot starts.
        let mut words = [F::default(); 12];
        let inv = Fp::from(N as u32).inv().unwrap();
        let g = root(N).inv().unwrap();
        let mut u = Fp::ONE;
        for slot in f.public.as_chunks::<12>().0 {
            let mut weight = F::lift(inv);
            let mut power = f.x * F::lift(u);
            for _ in 0..N.ilog2() {
                weight = weight * (F::lift(Fp::ONE) + power);
                power = power * power;
            }
            for (v, &x) in words.iter_mut().zip(slot) {
                *v = *v + weight * F::lift(x);
            }
            u *= g;
        }
        air::evaluate(
            f.current[..WIDTH].try_into().unwrap(),
            f.next.try_into().unwrap(),
            f.current[WIDTH..].try_into().unwrap(),
            &rc,
            &words,
            emit,
        )
    }
}
pub fn preprocess<const N: usize>() -> Result<SigCache> {
    if !matches!(N, 1 | 2 | 4) {
        return Err(Error::Parameters);
    }
    let program = air::AirConfig::default().program;
    let cols = (0..FIXED)
        .map(|j| program.iter().map(|r| r[j]).collect())
        .collect();
    SigCache::new::<SigAir<N>>(N * SLOT, SIG_PARAMS, cols)
}
fn inputs(public: &[PublicSlot]) -> Vec<Fp> {
    public.iter().flat_map(air::public_words).collect()
}
pub fn prove_sig<const N: usize>(
    cache: &SigCache,
    public: &[PublicSlot; N],
    signatures: &[Signature],
) -> Result<SigProof> {
    if cache.key.n != N * SLOT || cache.key.params != SIG_PARAMS || signatures.len() != N {
        return Err(Error::Shape);
    }
    let witnesses: Vec<_> = public
        .iter()
        .zip(signatures)
        .map(|(&public, s)| SignatureWitness {
            public,
            signature: s.clone(),
        })
        .collect();
    let trace = air::try_build_batch_trace(&witnesses).ok_or(Error::Witness)?;
    let mut main = vec![vec![]; WIDTH];
    fft::parallel(&mut main, |i, c| c.extend(trace.rows.iter().map(|r| r[i])));
    drop(trace);
    prove(
        &SigAir::<N>(RoundConstants::default()),
        cache,
        &inputs(public),
        main,
    )
}
pub fn verify_sig<const N: usize>(
    key: &SigKey,
    public: &[PublicSlot; N],
    proof: &SigProof,
) -> Result<()> {
    if !matches!(N, 1 | 2 | 4)
        || key.n != N * SLOT
        || key.period != SLOT
        || key.params != SIG_PARAMS
    {
        return Err(Error::Parameters);
    }
    verify(
        &SigAir::<N>(RoundConstants::default()),
        key,
        &inputs(public),
        proof,
    )
}

#[test]
fn constraint_count() {
    let mut count = 0;
    SigAir::<1>(RoundConstants::default()).eval_constraints(
        Frame {
            x: Fp::ONE,
            current: &[Fp::ZERO; WIDTH + FIXED],
            next: &[Fp::ZERO; WIDTH],
            public: &[Fp::ZERO; 12],
            challenges: [Fp::ZERO; 2],
            public_eval: Fp::ZERO,
        },
        |_| count += 1,
    );
    assert_eq!(count, SigAir::<1>::NUM_CONSTRAINTS);
}

#[test]
#[ignore = "full signature proving and grinding"]
fn sigproof_v2_mutations() {
    let kp = pq_sig::keygen_from_seed([66; 32]);
    let msg = [0xaa; 32];
    let public = [(kp.public_key, msg)];
    let sig = kp.sign(&msg);
    let cache = preprocess::<1>().unwrap();
    let proof = prove_sig(&cache, &public, core::slice::from_ref(&sig)).unwrap();
    let key = cache.key();
    verify_sig(&key, &public, &proof).unwrap();
    let mut other = public;
    other[0].1[3] ^= 1;
    assert!(verify_sig(&key, &other, &proof).is_err());
    let reject = |change: fn(&mut SigProof)| {
        let mut p = proof.clone();
        change(&mut p);
        assert!(verify_sig(&key, &public, &p).is_err());
    };
    reject(|p| p.main[0] += Fp::ONE);
    reject(|p| p.quotient[1] += Fp::ONE);
    reject(|p| p.ood[0] += Fp3::ONE);
    reject(|p| p.ood[WIDTH] += Fp3::ONE);
    reject(|p| p.ood[WIDTH + FIXED] += Fp3::ONE);
    reject(|p| p.ood.last_mut().unwrap().0[1] += Fp::ONE);
    reject(|p| p.fri[0][0] += Fp::ONE);
    reject(|p| p.queries[0].fri[0].path.siblings[0][0] += Fp::ONE);
    reject(|p| p.queries[0].fri[0].row[3] += Fp::ONE);
    reject(|p| p.nonce ^= 1);
    reject(|p| p.final_poly[0] += Fp3::ONE);
    reject(|p| p.queries[0].main.row[0] += Fp::ONE);
    reject(|p| p.queries[0].fixed.as_mut().unwrap().row[0] += Fp::ONE);
    reject(|p| p.queries[0].quotient.row[0] += Fp::ONE);
    reject(|p| {
        p.queries.pop();
    });
    let mut bytes = sig.to_bytes();
    bytes[7] ^= 1;
    let bad = Signature::from_bytes(&bytes).unwrap();
    assert!(matches!(
        prove_sig(&cache, &public, &[bad]),
        Err(Error::Witness)
    ));
}
