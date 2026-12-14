//! Transparent batch proofs. The std feature parallelizes prover work only.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;
use air::{CHUNKS, Field, PublicSlot, SLOT, SignatureWitness, Trace, WIDTH};
use alloc::{vec, vec::Vec};
use bridge::erc4337_glaux_v1::{BatchHeader, HEADER_BYTES, reconstruct_statement};
use pq_field::{Fp, Fp2, W};
use pq_hash::{Digest, KeccakTranscript, keccak256, poseidon2::CONSTANTS_DIGEST};
use pq_sig::Signature;

mod algebra;
pub mod fft;
mod fri;
mod merkle;
mod preprocessed;
mod roots;
use air::{AirConfig, FIXED};
use algebra::{Deep, Ood, row};
pub use preprocessed::{compute_preprocessed_root, preprocessed_root};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StarkParams {
    pub blowup: usize,
    pub queries: u8,
    pub grinding: u8,
}
impl StarkParams {
    /// Insecure profile for tests only.
    #[cfg(any(test, feature = "insecure-fast-test"))]
    pub const FAST: Self = Self {
        blowup: 8,
        queries: 10,
        grinding: 8,
    };
    pub const V1: Self = Self {
        blowup: 16,
        queries: 19,
        grinding: 24,
    };
    fn header(self) -> Result<[u8; 4]> {
        match self {
            Self::V1 => {}
            #[cfg(any(test, feature = "insecure-fast-test"))]
            Self::FAST => {}
            _ => return Err(Error::Params),
        }
        Ok([1, self.blowup as u8, self.queries, self.grinding])
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Params,
    Bridge,
    Signature,
    Encoding,
    Air,
    Merkle,
    Grinding,
    Fri,
}
type Result<T> = core::result::Result<T, Error>;

pub fn peak_trace_cells(slots: usize, params: StarkParams) -> usize {
    slots.next_power_of_two() * SLOT * WIDTH * (1 + params.blowup)
}

fn parallel<T: Send>(out: &mut [T], f: impl Fn(usize, &mut T) + Sync) {
    #[cfg(feature = "std")]
    if out.len() >= 4 {
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        let chunk = out.len().div_ceil(workers);
        std::thread::scope(|s| {
            for (j, values) in out.chunks_mut(chunk).enumerate() {
                let f = &f;
                s.spawn(move || {
                    for (i, v) in values.iter_mut().enumerate() {
                        f(j * chunk + i, v);
                    }
                });
            }
        });
        return;
    }
    for (i, v) in out.iter_mut().enumerate() {
        f(i, v);
    }
}
fn horner<F: Field>(coeff: &[F], x: F) -> F {
    coeff.iter().rev().fold(F::default(), |acc, &v| acc * x + v)
}
fn encode(v: &[Fp2]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_be_bytes()).collect()
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(len).ok_or(Error::Encoding)?;
        self.0 = rest;
        Ok(part)
    }
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(*self.bytes(N)?.first_chunk().unwrap())
    }
    fn extensions(&mut self, n: usize) -> Result<Vec<Fp2>> {
        (0..n)
            .map(|_| Fp2::from_be_bytes_checked(self.take()?).ok_or(Error::Encoding))
            .collect()
    }
    fn array<const N: usize>(&mut self) -> Result<[Fp2; N]> {
        Ok(self.extensions(N)?.try_into().unwrap())
    }
}
fn split(proof: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut r = Reader(proof);
    let header = BatchHeader::decode(r.bytes(HEADER_BYTES)?).map_err(|_| Error::Bridge)?;
    if !(1..=4).contains(&header.op_count) {
        return Err(Error::Params);
    }
    for _ in 0..header.op_count {
        r.bytes(84)?;
        let [count] = r.take()?;
        if !(1..=2).contains(&count) {
            return Err(Error::Bridge);
        }
        r.bytes(33 * count as usize)?;
    }
    Ok(proof.split_at(proof.len() - r.0.len()))
}
struct Batch<'a> {
    bridge: &'a [u8],
    slots: Vec<PublicSlot>,
    params: StarkParams,
    t: KeccakTranscript,
}
impl<'a> Batch<'a> {
    fn new(
        public: Digest,
        program: Digest,
        scheme: u8,
        bridge: &'a [u8],
        params: StarkParams,
    ) -> Result<Self> {
        let header = params.header()?;
        let slots = reconstruct_statement(public, program, scheme, bridge)
            .map_err(|_| Error::Bridge)?
            .inputs;
        if !(1..=4).contains(&slots.len()) {
            return Err(Error::Params);
        }
        let mut t = KeccakTranscript::new(b"glaux.p2spx.stark.v1");
        t.absorb(
            2,
            &[
                header.as_slice(),
                &CONSTANTS_DIGEST,
                &preprocessed_root(slots.len().next_power_of_two(), params.blowup),
                &public,
                &keccak256(bridge),
            ]
            .concat(),
        )
        .unwrap();
        Ok(Self {
            bridge,
            slots,
            params,
            t,
        })
    }
}

fn valid_nonce(state: Digest, nonce: u64, bits: u8) -> bool {
    let mut data = [0u8; 41];
    data[0] = 8;
    data[1..33].copy_from_slice(&state);
    data[33..].copy_from_slice(&nonce.to_be_bytes());
    u32::from_be_bytes(*keccak256(&data).first_chunk().unwrap()).leading_zeros() >= u32::from(bits)
}
fn grind(state: Digest, bits: u8) -> u64 {
    #[cfg(feature = "std")]
    if bits >= 16 {
        use core::sync::atomic::{AtomicU64, Ordering};
        let best = AtomicU64::new(u64::MAX);
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        std::thread::scope(|s| {
            for start in 0..threads {
                let best = &best;
                s.spawn(move || {
                    for i in (start as u64..).step_by(threads) {
                        if i >= best.load(Ordering::Relaxed) {
                            break;
                        }
                        if valid_nonce(state, i, bits) {
                            best.fetch_min(i, Ordering::Relaxed);
                            break;
                        }
                    }
                });
            }
        });
        return best.into_inner();
    }
    (0..).find(|&i| valid_nonce(state, i, bits)).unwrap()
}

pub fn prove_batch(
    public_inputs_hash: Digest,
    program_id: Digest,
    scheme_id: u8,
    bridge_bytes: &[u8],
    signatures: &[Signature],
    params: StarkParams,
) -> Result<Vec<u8>> {
    let batch = Batch::new(
        public_inputs_hash,
        program_id,
        scheme_id,
        bridge_bytes,
        params,
    )?;
    if signatures.len() != batch.slots.len() {
        return Err(Error::Signature);
    }
    let witnesses: Vec<_> = batch
        .slots
        .iter()
        .zip(signatures)
        .map(|(&public, s)| SignatureWitness {
            public,
            signature: s.clone(),
        })
        .collect();
    let trace = air::try_build_batch_trace(&witnesses).ok_or(Error::Signature)?;
    prove_trace(
        batch,
        trace,
        #[cfg(test)]
        None,
    )
}

fn prove_trace(
    batch: Batch,
    trace: Trace,
    #[cfg(test)] fault: Option<fri::Fault>,
) -> Result<Vec<u8>> {
    let Batch {
        bridge,
        slots,
        params,
        mut t,
    } = batch;
    let n = trace.rows.len();
    let b = params.blowup;
    let size = n * b;
    let mut out = bridge.to_vec();
    out.extend(params.header()?);
    let cfg = AirConfig::default();
    let prep = preprocessed::Preprocessed::new(&cfg, n / SLOT, b);
    assert_eq!(
        prep.tree.root(),
        preprocessed_root(n / SLOT, b),
        "regenerate verifier keys"
    );
    let cols = fft::lde(&trace.rows, b, W);
    let trace_leaf = |i| {
        row::<_, WIDTH>(&cols, i)
            .into_iter()
            .flat_map(Fp::to_be_bytes)
            .collect()
    };
    let main = merkle::Tree::new(0, size, trace_leaf);
    out.extend(main.root());
    t.absorb(3, &main.root()).unwrap();
    let alpha = t.challenge_fp2(16, 0);
    let (chunks, q) = algebra::quotient(&cols, &slots, alpha, b, &cfg, &prep.columns);
    let q_leaf = |i| encode(&row::<_, CHUNKS>(&chunks, i));
    let quot = merkle::Tree::new(1, size, q_leaf);
    out.extend(quot.root());
    t.absorb(4, &quot.root()).unwrap();
    let z = t.challenge_fp2(17, 0);
    let ood = algebra::ood(&trace, &q, z, &cfg);
    #[cfg(test)]
    let ood = {
        let mut ood = ood;
        if matches!(fault, Some(fri::Fault::Fixed)) {
            ood.fixed[5] += Fp2::ONE;
        }
        ood
    };
    drop(trace);
    drop(q);
    out.extend(ood.bytes());
    let deep = Deep::new(&mut t, n, z, &ood);
    let xs = fft::powers(W, fft::root(size), size);
    let mut values = vec![Fp2::ZERO; size];
    parallel(&mut values, |i, v| {
        *v = deep.value(
            xs[i],
            &row(&cols, i),
            &row(&chunks, i),
            &row(&prep.columns, i % (SLOT * b)),
        )
    });
    let layers = fri::commit(
        values,
        &fri::rounds(n, b),
        b,
        &mut t,
        &mut out,
        #[cfg(test)]
        fault,
    );
    let nonce = grind(t.state(), params.grinding).to_be_bytes();
    out.extend(nonce);
    t.absorb(8, &nonce).unwrap();
    let queries = t.query_indices(params.queries, size).ok_or(Error::Params)?;
    main.open(&queries, trace_leaf, &mut out);
    quot.open(&queries, q_leaf, &mut out);
    prep.open(&queries, &mut out);
    for layer in layers {
        layer.open(&queries, &mut out);
    }
    Ok(out)
}

pub fn verify_batch_proof(
    public_inputs_hash: Digest,
    program_id: Digest,
    scheme_id: u8,
    proof_bytes: &[u8],
    params: StarkParams,
) -> Result<()> {
    let (bridge, stark) = split(proof_bytes)?;
    let Batch { slots, mut t, .. } =
        Batch::new(public_inputs_hash, program_id, scheme_id, bridge, params)?;
    let n = slots.len().next_power_of_two() * SLOT;
    let size = n * params.blowup;
    let mut input = Reader(stark);
    if input.take::<4>()? != params.header()? {
        return Err(Error::Params);
    }
    let trace_root: Digest = input.take()?;
    t.absorb(3, &trace_root).unwrap();
    let alpha = t.challenge_fp2(16, 0);
    let quotient_root: Digest = input.take()?;
    t.absorb(4, &quotient_root).unwrap();
    let z = t.challenge_fp2(17, 0);
    let ood = Ood::read(&mut input)?;
    ood.check(z, alpha, &slots)?;
    let deep = Deep::new(&mut t, n, z, &ood);
    let rounds = fri::rounds(n, params.blowup);
    let mut commits = Vec::new();
    for &r in &rounds {
        let hash = input.take()?;
        commits.push((hash, r.challenge(&mut t, hash)));
    }
    let poly = input.extensions(rounds.last().unwrap().count() / params.blowup)?;
    t.absorb(7, &encode(&poly)).unwrap();
    let nonce = input.take()?;
    if !valid_nonce(t.state(), u64::from_be_bytes(nonce), params.grinding) {
        return Err(Error::Grinding);
    }
    t.absorb(8, &nonce).unwrap();
    let queries = t.query_indices(params.queries, size).ok_or(Error::Params)?;
    let main = merkle::read(&mut input, trace_root, 0, size, 8 * WIDTH, &queries)?;
    let quot = merkle::read(&mut input, quotient_root, 1, size, 16 * CHUNKS, &queries)?;
    let period = SLOT * params.blowup;
    let ids = preprocessed::indices(&queries, period);
    let prep = merkle::read(
        &mut input,
        preprocessed_root(n / SLOT, params.blowup),
        preprocessed::LAYER,
        period,
        8 * FIXED,
        &ids,
    )?;
    let mut expected = Vec::new();
    for ((&i, tr), qr) in queries.iter().zip(main).zip(quot) {
        let mut r = Reader(&tr);
        let mut row = [Fp::ZERO; WIDTH];
        for v in &mut row {
            *v = Fp::from_be_bytes_checked(r.take()?).ok_or(Error::Encoding)?;
        }
        let x = W * fft::root(size).pow(i as u64);
        let mut fixed = [Fp::ZERO; FIXED];
        let mut input = Reader(&prep[ids.binary_search(&(i % period)).unwrap()]);
        for v in &mut fixed {
            *v = Fp::from_be_bytes_checked(input.take()?).ok_or(Error::Encoding)?;
        }
        expected.push(deep.value(x, &row, &Reader(&qr).array()?, &fixed));
    }
    fri::check(&mut input, &rounds, &commits, &queries, expected, &poly)?;
    if !input.0.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
