//! Reproduce an outer proof with a recorded fixture nonce.
use super::{K384, L1Proof, L2_PARAMS, PreprocessedCommit, QuorumWrapAir, ROWS, Result, Statement};
use pq_field::{Fp, Fp3};
use pq_hash::{
    GenericMerkleProof, StarkHasher, Transcript,
    k384::{Digest384, K384Transcript},
};
use stark_core::{Opening, Proof, Query};
use std::cell::Cell;

thread_local! {
    static FIXTURE_NONCE: Cell<u64> = const { Cell::new(0) };
}

struct FixtureTranscript(K384Transcript);

impl Transcript for FixtureTranscript {
    type Digest = Digest384;

    fn init(domain: &[u8]) -> Self {
        Self(K384Transcript::init(domain))
    }

    fn absorb_bytes(&mut self, data: &[u8]) {
        self.0.absorb_bytes(data);
    }

    fn absorb_fp(&mut self, value: Fp) {
        self.0.absorb_fp(value);
    }

    fn absorb_fp3(&mut self, value: Fp3) {
        self.0.absorb_fp3(value);
    }

    fn absorb_fp_slice(&mut self, values: &[Fp]) {
        self.0.absorb_fp_slice(values);
    }

    fn absorb_fp3_slice(&mut self, values: &[Fp3]) {
        self.0.absorb_fp3_slice(values);
    }

    fn absorb_digest(&mut self, digest: Digest384) {
        self.0.absorb_digest(digest);
    }

    fn squeeze_fp(&mut self) -> Fp {
        self.0.squeeze_fp()
    }

    fn squeeze_bits(&mut self, bits: u8) -> u32 {
        self.0.squeeze_bits(bits)
    }

    fn valid_nonce(&self, nonce: u64, bits: u8) -> bool {
        self.0.valid_nonce(nonce, bits)
    }

    fn grind(&self, _: u8) -> u64 {
        FIXTURE_NONCE.get()
    }
}

#[derive(Clone, Copy, Debug)]
struct FixtureHasher;

impl StarkHasher for FixtureHasher {
    type Digest = Digest384;
    type Transcript = FixtureTranscript;

    fn hash_leaf(row: &[Fp]) -> Digest384 {
        K384::hash_leaf(row)
    }

    fn hash_pair(left: Digest384, right: Digest384) -> Digest384 {
        K384::hash_pair(left, right)
    }

    fn encode(digest: Digest384, output: &mut Vec<u8>) {
        K384::encode(digest, output);
    }
}

fn opening(source: Opening<FixtureHasher>) -> Opening<K384> {
    Opening {
        row: source.row,
        path: GenericMerkleProof {
            siblings: source.path.siblings,
        },
    }
}

/// Prove the fixture using a recorded nonce. The prover checks its grinding predicate.
pub fn prove_wrap_with_nonce<const M: usize>(
    statement: &Statement,
    statement_hash: [u8; 32],
    l1b: &L1Proof,
    nonce: u64,
) -> Result<Vec<u8>> {
    super::prove_wrap_using::<M>(statement, statement_hash, l1b, |air, public, main| {
        let cache =
            PreprocessedCommit::<FixtureHasher>::new::<QuorumWrapAir<M>>(ROWS, L2_PARAMS, vec![])?;
        let previous = FIXTURE_NONCE.replace(nonce);
        let proof = stark_core::prove(air, &cache, public, main);
        FIXTURE_NONCE.set(previous);
        let proof = proof?;
        Ok(Proof {
            main: proof.main,
            aux: proof.aux,
            quotient: proof.quotient,
            ood: proof.ood,
            fri: proof.fri,
            final_poly: proof.final_poly,
            nonce: proof.nonce,
            queries: proof
                .queries
                .into_iter()
                .map(|query| Query {
                    main: opening(query.main),
                    fixed: query.fixed.map(opening),
                    aux: query.aux.map(opening),
                    quotient: opening(query.quotient),
                    fri: query.fri.into_iter().map(opening).collect(),
                })
                .collect(),
        })
    })
}
