//! Read a trusted, fixed-shape companion proof for the production tests.
use pq_field::{Fp, Fp3};
use pq_hash::{GenericMerkleProof, StarkHasher};
use stark_core::{Air, Opening, Params, Proof, Query, ood_len};

pub fn read<A: Air, H: StarkHasher<Digest = [Fp; 6]>>(
    bytes: &[u8],
    params: Params,
    shape: &[(usize, usize)],
) -> Proof<H> {
    let mut chunks = bytes.as_chunks::<8>().0.iter();
    let mut fp = || Fp::from_be_bytes_checked(*chunks.next().unwrap()).unwrap();
    let main = core::array::from_fn(|_| fp());
    let aux = Some(core::array::from_fn(|_| fp()));
    let quotient = core::array::from_fn(|_| fp());
    let ood = (0..ood_len::<A>())
        .map(|_| Fp3(core::array::from_fn(|_| fp())))
        .collect();
    let fri = (4..shape.len())
        .map(|_| core::array::from_fn(|_| fp()))
        .collect();
    let final_poly = (0..params.final_len)
        .map(|_| Fp3(core::array::from_fn(|_| fp())))
        .collect();
    let nonce = u64::from_be_bytes(*chunks.next().unwrap());
    let mut fp = || Fp::from_be_bytes_checked(*chunks.next().unwrap()).unwrap();
    let queries = (0..params.queries)
        .map(|_| {
            let mut o = shape.iter().map(|&(width, depth)| Opening {
                row: (0..width).map(|_| fp()).collect(),
                path: GenericMerkleProof {
                    siblings: (0..depth).map(|_| core::array::from_fn(|_| fp())).collect(),
                },
            });
            Query {
                main: o.next().unwrap(),
                fixed: o.next(),
                aux: o.next(),
                quotient: o.next().unwrap(),
                fri: o.collect(),
            }
        })
        .collect();
    let proof = Proof {
        main,
        aux,
        quotient,
        ood,
        fri,
        final_poly,
        nonce,
        queries,
    };
    assert_eq!(proof.to_bytes(), bytes);
    proof
}
