use super::*;
use bridge::erc4337_glaux_v2::{BatchHeader, HEADER_BYTES, reconstruct_statement, split_bridge};
use pq_hash::{GenericMerkleProof, StarkHasher, poseidon2_w12::permute};
use stark_core::{Opening, Query};

// The companion proof exercises the actual witness without grinding in CI.
fn fixture() -> (L1Proof, [[PublicSlot; 4]; 4], BatchHeader, &'static [u8]) {
    let (bridge, wire) = split_bridge(include_bytes!("../../../vectors/v2/n16.bin")).unwrap();
    let h = BatchHeader::decode(&bridge[..HEADER_BYTES]).unwrap();
    let st =
        reconstruct_statement(h.public_inputs_hash().unwrap(), h.program_id, 3, bridge).unwrap();
    let pairs = st.inputs.as_chunks::<4>().0.try_into().unwrap();
    let bytes = include_bytes!("../../../vectors/v2/n16.l1");
    let mut b = bytes.as_chunks::<8>().0.iter();
    let mut read = || Fp::from_be_bytes_checked(*b.next().unwrap()).unwrap();
    let main = core::array::from_fn(|_| read());
    let aux = Some(core::array::from_fn(|_| read()));
    let quotient = core::array::from_fn(|_| read());
    let ood = (0..276)
        .map(|_| Fp3(core::array::from_fn(|_| read())))
        .collect();
    let shape = layout::<4>();
    let fri = (4..shape.len())
        .map(|_| core::array::from_fn(|_| read()))
        .collect();
    let final_poly = (0..64)
        .map(|_| Fp3(core::array::from_fn(|_| read())))
        .collect();
    let nonce = u64::from_be_bytes(*b.next().unwrap());
    let mut read = || Fp::from_be_bytes_checked(*b.next().unwrap()).unwrap();
    let queries = (0..28)
        .map(|_| {
            let mut o = shape.iter().map(|&(width, d)| Opening {
                row: (0..width).map(|_| read()).collect(),
                path: GenericMerkleProof {
                    siblings: (0..d).map(|_| core::array::from_fn(|_| read())).collect(),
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
    let proof = L1Proof {
        main,
        aux,
        quotient,
        ood,
        fri,
        final_poly,
        nonce,
        queries,
    };
    assert_eq!(proof.to_bytes(), bytes.as_slice());
    (proof, pairs, h, wire)
}
#[test]
fn chip_matches_permutation() {
    for j in 0..16 {
        let mut state = core::array::from_fn(|i| fp((12 * j + i) as u64));
        let mut rows = [[Fp::ZERO; WIDTH]; 4];
        let out = p2w12_4row::fill(state, &mut rows);
        permute(&mut state);
        assert_eq!(out, state);
        let dm = pq_hash::Poseidon2W12::hash_pair(
            rows[0][..6].try_into().unwrap(),
            rows[0][6..12].try_into().unwrap(),
        );
        for i in 0..6 {
            assert_eq!(out[i] + rows[3][36 + i], dm[i]);
        }
    }
}
#[test]
fn production_residuals_and_mutations() {
    let (proof, pairs, h, wire) = fixture();
    let public_inputs_hash = h.public_inputs_hash().unwrap();
    let ctx = context(&proof);
    let (p, d) = derive::<4>(&ctx, proof.nonce, &recursion::public_inputs(&pairs)).unwrap();
    assert_eq!(
        ctx.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<_>>(),
        &wire[..8496]
    );
    assert_eq!(proof.nonce.to_be_bytes(), wire[8496..8504]);
    let air = WrapAir::<4> {
        public_inputs_hash,
        table: Table::new::<4>(&ctx, &d).unwrap(),
    };
    let mut main = air.witness(&proof).unwrap();
    check_rows(&air, &main, &p).unwrap();
    let mut reject = |row: usize, col: usize| {
        main[col][row] += Fp::ONE;
        assert_eq!(
            check_rows(&air, &main, &p),
            Err(Error::Constraint),
            "row {row} col {col}"
        );
        main[col][row] -= Fp::ONE;
    };
    for phase in 0..4 {
        for col in [0, 12, 24, 36] {
            reject(8 + phase, col);
        }
    }
    for col in 42..53 {
        reject(12, col);
    }
    reject(33 * 4 + 3, 53);
    let fri = air
        .table
        .q
        .iter()
        .position(|row| row[66] == Fp::ONE)
        .unwrap();
    for col in 54..WIDTH {
        reject((fri + 1) * 4 + 2, col);
    }
    for i in 0..6 {
        reject((fri + i) * 4 + 3, 44);
    }
    for index in [0, 6, 12, 18, 24, 30, 42, 573, 738, 759, 780, 869, 870, 1061] {
        let mut bad = ctx.clone();
        bad[index] += Fp::ONE;
        let table = Table::new::<4>(&bad, &d).unwrap();
        assert!(
            check_rows(
                &WrapAir::<4> {
                    public_inputs_hash,
                    table
                },
                &main,
                &p
            )
            .is_err(),
            "index {index}"
        );
    }
}
#[test]
fn native_roundtrip() {
    let (_, mut pairs, h, wire) = fixture();
    let public_inputs_hash = h.public_inputs_hash().unwrap();
    verify_wrap(&pairs, public_inputs_hash, wire).unwrap();
    for i in [
        0,
        48,
        96,
        144,
        288,
        335,
        336,
        6960,
        8495,
        8496,
        8503,
        8504,
        8600,
        8504 + 2976,
        8504 + 3120,
        8504 + 4656,
        8504 + 4664,
        wire.len() - 1,
    ] {
        let mut bad = wire.to_vec();
        bad[i] ^= 1;
        assert!(verify_wrap(&pairs, public_inputs_hash, &bad).is_err());
    }
    pairs[3][3].1[0] ^= 1;
    assert!(verify_wrap(&pairs, public_inputs_hash, wire).is_err());
    assert!(l1_key::<2>().is_err());
}
#[test]
fn recomputed_header_hash_rejects_reuse() {
    let (_, pairs, h, wire) = fixture();
    let mutations: [fn(&mut BatchHeader); 7] = [
        |h| h.valid_until += 1,
        |h| h.batch_seq += 1,
        |h| h.prev_header_hash[0] ^= 1,
        |h| h.da_commitment[0] ^= 1,
        |h| h.chain_id += 1,
        |h| h.entry_point[0] ^= 1,
        |h| h.aggregator[0] ^= 1,
    ];
    for mutate in mutations {
        let mut changed = h.clone();
        mutate(&mut changed);
        let hash = pq_hash::keccak256(&changed.encode().unwrap());
        assert_eq!(hash, changed.public_inputs_hash().unwrap());
        assert!(verify_wrap(&pairs, hash, wire).is_err());
    }
}

#[test]
fn dimensions() {
    fn check<const M: usize>(slots: usize) {
        let d = L1Derived {
            draws: [1; 28],
            ..Default::default()
        };
        let t = Table::new::<M>(&[Fp::ZERO; CONTEXT], &d).unwrap();
        assert_eq!(t.slots, slots);
        assert_eq!(
            t.s.iter()
                .filter(|row| row.iter().any(|&v| v != Fp::ZERO))
                .count(),
            56
        );
        assert!(slots <= 256);
        assert_eq!(stark_core::ood_len::<WrapAir<M>>(), 120);
        assert_eq!(stark_core::ood_len::<RecAir<M>>(), 276);
    }
    check::<4>(198);
    check::<16>(226);
    check::<32>(234);
}

// Degree in units of one row. The three public polynomial domains have
// degrees 3n/4, 32*(256-1) and 8192-1 respectively.
#[derive(Clone, Copy, Default)]
struct Degree(usize);
impl Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}
impl core::ops::Add for Degree {
    type Output = Self;
    fn add(self, b: Self) -> Self {
        Self(self.0.max(b.0))
    }
}
impl core::ops::Sub for Degree {
    type Output = Self;
    fn sub(self, b: Self) -> Self {
        Self(self.0.max(b.0))
    }
}
impl core::ops::Mul for Degree {
    type Output = Self;
    fn mul(self, b: Self) -> Self {
        Self(self.0.saturating_add(b.0))
    }
}
#[test]
fn degree_bound() {
    let mut degrees = Vec::new();
    evaluate(
        &Frame {
            x: Degree(1),
            current: &[Degree(ROWS - 1); WIDTH],
            next: &[Degree(ROWS - 1); NEXT.len()],
            public: &[],
            public_eval: Degree(0),
            challenges: [Degree(0); 2],
        },
        [Degree(3 * 8192); 4],
        &[Degree(32 * 255); Q],
        &[Degree(8191); S],
        &[Degree(0); K],
        |v| degrees.push(v.0),
    );
    assert_eq!(degrees.len(), RESIDUALS);
    assert_eq!(degrees.iter().max(), Some(&(7 * (ROWS - 1) + 3 * 8192)));
    assert!(degrees.iter().all(|&d| d < WrapAir::<4>::MAX_DEGREE * ROWS));
}
