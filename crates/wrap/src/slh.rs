//! Outer proof binding the scheme 1 aggregation to its batch header.
use super::*;
use bridge::erc4337_glaux_slh_v1 as bridge_slh;
use recursion::{RecSlhAggAir, SLH_L1B_VK_DIGESTS, SlhSlot, slh_public_inputs};

pub struct WrapSlhAir<const M: usize> {
    pub(super) public_inputs_hash: [u8; 32],
    pub(super) table: Table,
}
impl<const M: usize> Air for WrapSlhAir<M> {
    const DOMAIN: &'static [u8] = b"glaux.wrap.slh.v1";
    const MAIN_COLS: usize = WIDTH;
    const PREP_COLS: usize = 0;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = NEXT;
    const NUM_CONSTRAINTS: usize = RESIDUALS;
    const MAX_DEGREE: usize = 8;
    const PUBLIC_INPUTS_LEN: usize = 12;
    fn public_inputs_hash(&self) -> Option<[u8; 32]> {
        Some(self.public_inputs_hash)
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        let (sel, q, s) = self.table.eval(f.x);
        evaluate(&f, sel, &q, &s, &self.table.constants.map(F::lift), emit);
    }
}
pub fn slh_l2_key() -> Key<K384> {
    l2_key()
}

impl<const M: usize> Inner<M> for RecSlhAggAir<M> {
    const ROOTS: [[u64; 6]; 3] = SLH_L1B_ROOTS;
    const PREFIXES: [[u8; 48]; 5] = SLH_L1B_VK_DIGESTS;
    fn air() -> Result<Self> {
        Self::new()
    }
}
pub fn slh_l1b_key<const M: usize>() -> Result<L1Key> {
    inner_key::<M, RecSlhAggAir<M>>()
}
/// Supply ordered key/message pairs, including repeat-last padding.
pub fn prove_wrap_slh<const M: usize>(
    pairs: &[[SlhSlot; 4]; M],
    public_inputs_hash: [u8; 32],
    l1: &L1Proof,
) -> Result<Vec<u8>> {
    prove_for::<M, RecSlhAggAir<M>, WrapSlhAir<M>>(
        &slh_public_inputs(pairs.as_flattened()),
        l1,
        |table| WrapSlhAir {
            public_inputs_hash,
            table,
        },
    )
}
/// Verify a detached proof. Use [verify_bridge_slh] for a complete bridge.
pub fn verify_wrap_slh<const M: usize>(
    pairs: &[[SlhSlot; 4]; M],
    public_inputs_hash: [u8; 32],
    bytes: &[u8],
) -> Result<()> {
    verify_for::<M, RecSlhAggAir<M>, WrapSlhAir<M>>(
        &slh_public_inputs(pairs.as_flattened()),
        bytes,
        |table| WrapSlhAir {
            public_inputs_hash,
            table,
        },
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum SlhBridgeError {
    Bridge(bridge_slh::Error),
    Proof(Error),
}

/// Verify a scheme 1 bridge and return the authenticated header for deployment checks.
pub fn verify_bridge_slh<const M: usize>(
    bytes: &[u8],
    expected_program_id: [u8; 32],
) -> core::result::Result<bridge_slh::BatchHeader, SlhBridgeError> {
    let (bridge, proof) = bridge_slh::split_bridge(bytes).map_err(SlhBridgeError::Bridge)?;
    let hash = pq_hash::keccak256(&bridge[..bridge_slh::HEADER_BYTES]);
    let statement =
        bridge_slh::reconstruct_statement(hash, expected_program_id, bridge_slh::SCHEME_ID, bridge)
            .map_err(SlhBridgeError::Bridge)?;
    let padded = statement.padded_inputs().map_err(SlhBridgeError::Bridge)?;
    let pairs = padded
        .as_chunks::<4>()
        .0
        .try_into()
        .map_err(|_| SlhBridgeError::Proof(Error::Parameters))?;
    verify_wrap_slh::<M>(pairs, hash, proof).map_err(SlhBridgeError::Proof)?;
    Ok(statement.header)
}

#[cfg(test)]
#[path = "../../../vectors/slh/fixture.rs"]
mod fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use bridge::erc4337_glaux_v2::program_id as scheme3_program_id;

    #[test]
    fn l1b_layout_and_slots() {
        fn check<const M: usize>(slots: usize) {
            type A<const N: usize> = RecSlhAggAir<N>;
            assert_eq!(stark_core::ood_len::<A<M>>(), 276);
            assert_eq!(stark_core::ood_len::<WrapSlhAir<M>>(), 120);
            assert_eq!(
                slh_l2_key().prefix::<WrapSlhAir<M>>().unwrap().state(),
                SLH_L2_PREFIX
            );
            let d = L1Derived {
                draws: [1; 28],
                ..Default::default()
            };
            let table = Table::for_inner::<M, A<M>>(&[Fp::ZERO; CONTEXT], &d).unwrap();
            assert_eq!(table.slots, slots);
            assert!(slots <= 256);
            let air = WrapSlhAir::<M> {
                table,
                public_inputs_hash: [7; 32],
            };
            assert_eq!(air.public_inputs_hash(), Some([7; 32]));
            assert_ne!(
                slh_l1b_key::<M>().unwrap().root,
                l1_key::<M>().unwrap().root
            );
        }
        check::<4>(198);
        check::<16>(226);
        check::<32>(234);
        assert!(slh_l1b_key::<2>().is_err());
        assert_eq!(SLH_L1B_ROOTS, recursion::SLH_L1B_PREP_ROOTS[2..]);
    }

    #[test]
    fn two_key_five_signatures_padded_to_sixteen() {
        use bridge_slh::*;
        let bytes = include_bytes!("../../../vectors/slh/n5.bin");
        let (bridge, wire) = split_bridge(bytes).unwrap();
        let (header, records) = decode_bridge(bridge).unwrap();
        assert_eq!(verify_bridge_slh::<4>(bytes, program_id()).unwrap(), header);
        assert_eq!(header.op_count, 4);
        assert_eq!(records[0].keys.len(), 2);
        let hash = header.public_inputs_hash().unwrap();
        let statement = reconstruct_statement(hash, program_id(), SCHEME_ID, bridge).unwrap();
        assert_eq!(statement.inputs.len(), 5);
        let padded = statement.padded_inputs().unwrap();
        assert_eq!(padded.len(), 16);
        assert_eq!(padded[0].1, padded[1].1);
        assert_ne!(padded[0].0, padded[1].0);
        assert!(padded[5..].iter().all(|v| *v == padded[4]));
        let pairs: &[[SlhSlot; 4]; 4] = padded.as_chunks::<4>().0.try_into().unwrap();
        let mut bad = *pairs;
        bad[0].swap(0, 1);
        assert!(verify_wrap_slh(&bad, hash, wire).is_err());
        let mut bad = *pairs;
        bad[3][3] = pairs[0][1];
        assert!(verify_wrap_slh(&bad, hash, wire).is_err());
    }

    #[test]
    fn full_4layer_n16_e2e_and_header_mutations() {
        use bridge_slh::*;
        let bytes = include_bytes!("../../../vectors/slh/n16.bin");
        let (bridge, wire) = split_bridge(bytes).unwrap();
        let (header, records) = decode_bridge(bridge).unwrap();
        assert_eq!(verify_bridge_slh::<4>(bytes, program_id()).unwrap(), header);
        assert_eq!(
            verify_bridge_slh::<4>(bytes, scheme3_program_id()),
            Err(SlhBridgeError::Bridge(bridge_slh::Error::PublicInputs))
        );
        assert_eq!(
            verify_bridge_slh::<16>(bytes, program_id()),
            Err(SlhBridgeError::Proof(stark_core::Error::Parameters))
        );
        assert_eq!(encode_bridge(&header, &records).unwrap(), bridge);
        let hash = header.public_inputs_hash().unwrap();
        let st = reconstruct_statement(hash, program_id(), SCHEME_ID, bridge).unwrap();
        let padded = st.padded_inputs().unwrap();
        let pairs: &[[SlhSlot; 4]; 4] = padded.as_chunks::<4>().0.try_into().unwrap();
        let public = slh_public_inputs(&padded);
        let child: L1Proof = fixture::read::<RecSlhAggAir<4>, _>(
            include_bytes!("../../../vectors/slh/n16.l1b"),
            L1_PARAMS,
            &layout::<4>(),
        );
        recursion::verify_slh_l1b::<4>(&slh_l1b_key::<4>().unwrap(), &public, &child).unwrap();
        let ctx = context(&child);
        assert!(
            ctx.iter()
                .flat_map(|x| x.to_be_bytes())
                .eq(wire[..8496].iter().copied())
        );
        assert_eq!(child.nonce.to_be_bytes(), wire[8496..8504]);
        let (p, d) = derive::<4, RecSlhAggAir<4>>(&ctx, child.nonce, &public).unwrap();
        let table = Table::for_inner::<4, RecSlhAggAir<4>>(&ctx, &d).unwrap();
        let air = WrapSlhAir::<4> {
            table,
            public_inputs_hash: hash,
        };
        check_rows(&air.table, &air.witness(&child).unwrap(), &p).unwrap();
        let changes: [fn(&mut BatchHeader); 7] = [
            |h| h.valid_until += 1,
            |h| h.batch_seq += 1,
            |h| h.prev_header_hash[0] ^= 1,
            |h| h.da_commitment[0] ^= 1,
            |h| h.chain_id += 1,
            |h| h.entry_point[0] ^= 1,
            |h| h.aggregator[0] ^= 1,
        ];
        for change in changes {
            let mut h = header.clone();
            change(&mut h);
            let mut changed = encode_bridge(&h, &records).unwrap();
            changed.extend_from_slice(wire);
            assert!(matches!(
                verify_bridge_slh::<4>(&changed, program_id()),
                Err(SlhBridgeError::Proof(_))
            ));
        }
        for i in [HEADER_BYTES, HEADER_BYTES + 33] {
            let mut changed = bytes.to_vec();
            changed[i] ^= 1;
            assert_eq!(
                verify_bridge_slh::<4>(&changed, program_id()),
                Err(SlhBridgeError::Bridge(bridge_slh::Error::Root))
            );
        }
        for i in [
            0,
            48,
            96,
            144,
            288,
            336,
            6960,
            8495,
            8496,
            8503,
            8504,
            8504 + 4656,
            8504 + 4664,
            wire.len() - 1,
        ] {
            let mut bad = bytes.to_vec();
            bad[bridge.len() + i] ^= 1;
            assert!(
                verify_bridge_slh::<4>(&bad, program_id()).is_err(),
                "byte {i}"
            );
        }
        let mut bad = *pairs;
        bad[3][3].0[0] ^= 1;
        assert!(verify_wrap_slh(&bad, hash, wire).is_err());
        let mut bad = *pairs;
        bad[0][0].1[0] ^= 1;
        assert!(verify_wrap_slh(&bad, hash, wire).is_err());
    }

    #[test]
    fn slh_bridge_rejects_proof_from_another_batch() {
        let (bridge, _) =
            bridge_slh::split_bridge(include_bytes!("../../../vectors/slh/n5.bin")).unwrap();
        let (_, proof) =
            bridge_slh::split_bridge(include_bytes!("../../../vectors/slh/n16.bin")).unwrap();
        assert!(matches!(
            verify_bridge_slh::<4>(&[bridge, proof].concat(), bridge_slh::program_id()),
            Err(SlhBridgeError::Proof(_))
        ));
    }

    #[test]
    fn l2_wrap_verifiers_reject_cross_scheme_replay() {
        use bridge::erc4337_glaux_v2 as bridge_v2;
        let (slh_bridge, slh_proof) =
            bridge_slh::split_bridge(include_bytes!("../../../vectors/slh/n16.bin")).unwrap();
        let (v2_bridge, v2_proof) =
            bridge_v2::split_bridge(include_bytes!("../../../vectors/v2/n16.bin")).unwrap();
        let slh_hash = pq_hash::keccak256(&slh_bridge[..bridge_slh::HEADER_BYTES]);
        let v2_hash = pq_hash::keccak256(&v2_bridge[..bridge_v2::HEADER_BYTES]);
        let slh = bridge_slh::reconstruct_statement(
            slh_hash,
            bridge_slh::program_id(),
            bridge_slh::SCHEME_ID,
            slh_bridge,
        )
        .unwrap();
        let v2 =
            bridge_v2::reconstruct_statement(v2_hash, scheme3_program_id(), 3, v2_bridge).unwrap();
        let padded = slh.padded_inputs().unwrap();
        let slh_pairs = padded.as_chunks::<4>().0.try_into().unwrap();
        let v2_pairs = v2.inputs.as_chunks::<4>().0.try_into().unwrap();
        verify_wrap_slh::<4>(slh_pairs, slh_hash, slh_proof).unwrap();
        crate::verify_wrap::<4>(v2_pairs, v2_hash, v2_proof).unwrap();
        assert!(crate::verify_wrap::<4>(v2_pairs, slh_hash, slh_proof).is_err());
        assert!(verify_wrap_slh::<4>(slh_pairs, v2_hash, v2_proof).is_err());
    }
}
