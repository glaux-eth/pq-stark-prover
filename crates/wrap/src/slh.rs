//! Outer proof binding the scheme 1 aggregation to its batch header.
use super::*;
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
/// The header commitment comes from the independently reconstructed batch.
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

#[cfg(test)]
#[path = "../../../vectors/slh/fixture.rs"]
mod fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use bridge::erc4337_glaux_slh_v1 as bridge_slh;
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
    }

    #[test]
    fn two_key_five_signatures_padded_to_sixteen() {
        use bridge_slh::*;
        let (bridge, wire) = split_bridge(include_bytes!("../../../vectors/slh/n5.bin")).unwrap();
        let (header, records) = decode_bridge(bridge).unwrap();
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
        verify_wrap_slh(pairs, hash, wire).unwrap();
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
        let (bridge, wire) = split_bridge(include_bytes!("../../../vectors/slh/n16.bin")).unwrap();
        let (header, records) = decode_bridge(bridge).unwrap();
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
        verify_wrap_slh(pairs, hash, wire).unwrap();
        assert!(reconstruct_statement(hash, scheme3_program_id(), 3, bridge).is_err());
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
            let new_hash = h.public_inputs_hash().unwrap();
            reconstruct_statement(
                new_hash,
                program_id(),
                1,
                &encode_bridge(&h, &records).unwrap(),
            )
            .unwrap();
            assert!(verify_wrap_slh(pairs, new_hash, wire).is_err());
        }
        for i in [HEADER_BYTES, HEADER_BYTES + 33] {
            let mut changed = bridge.to_vec();
            changed[i] ^= 1;
            assert!(reconstruct_statement(hash, program_id(), 1, &changed).is_err());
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
            let mut bad = wire.to_vec();
            bad[i] ^= 1;
            assert!(verify_wrap_slh(pairs, hash, &bad).is_err(), "byte {i}");
        }
        let mut bad = *pairs;
        bad[3][3].0[0] ^= 1;
        assert!(verify_wrap_slh(&bad, hash, wire).is_err());
        let mut bad = *pairs;
        bad[0][0].1[0] ^= 1;
        assert!(verify_wrap_slh(&bad, hash, wire).is_err());
    }
}
