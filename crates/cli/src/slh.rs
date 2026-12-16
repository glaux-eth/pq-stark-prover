use bridge::erc4337_glaux_slh_v1::*;
use recursion::{SlhSlot, preprocess_slh_l1a, preprocess_slh_l1b, prove_slh_l1a, prove_slh_l1b};
use slh_dsa::{SIG_LEN, Signature};
type Result<T> = std::result::Result<T, &'static str>;

pub fn process(
    data: &[u8],
    signatures: Option<&[u8]>,
    expected: Option<Digest>,
    hash: Digest,
) -> Result<Vec<u8>> {
    if expected.is_some_and(|id| id != program_id()) {
        return Err("unexpected SLH program ID");
    }
    let (bridge, wire) = split_bridge(data).map_err(|_| "invalid SLH bridge")?;
    let st = reconstruct_statement(hash, program_id(), SCHEME_ID, bridge)
        .map_err(|_| "invalid SLH statement")?;
    let pairs = st.padded_inputs().map_err(|_| "invalid batch size")?;
    let sigs = if let Some(raw) = signatures {
        if !wire.is_empty() {
            return Err("trailing bridge data");
        }
        if raw.len() != st.inputs.len() * SIG_LEN {
            return Err("wrong SLH signature length");
        }
        let sigs = raw
            .as_chunks::<SIG_LEN>()
            .0
            .iter()
            .map(|s| Signature::from_bytes(s).map_err(|_| "invalid SLH signature"))
            .collect::<Result<Vec<_>>>()?;
        for ((key, msg), sig) in st.inputs.iter().zip(&sigs) {
            if !slh_dsa::verify_pure(key, msg, sig) {
                return Err("invalid SLH signature");
            }
        }
        Some(sigs)
    } else {
        None
    };
    match pairs.len() {
        16 => run::<4>(&pairs, sigs, hash, wire),
        64 => run::<16>(&pairs, sigs, hash, wire),
        128 => run::<32>(&pairs, sigs, hash, wire),
        _ => Err("invalid SLH capacity"),
    }
}

fn run<const M: usize>(
    slots: &[SlhSlot],
    sigs: Option<Vec<Signature>>,
    hash: Digest,
    wire: &[u8],
) -> Result<Vec<u8>> {
    let pairs: &[[SlhSlot; 4]; M] = slots
        .as_chunks::<4>()
        .0
        .try_into()
        .map_err(|_| "invalid SLH shape")?;
    let mut result = Vec::new();
    if let Some(sigs) = sigs {
        let l0 = slh_air::preprocess_slh_l0().map_err(|_| "SLH setup failed")?;
        let a = preprocess_slh_l1a().map_err(|_| "L1a setup failed")?;
        let mut groups = Vec::new();
        let mut last = None;
        for (i, group) in pairs.iter().enumerate() {
            // Once the preceding group is entirely the last slot, reuse its L1a proof.
            if i * 4 >= sigs.len() + 3 {
                groups.push(groups.last().cloned().ok_or("missing L1a proof")?);
                continue;
            }
            let mut children = Vec::new();
            for (j, (pk, msg)) in group.iter().enumerate() {
                if let Some(sig) = sigs.get(i * 4 + j) {
                    last = Some(
                        slh_air::prove_slh_l0(&l0, pk, msg, sig)
                            .map_err(|_| "L0 proving failed")?,
                    );
                }
                children.push(last.clone().ok_or("missing L0 proof")?);
            }
            groups.push(
                prove_slh_l1a(&children.try_into().unwrap(), group, &a)
                    .map_err(|_| "L1a proving failed")?,
            );
        }
        drop((l0, a));
        let b = preprocess_slh_l1b::<M>().map_err(|_| "L1b setup failed")?;
        let proof = prove_slh_l1b(&groups.try_into().unwrap(), pairs, &b)
            .map_err(|_| "L1b proving failed")?;
        drop(b);
        result = wrap::prove_wrap_slh(pairs, hash, &proof).map_err(|_| "SLH wrapping failed")?;
    }
    wrap::verify_wrap_slh(pairs, hash, if result.is_empty() { wire } else { &result })
        .map_err(|_| "invalid SLH proof")?;
    Ok(result)
}
