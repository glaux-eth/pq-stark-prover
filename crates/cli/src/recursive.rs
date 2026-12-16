use super::*;
use air::PublicSlot;
use bridge::erc4337_glaux_v2::*;
use std::fs;
type Result<T> = std::result::Result<T, &'static str>;

fn process<const M: usize>(
    mut pairs: Vec<PublicSlot>,
    sigs: Option<Vec<Signature>>,
    public_inputs_hash: [u8; 32],
    wire: &[u8],
) -> Result<Vec<u8>> {
    let count = pairs.len();
    pairs.resize(4 * M, *pairs.last().ok_or("empty statement")?);
    let pairs: &[[PublicSlot; 4]; M] = pairs.as_chunks::<4>().0.try_into().unwrap();
    let Some(mut sigs) = sigs else {
        wrap::verify_wrap(pairs, public_inputs_hash, wire)
            .map_err(|_| "invalid recursive proof")?;
        return Ok(Vec::new());
    };
    if count != sigs.len() {
        return Err("wrong signature count");
    }
    sigs.resize(4 * M, sigs.last().unwrap().clone());
    let cache = stark_core::sig::preprocess::<4>().map_err(|_| "signature setup failed")?;
    let mut proofs = Vec::new();
    for (i, (chunk, signatures)) in pairs.iter().zip(sigs.as_chunks::<4>().0).enumerate() {
        // The previous child is reusable once its four positions are
        // all copies of the final real pair, including that pair itself.
        if 4 * i >= count + 3 {
            proofs.push(proofs.last().cloned().ok_or("missing padding proof")?);
        } else {
            proofs.push(
                stark_core::sig::prove_sig(&cache, chunk, signatures)
                    .map_err(|_| "signature proof failed")?,
            );
        }
    }
    drop(cache);
    let cache = recursion::preprocess_l1::<M>().map_err(|_| "aggregation setup failed")?;
    let children = proofs.as_slice().try_into().unwrap();
    let proof = recursion::prove_l1(children, pairs, &cache).map_err(|_| "aggregation failed")?;
    drop(cache);
    let result = wrap::prove_wrap(pairs, public_inputs_hash, &proof).map_err(|_| "wrap failed")?;
    wrap::verify_wrap(pairs, public_inputs_hash, &result)
        .map_err(|_| "recursive proof failed verification")?;
    Ok(result)
}
pub fn run(cmd: &str, args: &[String]) -> Result<()> {
    let prove = cmd.starts_with("prove-");
    let allowed = if prove {
        ["--bridge", "--signatures", "--out"]
    } else {
        ["--public-inputs-hash", "--program-id", "--proof"]
    };
    let (flags, rest) = args.as_chunks::<2>();
    if !rest.is_empty()
        || flags.iter().enumerate().any(|(i, f)| {
            !allowed.contains(&f[0].as_str()) || flags[..i].iter().any(|other| other[0] == f[0])
        })
    {
        return Err(USAGE);
    }
    let flag = |name: &str| {
        flags
            .iter()
            .find(|f| f[0] == name)
            .map(|f| f[1].as_str())
            .ok_or(USAGE)
    };
    let read = |name: &str| fs::read(flag(name)?).map_err(|_| "cannot read input");
    let data = read(if prove { "--bridge" } else { "--proof" })?;
    let signatures = if prove {
        Some(read("--signatures")?)
    } else {
        None
    };
    let expected = if prove {
        None
    } else {
        Some(decode::<32>(flag("--program-id")?)?)
    };
    let public_inputs_hash = pq_hash::keccak256(data.get(..HEADER_BYTES).ok_or("short header")?);
    if let Ok(hash) = flag("--public-inputs-hash")
        && decode::<32>(hash)? != public_inputs_hash
    {
        println!("{{\"valid\":false}}");
        return Err("unexpected public inputs hash");
    }
    let result = if cmd.contains("-slh-") {
        crate::slh::process(&data, signatures.as_deref(), expected, public_inputs_hash)
    } else {
        scheme3(&data, signatures.as_deref(), expected, public_inputs_hash)
    };
    if !prove {
        println!("{{\"valid\":{}}}", result.is_ok());
        return result.map(|_| ());
    }
    let proof = [data.as_slice(), &result?].concat();
    if let Ok(path) = flag("--out") {
        fs::write(path, &proof).map_err(|_| "cannot write proof")?;
        println!(
            "{{\"proof_bytes\":{},\"public_inputs_hash\":\"{}\"}}",
            proof.len(),
            hex(&public_inputs_hash)
        );
    } else {
        println!("{{\"proof\":\"{}\"}}", hex(&proof));
    }
    Ok(())
}
fn scheme3(
    data: &[u8],
    signatures: Option<&[u8]>,
    expected: Option<[u8; 32]>,
    public_inputs_hash: [u8; 32],
) -> Result<Vec<u8>> {
    let (bridge, wire) = split_bridge(data).map_err(|_| "invalid bridge length")?;
    let (program, sigs) = if let Some(raw) = signatures {
        if !wire.is_empty() {
            return Err("trailing bridge data");
        }
        let header = BatchHeader::decode(&bridge[..HEADER_BYTES]).map_err(|_| "invalid header")?;
        let (chunks, tail) = raw.as_chunks::<SIGNATURE_BYTES>();
        if !tail.is_empty() || chunks.len() > 128 {
            return Err("invalid signature length");
        }
        let sigs = chunks
            .iter()
            .map(|b| Signature::from_bytes(b).map_err(|_| "invalid signature"))
            .collect::<Result<Vec<_>>>()?;
        (header.program_id, Some(sigs))
    } else {
        (expected.ok_or(USAGE)?, None)
    };
    if program != program_id() {
        return Err("unexpected recursive program ID");
    }
    let inputs = reconstruct_statement(public_inputs_hash, program, SCHEME_ID, bridge)
        .map_err(|_| "invalid bridge statement")?
        .inputs;
    match inputs.len() {
        1..=16 => process::<4>(inputs, sigs, public_inputs_hash, wire),
        17..=64 => process::<16>(inputs, sigs, public_inputs_hash, wire),
        65..=128 => process::<32>(inputs, sigs, public_inputs_hash, wire),
        _ => Err("invalid batch size"),
    }
}
