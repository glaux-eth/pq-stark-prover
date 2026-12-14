use super::*;
use bridge::erc4337_glaux_v1::*;
use prover::{StarkParams, peak_trace_cells, prove_batch, verify_batch_proof};
use std::fs;

type Result<T> = std::result::Result<T, &'static str>;
const SCHEME: u8 = SCHEME_ID_P2SPX_C_GL8_128S;
fn demo(seed: Digest, user_op_hash: Digest, slots: usize) -> Result<(Vec<u8>, Vec<Signature>)> {
    if !(1..=4).contains(&slots) {
        return Err("expected 1 to 4 slots");
    }
    let mut keys: Vec<_> = (0..slots)
        .map(|i| {
            let mut s = seed;
            s[31] ^= i as u8;
            keygen_from_seed(s)
        })
        .collect();
    let mut records = Vec::new();
    let mut sigs = Vec::new();
    for (i, pair) in keys.chunks_mut(2).enumerate() {
        pair.sort_by_key(|kp| key_id(&kp.public_key.to_bytes()));
        let mut hash = user_op_hash;
        hash[31] ^= i as u8;
        let op = Operation {
            user_op_hash: hash,
            sender: [1; 20],
            nonce: [i as u8; 32],
        };
        let record = Record {
            op,
            keys: pair.iter().map(|k| k.public_key).collect(),
        };
        let ids = key_set_hash(&record.key_ids()).map_err(|_| "invalid keys")?;
        let msg = op_digest(hash, ids);
        sigs.extend(pair.iter().map(|kp| kp.sign(&msg)));
        records.push(record);
    }
    let leaves: Vec<_> = records.iter().map(|r| r.leaf().unwrap()).collect();
    let header = BatchHeader {
        version: 1,
        chain_id: 1,
        entry_point: [1; 20],
        aggregator: [2; 20],
        batch_seq: 1,
        prev_header_hash: [0; 32],
        op_count: records.len() as u32,
        merkle_batch_root: BatchTree::new(&leaves).unwrap().root(),
        valid_until: 1800000000,
        program_id: [0xbb; 32],
        da_commitment: [0; 32],
    };
    Ok((
        encode_bridge(&header, &records).map_err(|_| "invalid bridge")?,
        sigs,
    ))
}

pub fn run(cmd: &str, args: &[String]) -> Result<()> {
    #[cfg(not(feature = "insecure-fast-test"))]
    let params = StarkParams::V1;
    #[cfg(feature = "insecure-fast-test")]
    let mut args = args.to_vec();
    #[cfg(feature = "insecure-fast-test")]
    let params = if let Some(i) = args.iter().position(|v| v == "--fast") {
        args.remove(i);
        StarkParams::FAST
    } else {
        StarkParams::V1
    };
    let (pairs, tail) = args.as_chunks::<2>();
    if !tail.is_empty()
        || pairs
            .iter()
            .enumerate()
            .any(|(i, p)| pairs[..i].iter().any(|other| p[0] == other[0]))
    {
        return Err(USAGE);
    }
    let allowed: &[&str] = match cmd {
        "prove" => &["--seed", "--user-op-hash", "--out"],
        "prove-batch" => &["--bridge", "--signatures", "--out"],
        "verify-batch" => &["--proof", "--public-inputs-hash", "--program-id"],
        "bench-stark" => &["--slots"],
        _ => return Err(USAGE),
    };
    if pairs.iter().any(|p| !allowed.contains(&p[0].as_str())) {
        return Err(USAGE);
    }
    let get = |name: &str| {
        pairs
            .iter()
            .find(|p| p[0] == name)
            .map(|p| p[1].as_str())
            .ok_or(USAGE)
    };
    let read = |name: &str| fs::read(get(name)?).map_err(|_| "cannot read input");
    if cmd == "verify-batch" {
        let public = decode(get("--public-inputs-hash")?)?;
        let program = decode(get("--program-id")?)?;
        let result = verify_batch_proof(public, program, SCHEME, &read("--proof")?, params);
        println!(r#"{{"valid":{}}}"#, result.is_ok());
        return result.map_err(|_| "invalid batch proof");
    }
    let (bridge, sigs) = match cmd {
        "prove" => demo(
            decode(get("--seed")?)?,
            get("--user-op-hash")
                .ok()
                .map(decode)
                .transpose()?
                .unwrap_or([0xaa; 32]),
            1,
        )?,
        "prove-batch" => {
            let data = read("--signatures")?;
            let (chunks, tail) = data.as_chunks::<SIGNATURE_BYTES>();
            if !tail.is_empty() || !(1..=4).contains(&chunks.len()) {
                return Err("invalid signature count or length");
            }
            let sigs = chunks
                .iter()
                .map(|v| Signature::from_bytes(v).map_err(|_| "invalid signature"))
                .collect::<Result<Vec<_>>>()?;
            (read("--bridge")?, sigs)
        }
        _ => demo(
            [0x42; 32],
            [0xaa; 32],
            get("--slots")?.parse().map_err(|_| "invalid slot count")?,
        )?,
    };
    let (header, _) = decode_bridge(&bridge).map_err(|_| "invalid bridge")?;
    let public = header.public_inputs_hash().map_err(|_| "invalid header")?;
    let program = header.program_id;
    let start = Instant::now();
    let proof = prove_batch(public, program, SCHEME, &bridge, &sigs, params)
        .map_err(|_| "proving failed")?;
    let prove_ms = start.elapsed().as_secs_f64() * 1000.;
    let start = Instant::now();
    verify_batch_proof(public, program, SCHEME, &proof, params)
        .map_err(|_| "proof verification failed")?;
    let verify_ms = start.elapsed().as_secs_f64() * 1000.;
    let extra = if cmd == "bench-stark" {
        String::new()
    } else if let Ok(path) = get("--out") {
        fs::write(path, &proof).map_err(|_| "cannot write proof")?;
        String::new()
    } else {
        format!(r#","proof":"{}""#, hex(&proof))
    };
    println!(
        r#"{{"slots":{},"blowup":{},"queries":{},"grinding":{},"proof_bytes":{},"prove_ms":{prove_ms:.3},"verify_ms":{verify_ms:.3},"peak_trace_cells":{},"public_inputs_hash":"{}","program_id":"{}"{extra}}}"#,
        sigs.len(),
        params.blowup,
        params.queries,
        params.grinding,
        proof.len(),
        peak_trace_cells(sigs.len(), params),
        hex(&public),
        hex(&program)
    );
    Ok(())
}
