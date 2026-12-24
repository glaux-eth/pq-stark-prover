//! Count-mode proofs for the windowed ERC-1271 signer and controller.
use crate::bench::test_keys;
use pq_hash::keccak256;
use quorum_air::{
    Word,
    encoding::{Mode, Policy, encode_hash},
    l0,
    roster::{Member, ROSTER_SIZE, Roster, key_id},
    wrap::prove_wrap,
};
use quorum_prover::{
    ActionPreimage, Approval, Capacity, ParentStatement, ProveRequest, by_capacity,
    checkpoint::Checkpoints,
    encode_quorum_proof, prove_streaming, verify_quorum_proof,
    wire::{ACTION_TAG, PROGRAM_ID, statement_hash},
};
use std::{collections::BTreeMap, ffi::OsString, fmt::Write, fs, process::ExitCode};

pub const USAGE: &str = "quorum-prover prove --preimage 0x<64 hex> \
    (--signer ADDRESS | --controller ADDRESS --nonce N --target ADDRESS --value N --gas-limit N) --chain-id N \
    --valid-after N --valid-until N --capacity 16|64|128 --threshold N --epoch N --blinded [--fp4|--fp4-compact128|--fp4-compact128-v2] \
    (--roster FILE | --test-roster-size N) (--inputs-only | --signers I,J,... [--signatures FILE] \
    [--out FILE] [--checkpoint-dir DIR] [--deterministic])";

fn hex<const N: usize>(value: &str) -> Result<[u8; N], String> {
    let bad = || format!("expected 0x followed by {} hexadecimal digits", 2 * N);
    let s = value
        .strip_prefix("0x")
        .filter(|s| s.len() == 2 * N && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(bad)?;
    Ok(std::array::from_fn(|i| {
        u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()
    }))
}

/// `0x` followed by lowercase hexadecimal digits.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::from("0x");
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

fn number(s: &str) -> Result<u64, String> {
    s.parse()
        .map_err(|_| "expected unsigned decimal integer".into())
}

fn parse(args: &[OsString]) -> Result<BTreeMap<&str, &str>, String> {
    let mut flags = BTreeMap::new();
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let name = flag.to_str().ok_or("invalid flag")?;
        let value = match name {
            "--inputs-only"
            | "--blinded"
            | "--deterministic"
            | "--fp4"
            | "--fp4-compact128"
            | "--fp4-compact128-v2" => "",
            "--controller" | "--nonce" | "--target" | "--value" | "--gas-limit" | "--preimage"
            | "--signer" | "--chain-id" | "--valid-after" | "--valid-until" | "--epoch"
            | "--threshold" | "--capacity" | "--roster" | "--signatures" | "--signers"
            | "--test-roster-size" | "--out" | "--checkpoint-dir" => args
                .next()
                .and_then(|v| v.to_str())
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(|| format!("missing value for {name}"))?,
            _ => return Err(format!("unknown option {name}")),
        };
        if flags.insert(name, value).is_some() {
            return Err(format!("repeated option {name}"));
        }
    }
    Ok(flags)
}

fn execute(args: &[OsString]) -> Result<(), String> {
    let flags = parse(args)?;
    let get = |k: &str| flags.get(k).copied().ok_or_else(|| format!("missing {k}"));
    let digest: Word = hex(get("--preimage")?).map_err(|e| format!("--preimage: {e}"))?;
    let mut words = [[0; 32]; 14];
    if let Some(controller) = flags.get("--controller") {
        if flags.contains_key("--signer") {
            return Err("choose --signer or --controller".into());
        }
        words[2][12..].copy_from_slice(&hex::<20>(controller)?);
        words[7][24..].copy_from_slice(&number(get("--nonce")?)?.to_be_bytes());
        words[8][12..].copy_from_slice(&hex::<20>(get("--target")?)?);
        if words[2] == words[8] {
            return Err("controller cannot target itself".into());
        }
        words[9][24..].copy_from_slice(&number(get("--value")?)?.to_be_bytes());
        words[10][24..].copy_from_slice(&number(get("--gas-limit")?)?.to_be_bytes());
    } else {
        if ["--nonce", "--target", "--value", "--gas-limit"]
            .iter()
            .any(|k| flags.contains_key(k))
        {
            return Err("controller fields require --controller".into());
        }
        words[2][12..].copy_from_slice(&hex::<20>(get("--signer")?)?);
        words[8] = words[2];
    }
    if words[8][..31] == [0; 31] && words[8][31] == 5 {
        return Err("invalid wire target".into());
    }
    let chain = number(get("--chain-id")?)?;
    let after = number(get("--valid-after")?)?;
    let until = number(get("--valid-until")?)?;
    if until == 0 || after > until {
        return Err("invalid validity window".into());
    }
    get("--blinded")?;
    let policy = Policy::new(
        Mode::Unweighted,
        get("--capacity")?.parse().map_err(|_| "invalid capacity")?,
        get("--threshold")?
            .parse()
            .map_err(|_| "invalid threshold")?,
        number(get("--epoch")?)?,
    )
    .map_err(|e| format!("policy: {e:?}"))?;
    let capacity = Capacity::from_policy(policy);
    let compact = flags.contains_key("--fp4-compact128");
    let v2 = flags.contains_key("--fp4-compact128-v2");
    if (compact && v2) || ((compact || v2) && flags.contains_key("--fp4")) {
        return Err("choose one Fp4 profile".into());
    }
    if v2 && capacity == Capacity::C16 {
        return Err("--fp4-compact128-v2 requires capacity 64 or 128".into());
    }
    let quartic = compact || v2 || flags.contains_key("--fp4");
    if quartic && flags.contains_key("--checkpoint-dir") {
        return Err("Fp4 does not use v0.5.1 checkpoints".into());
    }
    let deterministic = flags.contains_key("--deterministic");
    if flags.contains_key("--inputs-only")
        && [
            "--signers",
            "--signatures",
            "--out",
            "--checkpoint-dir",
            "--deterministic",
        ]
        .iter()
        .any(|k| flags.contains_key(k))
    {
        return Err("--inputs-only cannot be combined with proof options".into());
    }
    if deterministic && !cfg!(feature = "fixtures") {
        return Err("deterministic test vectors require --features fixtures".into());
    }
    let (members, keys) = match (flags.get("--roster"), flags.get("--test-roster-size")) {
        (Some(path), None) if !deterministic => {
            let bytes = fs::read(path).map_err(|e| format!("roster: {e}"))?;
            let (words, tail) = bytes.as_chunks::<32>();
            if !tail.is_empty() || words.len() > ROSTER_SIZE {
                return Err("invalid roster length".into());
            }
            (
                words
                    .iter()
                    .map(|&public_key| Member {
                        public_key,
                        weight: 1,
                    })
                    .collect(),
                vec![],
            )
        }
        (None, Some(n)) if !flags.contains_key("--signatures") => {
            let size = number(n)?;
            if !(1..=ROSTER_SIZE as u64).contains(&size) {
                return Err("invalid test roster size".into());
            }
            test_keys(size as u8)
        }
        _ => {
            return Err(
                "choose one roster source, deterministic mode is for test keys only".into(),
            );
        }
    };
    let roster = Roster::new(&members).map_err(|e| format!("roster: {e:?}"))?;
    if !roster.meets_policy(policy) {
        return Err("unreachable threshold".into());
    }
    let roster_root = encode_hash(roster.root());
    let policy_word = policy.to_bytes();
    words[0] = ACTION_TAG;
    words[1][24..].copy_from_slice(&chain.to_be_bytes());
    words[3] = if v2 {
        quorum_prover::compact128_v2::PROGRAM_ID
    } else if compact {
        quorum_prover::compact128::PROGRAM_ID
    } else if quartic {
        quorum_prover::fp4::PROGRAM_ID
    } else {
        PROGRAM_ID
    };
    words[4..6].as_flattened_mut()[..48].copy_from_slice(&roster_root);
    words[6] = policy_word;
    words[11] = digest;
    words[12][24..].copy_from_slice(&after.to_be_bytes());
    words[13][24..].copy_from_slice(&until.to_be_bytes());
    let action = ActionPreimage::Execute(words);
    let stmt = ParentStatement {
        roster_root,
        action_digest: keccak256(action.as_bytes()),
        policy_word,
    };
    let hash = if v2 {
        quorum_prover::compact128_v2::statement_hash(&stmt.to_bytes())
    } else if compact {
        quorum_prover::compact128::statement_hash(&stmt.to_bytes())
    } else if quartic {
        quorum_prover::fp4::statement_hash(&stmt.to_bytes())
    } else {
        statement_hash(&stmt.to_bytes())
    };
    let inputs = format!(
        r#""preimage":"{}","roster_root":"{}","policy_word":"{}","action_digest":"{}","statement_hash":"{}","action_preimage":"{}""#,
        encode(&digest),
        encode(&roster_root),
        encode(&policy_word),
        encode(&stmt.action_digest),
        encode(&hash),
        encode(action.as_bytes())
    );
    if flags.contains_key("--inputs-only") {
        println!("{{{inputs}}}");
        return Ok(());
    }
    let mut indices = vec![];
    for s in get("--signers")?.split(',') {
        let i: usize = s.parse().map_err(|_| "invalid signer index")?;
        if i >= members.len() || indices.contains(&i) {
            return Err("unknown or duplicate signer".into());
        }
        indices.push(i);
    }
    if indices.len() < policy.threshold() as usize || indices.len() > capacity as usize {
        return Err("wrong signer count".into());
    }
    let sigs = if keys.is_empty() {
        let raw = fs::read(get("--signatures")?).map_err(|e| format!("signatures: {e}"))?;
        if raw.len() != indices.len() * slh_dsa::SIG_LEN {
            return Err("wrong signature length".into());
        }
        raw.as_chunks::<{ slh_dsa::SIG_LEN }>()
            .0
            .iter()
            .copied()
            .map(slh_dsa::Signature)
            .collect::<Vec<_>>()
    } else {
        indices
            .iter()
            .map(|&i| slh_dsa::sign_pure(&keys[i], &stmt.action_digest, None))
            .collect()
    };
    drop(keys);
    for (&i, sig) in indices.iter().zip(&sigs) {
        if !slh_dsa::verify_pure(
            &slh_dsa::PublicKey::from_bytes(&members[i].public_key),
            &stmt.action_digest,
            sig,
        ) {
            return Err(format!("invalid signature for member {i}"));
        }
    }
    let files = flags
        .get("--checkpoint-dir")
        .map(|dir| {
            Checkpoints::open(
                std::path::Path::new(dir),
                stmt,
                capacity,
                indices.len() as u8,
                members.len() as u8,
            )
        })
        .transpose()
        .map_err(|e| format!("{e:?}"))?;
    let prove = || -> Result<Vec<u8>, String> {
        if quartic {
            use quorum_air::fp4 as air;
            use quorum_prover::fp4;
            let cache = air::preprocess_slh_l0().map_err(|e| format!("L0: {e:?}"))?;
            let mut approvals = Vec::new();
            for (slot, (&i, sig)) in indices.iter().zip(&sigs).enumerate() {
                let public_key = members[i].public_key;
                let path = roster
                    .path(&encode_hash(key_id(&public_key)))
                    .ok_or("missing roster path")?;
                let l0 =
                    air::prove_l0_slot(&cache, &public_key, &stmt.action_digest, sig, slot as u32)
                        .map_err(|e| format!("L0: {e:?}"))?;
                approvals.push(fp4::Approval {
                    public_key,
                    weight: 1,
                    index: path.index,
                    path: path.siblings,
                    l0,
                });
            }
            drop(cache);
            let certificate = fp4::prove(fp4::ProveRequest {
                stmt,
                roster,
                approvals,
            })
            .map_err(|e| format!("fold: {e:?}"))?;
            let wrap = if v2 {
                quorum_prover::compact128_v2::wrap
            } else if compact {
                quorum_prover::compact128::wrap
            } else {
                fp4::wrap
            };
            return wrap(&certificate, &action).map_err(|e| format!("wrap: {e:?}"));
        }
        let mut cache = None;
        let mut approvals = vec![];
        for (slot, (&i, sig)) in indices.iter().zip(&sigs).enumerate() {
            eprintln!("L0 {}/{}", slot + 1, indices.len());
            let public_key = members[i].public_key;
            let path = roster
                .path(&encode_hash(key_id(&public_key)))
                .ok_or("missing roster path")?;
            let l0 = Checkpoints::l0_or_prove(
                files.as_ref(),
                slot,
                &public_key,
                &stmt.action_digest,
                || {
                    let prep = match &cache {
                        Some(c) => c,
                        None => cache.insert(l0::preprocess_slh_l0()?),
                    };
                    Ok(l0::prove_l0_slot(
                        prep,
                        &public_key,
                        &stmt.action_digest,
                        sig,
                        slot as u32,
                    )?)
                },
            )
            .map_err(|e| format!("L0: {e:?}"))?;
            approvals.push(Approval {
                public_key,
                weight: 1,
                index: path.index,
                path: path.siblings,
                l0,
            });
        }
        drop(cache);
        eprintln!("Padding and folding");
        let (certificate, _) = prove_streaming(
            ProveRequest {
                stmt,
                roster,
                approvals,
            },
            files.as_ref(),
        )
        .map_err(|e| format!("fold: {e:?}"))?;
        eprintln!("L2 wrap");
        let wrapped = by_capacity!(capacity, prove_wrap(&stmt, hash, &certificate.l1b))
            .map_err(|e| format!("wrap: {e:?}"))?;
        let wire = encode_quorum_proof(&certificate.statement, &action, &wrapped);
        verify_quorum_proof(hash, policy_word, &wire).map_err(|e| format!("verify: {e:?}"))?;
        Ok(wire)
    };
    let wire = if deterministic {
        #[cfg(feature = "fixtures")]
        {
            quorum_zk::ProofRng::with_fixture_seed(hash, prove)?
        }
        #[cfg(not(feature = "fixtures"))]
        return Err("deterministic test vectors require --features fixtures".into());
    } else {
        prove()?
    };
    let proof = if let Some(path) = flags.get("--out") {
        fs::write(path, &wire).map_err(|e| format!("proof: {e}"))?;
        String::new()
    } else {
        format!(r#","proof":"{}""#, encode(&wire))
    };
    println!("{{{inputs},\"proof_bytes\":{}{proof}}}", wire.len());
    Ok(())
}

pub fn run(args: &[OsString]) -> ExitCode {
    match execute(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("prove: {e}\nUsage: {USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_width_hex_is_strict_and_preserves_leading_zeroes() {
        assert_eq!(hex::<3>("0x00aBff").unwrap(), [0, 171, 255]);
        for bad in ["00aBff", "0x0aBff", "0x000aBff", "0x00aBfg", "0x00abé"] {
            assert!(hex::<3>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn flags_reject_missing_duplicate_or_unknown_arguments() {
        for bad in [
            "--preimage",
            "--preimage --blinded",
            "--preimage a --preimage b",
            "--blinded --blinded",
            "--unknown",
        ] {
            let args = bad
                .split_whitespace()
                .map(OsString::from)
                .collect::<Vec<_>>();
            assert!(parse(&args).is_err(), "{bad}");
        }
    }
}
