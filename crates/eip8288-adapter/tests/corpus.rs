#![cfg(feature = "alloc")]

use std::fmt::Write;

use eip8288_adapter::Error;
use eip8288_adapter::committed_vk::ProgramCommitment;
use eip8288_adapter::master::{
    MasterDependency, MasterDependencyFrame, MasterFrameFields, dependency_proof_gas,
    transaction_dependencies,
};
use eip8288_adapter::proof_frame::{
    Claim, Context, Frame, ProofDependency, STRIPPED_FLAG, block_deps_hash,
    check_block_dependency_proof, dependency_proof_hash,
};
use eip8288_adapter::ssz::{FrameTransaction, block_dependencies};
use eip8288_adapter::statement::{CircuitCosts, StatementModel, within_circuit_bounds};
use eip8288_adapter::wrapper::{Witnesses, check_master_wrapper_shape};

const HEADER: &str = "id\torigin\toperation\targuments\texpected";

fn unpack(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    for run in text.split('+') {
        let (encoded, count) = run.split_once('*').unwrap_or((run, "1"));
        let unit: Vec<_> = encoded
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        bytes.extend(unit.repeat(count.parse().unwrap()));
    }
    bytes
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    unpack(text).try_into().unwrap()
}

fn hex(data: &[u8]) -> String {
    if data.is_empty() {
        return "-".into();
    }
    let mut result = String::new();
    for byte in data {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

fn context(text: &str) -> Context {
    match text {
        "standalone" => Context::Standalone,
        "block" => Context::Block,
        "mempool" => Context::MempoolAggregate,
        _ => panic!("invalid fixture context"),
    }
}

fn master_dependencies(bytes: &[u8]) -> Result<Vec<MasterDependency>, Error> {
    bytes.chunks(96).map(MasterDependency::decode).collect()
}

fn proof_dependencies(bytes: &[u8]) -> Result<Vec<ProofDependency>, Error> {
    bytes.chunks(112).map(ProofDependency::decode).collect()
}

fn uint256_le(number: &str) -> [u8; 32] {
    let mut value = [0; 32];
    value[..16].copy_from_slice(&number.parse::<u128>().unwrap().to_le_bytes());
    value
}

fn master_case(operation: &str, args: &[&str]) -> Result<String, Error> {
    match (operation, args) {
        ("master-frame", [mode, flags, target, value, execution, state, preceding, raw]) => {
            let bytes = unpack(raw);
            let fields = MasterFrameFields {
                mode: mode.parse().unwrap(),
                flags: flags.parse().unwrap(),
                target: (*target != "-").then(|| fixed(target)),
                value: uint256_le(value),
                execution_gas: execution.parse().unwrap(),
                state_gas: state.parse().unwrap(),
                preceding_flags: Some(preceding.parse().unwrap()),
            };
            let frame = MasterDependencyFrame::decode(fields, &bytes)?;
            let roundtrip: Vec<_> = frame
                .dependencies()
                .flat_map(MasterDependency::encode)
                .collect();
            assert_eq!(roundtrip, bytes);
            assert_eq!(frame.data(), bytes);
            Ok(frame.dependencies().len().to_string())
        }
        ("master-gas", [count]) => Ok(dependency_proof_gas(count.parse().unwrap())?.to_string()),
        ("master-wrapper", [mode, transactions, claimed, witness]) => {
            let transactions: Result<Vec<_>, _> = transactions
                .split('/')
                .map(|tx| master_dependencies(&unpack(tx)))
                .collect();
            let transactions = transactions?;
            let transactions: Vec<_> = transactions.iter().map(Vec::as_slice).collect();
            let claimed = master_dependencies(&unpack(claimed))?;
            match *mode {
                "0" => {
                    let witnesses = vec![&[1][..]; witness.parse().unwrap()];
                    check_master_wrapper_shape(
                        &transactions,
                        &claimed,
                        Witnesses::Direct(&witnesses),
                    )?;
                }
                "1" => check_master_wrapper_shape(
                    &transactions,
                    &claimed,
                    Witnesses::Recursive(&unpack(witness)),
                )?,
                _ => return Err(Error::Mode),
            }
            Ok("ok".into())
        }
        ("master-resolve", [signature_hash, raw]) => {
            let bytes = unpack(raw);
            let mut frames = Vec::new();
            if !bytes.is_empty() {
                frames.push(MasterDependencyFrame::decode(
                    MasterFrameFields {
                        mode: 5,
                        flags: 0,
                        target: None,
                        value: [0; 32],
                        execution_gas: 3_000 * (bytes.len() as u64 / 96),
                        state_gas: 0,
                        preceding_flags: None,
                    },
                    &bytes,
                )?);
            }
            let canonical: Vec<_> = transaction_dependencies(&frames, fixed(signature_hash))
                .into_iter()
                .flat_map(MasterDependency::encode)
                .collect();
            Ok(hex(&canonical))
        }
        _ => panic!("invalid master case"),
    }
}

fn frame<'a>(fields: &[&str], data: &'a [u8]) -> Frame<'a> {
    let [mode, flags, target, execution, state, value] = fields else {
        panic!("invalid fixture frame");
    };
    Frame {
        mode: mode.parse().unwrap(),
        flags: flags.parse().unwrap(),
        target: fixed(target),
        execution_gas: execution.parse().unwrap(),
        state_gas: state.parse().unwrap(),
        value_le: uint256_le(value),
        data,
    }
}

fn proof_frame_case(
    ctx: Context,
    frame: Frame<'_>,
    signature_hash: &[u8; 40],
) -> Result<String, Error> {
    let Some(proof) = frame.proof(ctx)? else {
        return Ok("skip".into());
    };
    let dep = if let Some(dependency) = proof.dependency(signature_hash) {
        let stripped = proof.encode_stripped_data()?;
        let stripped_frame = Frame {
            flags: STRIPPED_FLAG,
            data: &stripped,
            ..frame
        }
        .proof(Context::Block)?
        .unwrap();
        assert_eq!(stripped_frame.dependency(signature_hash), Some(dependency));
        assert_eq!(stripped_frame.data_tokens(), proof.data_tokens());
        assert_eq!(stripped_frame.floor_gas(), proof.floor_gas());
        assert_eq!(stripped_frame.execution_flags(), 0);
        assert_eq!(stripped_frame.complete_data_length(), 6854);
        assert_eq!(stripped_frame.execution_gas_used(), frame.execution_gas);
        assert!(stripped_frame.trie_proof().is_empty());
        hex(&dependency.encode())
    } else {
        assert_eq!(proof.encode_stripped_data(), Err(Error::NotAggregatable));
        "-".into()
    };
    Ok(format!(
        "{dep}:{}:{}:{}",
        proof.floor_gas(),
        proof.data_tokens(),
        proof.proof_length()
    ))
}

fn proof_case(operation: &str, args: &[&str]) -> Result<String, Error> {
    match (operation, args) {
        ("proof-frame", [ctx, fields @ .., raw, hash]) => {
            proof_frame_case(context(ctx), frame(fields, &unpack(raw)), &fixed(hash))
        }
        ("claim", [raw, signature_hash]) => {
            let bytes = unpack(raw);
            let (claim, _) = Claim::split(&bytes)?;
            let signature_hash = fixed(signature_hash);
            Ok(hex(
                &[claim.key(), claim.resolved_message(&signature_hash)].concat()
            ))
        }
        ("deps-hash" | "canonical-hash", [raw]) => {
            let mut deps = proof_dependencies(&unpack(raw))?;
            if operation == "canonical-hash" {
                deps.sort_unstable();
                deps.dedup();
            }
            Ok(hex(&block_deps_hash(&deps)?))
        }
        ("proof-limit", [length]) => {
            let proof = vec![0; length.parse().unwrap()];
            dependency_proof_hash(&proof)?;
            Ok("ok".into())
        }
        ("block-check", [deps, proof, deps_hash, proof_hash, backend]) => {
            let deps = proof_dependencies(&unpack(deps))?;
            let proof = unpack(proof);
            check_block_dependency_proof(
                &deps,
                &proof,
                fixed(deps_hash),
                fixed(proof_hash),
                |bytes, claims| {
                    assert!(!deps.is_empty());
                    assert_eq!(claims, deps);
                    assert_eq!(bytes, proof);
                    match *backend {
                        "accept" => Ok(()),
                        "InvalidProof" => Err(Error::InvalidProof),
                        "UnavailableVerifier" => Err(Error::UnavailableVerifier),
                        _ => panic!("invalid fixture backend result"),
                    }
                },
            )?;
            Ok("ok".into())
        }
        ("ssz", args) => ssz_case(args),
        _ => panic!("invalid proof frame case"),
    }
}

fn ssz_case(args: &[&str]) -> Result<String, Error> {
    let [ctx, chain_id, nonce, sender, fee, priority, blobs, frames] = args else {
        panic!("invalid SSZ fixture");
    };
    let raw: Vec<_> = frames
        .split(';')
        .filter(|&frame| frame != "-")
        .map(|frame| frame.rsplit_once(':').unwrap())
        .map(|(fields, data)| (fields.split(':').collect::<Vec<_>>(), unpack(data)))
        .collect();
    let frames: Vec<_> = raw
        .iter()
        .map(|(fields, data)| frame(fields, data))
        .collect();
    let blob_versioned_hashes: Vec<_> = blobs
        .split('/')
        .filter(|&blob| blob != "-")
        .map(fixed)
        .collect();
    let commitments = FrameTransaction {
        chain_id_le: uint256_le(chain_id),
        nonce: nonce.parse().unwrap(),
        sender: fixed(sender),
        frames: &frames,
        max_fee: fee.parse().unwrap(),
        max_priority_fee_per_gas: priority.parse().unwrap(),
        blob_versioned_hashes: &blob_versioned_hashes,
    }
    .commitments(context(ctx))?;
    let deps: Vec<_> = block_dependencies(std::slice::from_ref(&commitments))
        .into_iter()
        .flat_map(ProofDependency::encode)
        .collect();
    Ok([
        hex(&commitments.payload_root),
        hex(&commitments.signature_hash_40),
        hex(&commitments.transaction_hash()),
        hex(&commitments.transaction_trie_value),
        hex(&deps),
    ]
    .join(":"))
}

fn vk_case(operation: &str, args: &[&str]) -> Result<String, Error> {
    match (operation, args) {
        ("vk", [commitment]) => Ok(hex(&ProgramCommitment::try_from(
            unpack(commitment).as_slice(),
        )?
        .vk_hash()
        .into_bytes())),
        ("vk-check", [commitment, expected]) => {
            ProgramCommitment::try_from(unpack(commitment).as_slice())?
                .check_vk_hash(fixed(expected))?;
            Ok("ok".into())
        }
        _ => panic!("invalid commitment case"),
    }
}

fn costs(text: &str) -> CircuitCosts {
    let values: Vec<_> = text
        .split(':')
        .map(|value| value.parse().unwrap())
        .collect();
    let [proof_bytes, verify_cost, absorb_cost] = values[..] else {
        panic!("invalid fixture costs");
    };
    CircuitCosts {
        proof_bytes,
        verify_cost,
        absorb_cost,
    }
}

fn statement_case(operation: &str, args: &[&str]) -> Result<String, Error> {
    match (operation, args) {
        ("statement", [direct, children, discard, expected]) => {
            let children: Result<Vec<_>, _> = children
                .split('/')
                .map(|child| master_dependencies(&unpack(child)))
                .collect();
            let children = children?;
            let children: Vec<_> = children.iter().map(Vec::as_slice).collect();
            let statement = StatementModel::resolve(
                &master_dependencies(&unpack(direct))?,
                &children,
                &master_dependencies(&unpack(discard))?,
            );
            statement.check_expected(&master_dependencies(&unpack(expected))?)?;
            Ok("ok".into())
        }
        ("bounds", [bounds, samples]) => {
            let samples: Vec<_> = samples
                .split('/')
                .filter(|&sample| sample != "-")
                .map(costs)
                .collect();
            Ok(within_circuit_bounds(costs(bounds), &samples).to_string())
        }
        _ => panic!("invalid aggregation statement case"),
    }
}

fn corpus(text: &str, evaluate: impl Fn(&str, &[&str]) -> Result<String, Error>) {
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(HEADER));
    for line in lines {
        let fields: Vec<_> = line.split('\t').collect();
        let [id, origin, operation, args, expected] = fields[..] else {
            panic!("invalid vector row");
        };
        assert!(matches!(origin, "upstream" | "derived" | "local"));
        let args: Vec<_> = args.split(',').collect();
        let result = evaluate(operation, &args).unwrap_or_else(|error| format!("err:{error:?}"));
        assert_eq!(result, expected, "{id}");
    }
}

#[test]
fn master_vectors() {
    corpus(
        include_str!("../../../vectors/eip8288/master/cases.tsv"),
        master_case,
    );
}

#[test]
fn proof_frame_vectors() {
    corpus(
        include_str!("../../../vectors/eip8288/proof-frames/cases.tsv"),
        proof_case,
    );
}

#[test]
fn committed_vk_vectors() {
    corpus(
        include_str!("../../../vectors/eip8288/committed-vk/cases.tsv"),
        vk_case,
    );
}

#[test]
fn aggregation_vectors() {
    corpus(
        include_str!("../../../vectors/eip8288/aggregation/cases.tsv"),
        statement_case,
    );
}

#[test]
fn stripping_preserves_signing_and_changes_trie_and_block_coverage() {
    let mut data = [1; 6854];
    data[..2].copy_from_slice(&[40, 40]);
    data[42..82].fill(0);
    let inline = Frame {
        mode: 3,
        flags: 0,
        target: eip8288_adapter::proof_frame::LEANSPHINCS_VERIFIER,
        execution_gas: 23_600,
        state_gas: 0,
        value_le: [0; 32],
        data: &data,
    };
    let proof = inline.proof(Context::Standalone).unwrap().unwrap();
    let stripped_data = proof.encode_stripped_data().unwrap();
    let stripped = Frame {
        flags: STRIPPED_FLAG,
        data: &stripped_data,
        ..inline
    };
    let first = [inline];
    let second = [stripped];
    let transaction = FrameTransaction {
        chain_id_le: [1; 32],
        nonce: 0,
        sender: [1; 20],
        frames: &first,
        max_fee: 20,
        max_priority_fee_per_gas: 10,
        blob_versioned_hashes: &[],
    };
    let complete = transaction.commitments(Context::Standalone).unwrap();
    let stripped = FrameTransaction {
        frames: &second,
        ..transaction
    }
    .commitments(Context::Block)
    .unwrap();
    assert_eq!(complete.payload_root, stripped.payload_root);
    assert_eq!(complete.signature_hash_40, stripped.signature_hash_40);
    assert_eq!(complete.transaction_hash(), stripped.transaction_hash());
    assert_ne!(
        complete.transaction_trie_value,
        stripped.transaction_trie_value
    );
    assert!(complete.stripped_dependencies.is_empty());
    assert_eq!(
        complete.aggregatable_dependencies,
        stripped.stripped_dependencies
    );
    let dep = stripped.stripped_dependencies[0];
    assert_eq!(dep.message(), stripped.signature_hash_40);
    assert_eq!(
        block_dependencies(&[complete, stripped.clone(), stripped]),
        [dep]
    );
}
