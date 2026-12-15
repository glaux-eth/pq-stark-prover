use super::*;
use bridge::erc4337_glaux_v1::*;
use pq_hash::keccak256 as hash;
use prover::StarkParams;
use std::time::Instant;

const ENTRY: Address = [0x11; 20];
const AGG: Address = [0x22; 20];

fn word(v: u128) -> Digest {
    let mut w = [0; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}
fn address(a: Address) -> Digest {
    let mut w = [0; 32];
    w[12..].copy_from_slice(&a);
    w
}

// v0.7 PackedUserOperation. Empty initCode and paymasterAndData.
pub(super) fn operation(i: usize) -> Operation {
    let sender = [0x31 + i as u8; 20];
    let nonce = [0; 32];
    let mut limits = word(100_000);
    limits[..16].copy_from_slice(&500_000u128.to_be_bytes());
    let packed = hash(
        [
            address(sender),
            nonce,
            hash(&[]),
            hash(&hash(b"execute()")[..4]),
            limits,
            word(50_000),
            word(0),
            hash(&[]),
        ]
        .as_flattened(),
    );
    Operation {
        sender,
        nonce,
        user_op_hash: hash([packed, address(ENTRY), word(1)].as_flattened()),
    }
}

pub fn generate() {
    fs::create_dir_all("vectors/v1").unwrap();
    fs::create_dir_all("contracts/test/generated").unwrap();
    let program = hash(b"glaux.p2spx.stark.v1.scheme3");
    let mut sol = format!(
        r#"{HEAD}library V1VectorMeta {{
    bytes32 internal constant PROGRAM_ID = 0x{};
    uint8 internal constant SCHEME_ID = 3;

    struct Op {{
        bytes32 userOpHash;
        address sender;
        uint256 nonce;
        bytes32[] keyIds;
        bytes32[] merklePath;
    }}

    struct Vector {{
        string name;
        bytes32 publicInputsHash;
        bytes header;
        uint256 opCount;
        uint256 signerCount;
        Op[] ops;
    }}

    // forgefmt: disable-start
    function get(uint256 count) internal pure returns (Vector memory v) {{
"#,
        hex(&program)
    );
    let mut manifest = format!(
        "{{\n  \"programId\": \"0x{}\", \"schemeId\": 3, \"profile\": \"01101318\",\n  \"vectors\": [\n",
        hex(&program)
    );
    for (i, name) in [
        "n1_single_op",
        "n2_two_signer_op",
        "n3_non_pow2",
        "n4_four_ops",
    ]
    .iter()
    .enumerate()
    {
        let count = i + 1;
        let mut keys: Vec<_> = (0..count)
            .map(|j| pq_sig::keygen_from_seed([0x40 + (4 * i + j) as u8; 32]))
            .collect();
        let mut records = Vec::new();
        let mut sigs = Vec::new();
        for group in keys.chunks_mut(if count == 2 { 2 } else { 1 }) {
            group.sort_by_key(|k| key_id(&k.public_key.to_bytes()));
            let r = Record {
                op: operation(records.len()),
                keys: group.iter().map(|k| k.public_key).collect(),
            };
            let msg = op_digest(r.op.user_op_hash, key_set_hash(&r.key_ids()).unwrap());
            sigs.extend(group.iter().map(|k| k.sign(&msg)));
            records.push(r);
        }
        let tree = BatchTree::new(
            &records
                .iter()
                .map(|r| r.leaf().unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let ops = records.len();
        let header = BatchHeader {
            version: 1,
            chain_id: 1,
            entry_point: ENTRY,
            aggregator: AGG,
            batch_seq: count as u64,
            prev_header_hash: [0; 32],
            op_count: ops as u32,
            merkle_batch_root: tree.root(),
            valid_until: 1800000000,
            program_id: program,
            da_commitment: [0; 32],
        };
        let public = header.public_inputs_hash().unwrap();
        let bridge = encode_bridge(&header, &records).unwrap();
        let start = Instant::now();
        let proof =
            prover::prove_batch(public, program, 3, &bridge, &sigs, StarkParams::V1).unwrap();
        let elapsed = start.elapsed();
        let start = Instant::now();
        prover::verify_batch_proof(public, program, 3, &proof, StarkParams::V1).unwrap();
        println!(
            "{name} {} bytes, prove {elapsed:?}, verify {:?}",
            proof.len(),
            start.elapsed()
        );
        fs::write(format!("vectors/v1/{name}.bin"), &proof).unwrap();
        let public = hex(&public);
        let head = hex(&header.encode().unwrap());
        writeln!(manifest,r#"    {{"name":"{name}","opCount":{ops},"signerCount":{count},"publicInputsHash":"0x{public}","header":"0x{head}","bytes":{},"keccak256":"0x{}"}}{}"#,proof.len(),hex(&hash(&proof)),if count==4{""}else{","}).unwrap();
        writeln!(
            sol,
            r#"        if (count == {count}) {{
            v.name = "{name}";
            v.publicInputsHash = 0x{public};
            v.header = hex"{head}";
            v.opCount = {ops};
            v.signerCount = {count};
            v.ops = new Op[]({ops});"#
        )
        .unwrap();
        for (j, r) in records.iter().enumerate() {
            writeln!(sol,"            v.ops[{j}].userOpHash = 0x{};\n            v.ops[{j}].sender = 0x{};\n            v.ops[{j}].nonce = 0x{};",hex(&r.op.user_op_hash),hex(&r.op.sender),hex(&r.op.nonce)).unwrap();
            for (field, values) in [
                ("keyIds", r.key_ids()),
                ("merklePath", tree.opening(j).unwrap()),
            ] {
                writeln!(
                    sol,
                    "            v.ops[{j}].{field} = new bytes32[]({});",
                    values.len()
                )
                .unwrap();
                for (k, v) in values.iter().enumerate() {
                    writeln!(sol, "            v.ops[{j}].{field}[{k}] = 0x{};", hex(v)).unwrap();
                }
            }
        }
        sol.push_str("            return v;\n        }\n");
    }
    sol.push_str("        revert();\n    }\n    // forgefmt: disable-end\n}\n");
    manifest.push_str("  ]\n}\n");
    fs::write("vectors/v1/manifest.json", manifest).unwrap();
    fs::write("contracts/test/generated/V1VectorMeta.sol", sol).unwrap();
}
