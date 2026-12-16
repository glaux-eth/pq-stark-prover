//! Distinct synthetic user operations. Keep the one-operation n16 companion
//! proofs intact, including the L0 used for the first slot of every batch.
use crate::slh_recursion::{fixture, header};
use bridge::erc4337_glaux_slh_v1::*;
use recursion::*;
use slh_air::{OPENINGS_SLH_L0, SLH_L0_PARAMS, SlhAir, SlhProof};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

fn save(path: &Path, bytes: &[u8]) {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .unwrap();
    let written = file.write_all(bytes);
    drop(file);
    if let Err(error) = written.and_then(|()| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(tmp);
        panic!("cannot write {}: {error}", path.display());
    }
}

// The companion decoder asserts the fixed shape and canonical round trip.
// Treat malformed cache entries as misses and verify the actual statement
// before reusing even a well-formed file.
fn cached<T>(
    path: &Path,
    decode: impl FnOnce(&[u8]) -> Option<T> + std::panic::UnwindSafe,
) -> Option<T> {
    let bytes = fs::read(path).ok()?;
    std::panic::catch_unwind(|| decode(&bytes)).ok().flatten()
}

fn read_l0(bytes: &[u8], (pk, msg): &SlhSlot) -> Option<SlhProof> {
    let proof = fixture::read::<SlhAir, _>(bytes, SLH_L0_PARAMS, &OPENINGS_SLH_L0);
    slh_air::verify_slh_l0(&slh_air::slh_l0_key(), pk, msg, &proof).ok()?;
    Some(proof)
}
fn read_l1a(bytes: &[u8], group: &[SlhSlot; 4]) -> Option<SlhL1aProof> {
    let proof = fixture::read::<RecSlhAir, _>(bytes, SLH_L1A_PARAMS, &OPENINGS_SLH_L1A);
    verify_slh_l1a(&slh_l1a_key(), &slh_public_inputs(group), &proof).ok()?;
    Some(proof)
}

fn check<const M: usize>(bytes: &[u8], records: &[Record]) {
    let h = wrap::verify_bridge_slh::<M>(bytes, program_id()).unwrap();
    let (bridge, wire) = split_bridge(bytes).unwrap();
    assert_eq!(decode_bridge(bridge).unwrap().1, records);
    println!(
        "capacity={} ops={} wire={} total={}",
        4 * M,
        h.op_count,
        wire.len(),
        bytes.len()
    );
}

fn batch<const M: usize>(
    records: &[Record],
    sk: &slh_dsa::SecretKey,
    dir: &Path,
    check_only: bool,
) {
    let n = 4 * M;
    let records = &records[..n];
    let path = if n == 16 {
        PathBuf::from("vectors/slh/n16-distinct.bin")
    } else {
        PathBuf::from(format!("vectors/slh/n{n}.bin"))
    };
    if check_only || path.try_exists().unwrap() {
        let bytes =
            fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        check::<M>(&bytes, records);
        return;
    }
    let h = header(records);
    let hash = h.public_inputs_hash().unwrap();
    let mut bytes = encode_bridge(&h, records).unwrap();
    let slots = reconstruct_statement(hash, program_id(), SCHEME_ID, &bytes)
        .unwrap()
        .padded_inputs()
        .unwrap();
    let pairs: &[[SlhSlot; 4]; M] = slots.as_chunks::<4>().0.try_into().unwrap();
    let mut l0 = None;
    let mut a = None;
    let mut groups = Vec::new();
    for (j, group) in pairs.iter().enumerate() {
        let file = dir.join(format!("l1a-{j:02}.proof"));
        if let Some(proof) = cached(&file, |b| read_l1a(b, group)) {
            groups.push(proof);
            continue;
        }
        let children = std::array::from_fn(|k| {
            let i = 4 * j + k;
            let file = dir.join(format!("l0-{i:03}.proof"));
            let slot = &group[k];
            if let Some(proof) = cached(&file, |b| read_l0(b, slot)) {
                return proof;
            }
            let proof = if i == 0 {
                read_l0(&fs::read("vectors/slh/n16.l0").unwrap(), slot).expect("slot zero fixture")
            } else {
                let (pk, msg) = slot;
                let cache = l0.get_or_insert_with(|| slh_air::preprocess_slh_l0().unwrap());
                let sig = slh_dsa::sign_pure(sk, msg, None);
                let proof = slh_air::prove_slh_l0(cache, pk, msg, &sig).unwrap();
                slh_air::verify_slh_l0(&cache.key(), pk, msg, &proof).unwrap();
                proof
            };
            save(&file, &proof.to_bytes());
            println!("saved {}", file.display());
            proof
        });
        let cache = a.get_or_insert_with(|| preprocess_slh_l1a().unwrap());
        let proof = prove_slh_l1a(&children, group, cache).unwrap();
        verify_slh_l1a(&cache.key(), &slh_public_inputs(group), &proof).unwrap();
        save(&file, &proof.to_bytes());
        println!("saved {}", file.display());
        groups.push(proof);
    }
    drop((l0, a));
    let file = dir.join(format!("l1b-{n}.proof"));
    let public = slh_public_inputs(&slots);
    let key = wrap::slh_l1b_key::<M>().unwrap();
    let proof = cached(&file, |b| {
        let proof =
            fixture::read::<RecSlhAggAir<M>, _>(b, L1_PARAMS, &wrap::schedule::layout::<M>());
        verify_slh_l1b::<M>(&key, &public, &proof).ok()?;
        Some(proof)
    })
    .unwrap_or_else(|| {
        let proof = prove_slh_l1b(
            &groups.try_into().unwrap(),
            pairs,
            &preprocess_slh_l1b::<M>().unwrap(),
        )
        .unwrap();
        verify_slh_l1b::<M>(&key, &public, &proof).unwrap();
        save(&file, &proof.to_bytes());
        proof
    });
    bytes.extend(wrap::prove_wrap_slh(pairs, hash, &proof).unwrap());
    check::<M>(&bytes, records);
    save(&path, &bytes);
}

fn deterministic_records(n: usize, pk: slh_dsa::PublicKey) -> Vec<Record> {
    (0..n)
        .map(|i| Record {
            user_op_hash: [i as u8; 32],
            keys: vec![pk],
        })
        .collect()
}

pub fn generate() {
    let mut args = std::env::args().skip(2);
    let mut dir = PathBuf::from("target/slh-recursive");
    let mut max = 128;
    let mut check_only = false;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--check" => check_only = true,
            "--cache-dir" => dir = PathBuf::from(args.next().expect("expected cache directory")),
            "--max-batch" => {
                max = args.next().unwrap().parse::<usize>().unwrap();
                assert!(matches!(max, 16 | 64 | 128));
            }
            _ => panic!(
                "expected slh-recursive-vectors [--check] [--cache-dir DIR] [--max-batch 16|64|128]"
            ),
        }
    }
    if check_only {
        max = 128;
    }
    let (pk, sk) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let records = deterministic_records(max, pk);
    let mut mixed = [1, 2, 3, 0].map(|i| records[i].clone());
    mixed[0]
        .keys
        .push(slh_dsa::keygen_internal([4; 16], [5; 16], [6; 16]).0);
    mixed[0].keys.sort_by_key(|pk| key_id(&pk.to_bytes()));
    check::<4>(&fs::read("vectors/slh/n5.bin").unwrap(), &mixed);
    check::<4>(&fs::read("vectors/slh/n16.bin").unwrap(), &records[..1]);
    check::<4>(
        &fs::read("vectors/slh/entrypoint.bin").unwrap(),
        &[Record {
            user_op_hash: crate::vectors::operation(0).user_op_hash,
            keys: vec![pk],
        }],
    );
    if !check_only {
        fs::create_dir_all(&dir).unwrap();
    }
    batch::<4>(&records, &sk, &dir, check_only);
    if max >= 64 {
        batch::<16>(&records, &sk, &dir, check_only);
    }
    if max >= 128 {
        batch::<32>(&records, &sk, &dir, check_only);
    }
}

const REWRAP_USAGE: &str = "rewrap-slh-l1b --l1b PATH --chain-id U64 --entry-point HEX40 \
--aggregator HEX40 [--batch-seq U64] --valid-until U64 --da-commitment HEX64 --out PATH";

fn parse_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.len() != 2 * N || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(std::array::from_fn(|i| {
        u8::from_str_radix(&value[2 * i..2 * i + 2], 16).unwrap()
    }))
}

struct RewrapArgs {
    l1b: PathBuf,
    chain_id: u64,
    entry_point: [u8; 20],
    aggregator: [u8; 20],
    batch_seq: u64,
    valid_until: u64,
    da_commitment: [u8; 32],
    out: PathBuf,
}

impl RewrapArgs {
    fn parse(args: &[String]) -> Self {
        let (pairs, rest) = args.as_chunks::<2>();
        assert!(rest.is_empty(), "{REWRAP_USAGE}");
        let mut flags = BTreeMap::new();
        for [flag, value] in pairs {
            assert!(
                flags.insert(flag.as_str(), value.as_str()).is_none(),
                "duplicate flag {flag}"
            );
        }
        let batch_seq = flags
            .remove("--batch-seq")
            .map_or(Ok(1), str::parse)
            .expect("invalid --batch-seq");
        let mut required = |flag| {
            flags
                .remove(flag)
                .unwrap_or_else(|| panic!("missing {flag}: {REWRAP_USAGE}"))
        };
        let options = Self {
            l1b: required("--l1b").into(),
            chain_id: required("--chain-id").parse().expect("invalid --chain-id"),
            entry_point: parse_hex(required("--entry-point")).expect("invalid --entry-point"),
            aggregator: parse_hex(required("--aggregator")).expect("invalid --aggregator"),
            batch_seq,
            valid_until: required("--valid-until")
                .parse()
                .expect("invalid --valid-until"),
            da_commitment: parse_hex(required("--da-commitment")).expect("invalid --da-commitment"),
            out: required("--out").into(),
        };
        assert!(flags.is_empty(), "unexpected flags: {REWRAP_USAGE}");
        options
    }

    fn header(&self, records: &[Record]) -> BatchHeader {
        BatchHeader {
            chain_id: self.chain_id,
            entry_point: self.entry_point,
            aggregator: self.aggregator,
            batch_seq: self.batch_seq,
            valid_until: self.valid_until,
            da_commitment: self.da_commitment,
            ..header(records)
        }
    }
}

fn json_string(value: &str) -> String {
    let mut quoted = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\u{0}'..='\u{1f}' => write!(quoted, "\\u{:04x}", ch as u32).unwrap(),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

pub fn rewrap() {
    let args: Vec<_> = std::env::args().skip(2).collect();
    if args == ["--help"] {
        println!("{REWRAP_USAGE}");
        return;
    }
    let args = RewrapArgs::parse(&args);
    let (pk, _) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let records = deterministic_records(128, pk);
    let h = args.header(&records);
    let hash = h.public_inputs_hash().expect("invalid batch header");
    let mut bytes = encode_bridge(&h, &records).expect("invalid bridge");
    let slots = reconstruct_statement(hash, program_id(), SCHEME_ID, &bytes)
        .unwrap()
        .padded_inputs()
        .unwrap();
    let pairs: &[[SlhSlot; 4]; 32] = slots.as_chunks::<4>().0.try_into().unwrap();

    let key = wrap::slh_l1b_key::<32>().unwrap();
    let l1b_bytes =
        fs::read(&args.l1b).unwrap_or_else(|e| panic!("cannot read {}: {e}", args.l1b.display()));
    let proof = fixture::read::<RecSlhAggAir<32>, _>(
        &l1b_bytes,
        L1_PARAMS,
        &wrap::schedule::layout::<32>(),
    );
    verify_slh_l1b::<32>(&key, &slh_public_inputs(&slots), &proof)
        .expect("L1b proof does not verify for the deterministic 128-operation batch");

    let wire = wrap::prove_wrap_slh::<32>(pairs, hash, &proof).expect("L2 wrapping failed");
    let bridge_bytes = bytes.len();
    let wire_bytes = wire.len();
    bytes.extend(wire);
    wrap::verify_bridge_slh::<32>(&bytes, program_id()).expect("wrapped batch does not verify");
    save(&args.out, &bytes);

    use crate::hex;
    let total_bytes = bytes.len();
    println!(
        concat!(
            "{{\"version\":{},\"chain_id\":{},\"entry_point\":\"0x{}\",\"aggregator\":\"0x{}\",",
            "\"batch_seq\":{},\"op_count\":{},\"merkle_batch_root\":\"0x{}\",\"valid_until\":{},",
            "\"prev_header_hash\":\"0x{}\",\"da_commitment\":\"0x{}\",\"program_id\":\"0x{}\",",
            "\"public_inputs_hash\":\"0x{}\",\"bridge_bytes\":{},\"wire_bytes\":{},\"total_bytes\":{},\"out\":{}}}"
        ),
        h.version,
        h.chain_id,
        hex(&h.entry_point),
        hex(&h.aggregator),
        h.batch_seq,
        h.op_count,
        hex(&h.merkle_batch_root),
        h.valid_until,
        hex(&h.prev_header_hash),
        hex(&h.da_commitment),
        hex(&h.program_id),
        hex(&hash),
        bridge_bytes,
        wire_bytes,
        total_bytes,
        json_string(&args.out.to_string_lossy()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rewrap_parses_flags_and_builds_header() {
        assert_eq!(parse_hex::<2>("aB01"), Some([0xab, 1]));
        assert_eq!(parse_hex::<2>("0xaB01"), Some([0xab, 1]));
        assert_eq!(parse_hex::<2>("0xabc"), None);
        assert_eq!(parse_hex::<2>("0x00g1"), None);
        assert_eq!(json_string("a\"b\\c\n"), r#""a\"b\\c\u000a""#);

        let flags = [
            "--l1b",
            "l1b-128.proof",
            "--chain-id",
            "42",
            "--entry-point",
            &format!("0x{}", "ab".repeat(20)),
            "--aggregator",
            &"cd".repeat(20),
            "--valid-until",
            "2000000000",
            "--da-commitment",
            &format!("0x{}", "ef".repeat(32)),
            "--out",
            "batch.bin",
        ]
        .map(str::to_owned);
        let mut args = RewrapArgs::parse(&flags);
        let pk = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]).0;
        let records = deterministic_records(128, pk);
        let h = args.header(&records);
        let (fixture_bridge, _) =
            split_bridge(include_bytes!("../../vectors/slh/n128.bin")).unwrap();
        let (fixture_header, fixture_records) = decode_bridge(fixture_bridge).unwrap();
        assert_eq!(records, fixture_records);
        assert_eq!(h.merkle_batch_root, fixture_header.merkle_batch_root);
        assert_eq!(h.version, HEADER_VERSION);
        assert_eq!(h.chain_id, 42);
        assert_eq!(h.entry_point, [0xab; 20]);
        assert_eq!(h.aggregator, [0xcd; 20]);
        assert_eq!(h.batch_seq, 1);
        assert_eq!(h.valid_until, 2_000_000_000);
        assert_eq!(h.op_count, 128);
        assert_eq!(h.prev_header_hash, [0; 32]);
        assert_eq!(h.program_id, program_id());
        assert_eq!(h.da_commitment, [0xef; 32]);

        let bridge = encode_bridge(&h, &records).unwrap();
        assert_eq!(
            reconstruct_statement(
                h.public_inputs_hash().unwrap(),
                program_id(),
                SCHEME_ID,
                fixture_bridge
            ),
            Err(Error::PublicInputs)
        );
        let statement = reconstruct_statement(
            h.public_inputs_hash().unwrap(),
            program_id(),
            SCHEME_ID,
            &bridge,
        )
        .unwrap();
        assert_eq!(statement.header, h);
        assert_eq!(statement.padded_inputs().unwrap().len(), 128);
        args.batch_seq = 0;
        assert!(encode_bridge(&args.header(&records), &records).is_err());
        args.valid_until = 1 << 48;
        assert!(args.header(&records).public_inputs_hash().is_err());
    }

    #[test]
    fn cached_proofs_bind_the_slot_and_group() {
        let bytes = include_bytes!("../../vectors/slh/n16.bin");
        let (bridge, _) = split_bridge(bytes).unwrap();
        let hash = pq_hash::keccak256(&bridge[..HEADER_BYTES]);
        let slots = reconstruct_statement(hash, program_id(), SCHEME_ID, bridge)
            .unwrap()
            .padded_inputs()
            .unwrap();
        let mut group = [slots[0]; 4];
        let l0 = include_bytes!("../../vectors/slh/n16.l0");
        let a = include_bytes!("../../vectors/slh/n16.l1a");
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../target")
            .join(format!("slh-cache-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let child = dir.join("l0-000.proof");
        let parent = dir.join("l1a-00.proof");
        save(&child, l0);
        save(&parent, a);
        assert!(cached(&child, |b| read_l0(b, &group[0])).is_some());
        assert!(cached(&parent, |b| read_l1a(b, &group)).is_some());
        group[0].1[0] ^= 1;
        assert!(cached(&child, |b| read_l0(b, &group[0])).is_none());
        assert!(cached(&parent, |b| read_l1a(b, &group)).is_none());
        save(&child, &l0[..8]);
        assert!(cached(&child, |b| read_l0(b, &group[0])).is_none());
        fs::remove_file(child).unwrap();
        fs::remove_file(parent).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
