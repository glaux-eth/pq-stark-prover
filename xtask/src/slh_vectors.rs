//! Distinct synthetic user operations. Keep the one-operation n16 companion
//! proofs intact, including the L0 used for the first slot of every batch.
use crate::slh_recursion::{fixture, header};
use bridge::erc4337_glaux_slh_v1::*;
use recursion::*;
use slh_air::{OPENINGS_SLH_L0, SLH_L0_PARAMS, SlhAir, SlhProof};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn save(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, bytes).unwrap();
    fs::rename(tmp, path).unwrap();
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
    if path.try_exists().unwrap() {
        check::<M>(&fs::read(path).unwrap(), records);
        return;
    }
    if check_only {
        println!("{} absent, skipping", path.display());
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
    let (pk, sk) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let records: Vec<_> = (0..max)
        .map(|i| Record {
            user_op_hash: [i as u8; 32],
            keys: vec![pk],
        })
        .collect();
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

#[cfg(test)]
mod tests {
    use super::*;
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
