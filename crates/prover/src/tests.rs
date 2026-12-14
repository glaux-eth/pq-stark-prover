use super::*;
use bridge::erc4337_glaux_v1::*;
use std::sync::{LazyLock, Mutex};

static SERIAL: Mutex<()> = Mutex::new(());
const PROGRAM: Digest = [0xbb; 32];

struct Fixture {
    bridge: Vec<u8>,
    public: Digest,
    witnesses: Vec<SignatureWitness>,
}
fn fixture(count: usize) -> Fixture {
    let mut keys: Vec<_> = (0..count)
        .map(|i| pq_sig::keygen_from_seed([66 + i as u8; 32]))
        .collect();
    let mut records = Vec::new();
    let mut witnesses = Vec::new();
    for signers in keys.chunks_mut(2) {
        signers.sort_by_key(|k| key_id(&k.public_key.to_bytes()));
        let i = records.len() as u8;
        let op = Operation {
            user_op_hash: [0xaa + i; 32],
            sender: [1; 20],
            nonce: [i; 32],
        };
        let record = Record {
            op,
            keys: signers.iter().map(|k| k.public_key).collect(),
        };
        let msg = op_digest(op.user_op_hash, key_set_hash(&record.key_ids()).unwrap());
        for kp in signers {
            witnesses.push(SignatureWitness {
                public: (kp.public_key, msg),
                signature: kp.sign(&msg),
            });
        }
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
        program_id: PROGRAM,
        da_commitment: [0; 32],
    };
    Fixture {
        bridge: encode_bridge(&header, &records).unwrap(),
        public: header.public_inputs_hash().unwrap(),
        witnesses,
    }
}
static ONE: LazyLock<Fixture> = LazyLock::new(|| fixture(1));

#[test]
fn preprocessed_collision() {
    use std::fmt::Write;

    let _guard = SERIAL.lock().unwrap();
    let b = StarkParams::V1.blowup;
    let period = SLOT * b;
    let queries = [7, period + 6, period + 7];
    let ids = preprocessed::indices(&queries, period);
    assert_eq!(ids, [6, 7]);

    let prep = preprocessed::Preprocessed::new(&AirConfig::default(), 4, b);
    let mut proof = Vec::new();
    prep.open(&queries, &mut proof);
    // The Solidity harness authenticates this same length-prefixed opening.
    let mut hex = std::string::String::from("0x");
    for byte in &proof {
        write!(hex, "{byte:02x}").unwrap();
    }
    assert_eq!(
        hex,
        include_str!("../../../vectors/preprocessed-n4.hex").trim()
    );

    let mut input = Reader(&proof);
    let leaves = merkle::read(
        &mut input,
        preprocessed_root(4, b),
        preprocessed::LAYER,
        period,
        8 * FIXED,
        &ids,
    )
    .unwrap();
    assert!(input.0.is_empty());
    let positions = queries.map(|t| ids.binary_search(&(t % period)).unwrap());
    assert_eq!(positions, [1, 0, 1]);
    assert_ne!(leaves[0], leaves[1]);
    assert_eq!(leaves[positions[0]], leaves[positions[2]]);
}

fn roundtrip(f: &Fixture, p: StarkParams) {
    let sigs: Vec<_> = f.witnesses.iter().map(|s| s.signature.clone()).collect();
    let proof = prove_batch(f.public, PROGRAM, 3, &f.bridge, &sigs, p).unwrap();
    let verify = |bytes: &[u8]| verify_batch_proof(f.public, PROGRAM, 3, bytes, p);
    verify(&proof).unwrap();
    let other = if p == StarkParams::V1 {
        StarkParams::FAST
    } else {
        StarkParams::V1
    };
    assert_eq!(
        verify_batch_proof(f.public, PROGRAM, 3, &proof, other),
        Err(super::Error::Params)
    );
    assert!(verify_batch_proof([0; 32], PROGRAM, 3, &proof, p).is_err());
    assert!(verify_batch_proof(f.public, [0; 32], 3, &proof, p).is_err());
    assert!(verify_batch_proof(f.public, PROGRAM, 1, &proof, p).is_err());
    let offset = f.bridge.len();
    let rounds = fri::rounds(sigs.len().next_power_of_two() * SLOT, p.blowup);
    let nonce = offset
        + 68
        + 16 * (2 * WIDTH + CHUNKS + FIXED)
        + 32 * rounds.len()
        + 16 * rounds.last().unwrap().count() / p.blowup;
    let mut positions = vec![
        0,
        HEADER_BYTES,
        offset,
        offset + 4,
        offset + 36,
        offset + 68,
        nonce - 1,
        nonce,
    ];
    let mut cursor = nonce + 8;
    for _ in 0..3 + rounds.len() {
        let len = u32::from_be_bytes(*proof[cursor..].first_chunk().unwrap()) as usize;
        positions.extend([cursor, cursor + 4, cursor + 3 + len]);
        cursor += 4 + len;
    }
    assert_eq!(cursor, proof.len());
    for i in positions {
        let mut bad = proof.clone();
        bad[i] ^= 1;
        assert!(verify(&bad).is_err(), "byte {i}");
    }
    let mut bad = proof.clone();
    bad[offset + 68..offset + 76].copy_from_slice(&pq_field::P.to_be_bytes());
    assert_eq!(verify(&bad), Err(super::Error::Encoding));
    assert!(verify(&proof[..proof.len() - 1]).is_err());
    let mut longer = proof;
    longer.push(0);
    assert!(verify(&longer).is_err());
}

#[test]
fn single_fast() {
    let _guard = SERIAL.lock().unwrap();
    roundtrip(&ONE, StarkParams::FAST);
}
#[test]
fn two_signers_fast() {
    let _guard = SERIAL.lock().unwrap();
    roundtrip(&fixture(2), StarkParams::FAST);
}
#[cfg(not(debug_assertions))]
#[test]
fn production_single() {
    let _guard = SERIAL.lock().unwrap();
    roundtrip(&ONE, StarkParams::V1);
}
#[test]
#[ignore = "large batch extended coverage"]
fn three_and_four() {
    let _guard = SERIAL.lock().unwrap();
    for count in [3, 4] {
        roundtrip(&fixture(count), StarkParams::FAST);
    }
}

fn reject_fault(fault: fri::Fault, expected: super::Error) {
    let _guard = SERIAL.lock().unwrap();
    let f = &*ONE;
    let params = StarkParams::FAST;
    let batch = Batch::new(f.public, PROGRAM, 3, &f.bridge, params).unwrap();
    let trace = air::build_batch_trace(&f.witnesses);
    let proof = prove_trace(batch, trace, Some(fault)).unwrap();
    assert_eq!(
        verify_batch_proof(f.public, PROGRAM, 3, &proof, params),
        Err(expected)
    );
}

#[test]
fn changed_fixed_start_with_fresh_openings() {
    // Single-slot public columns are constant, so START cancels in the AIR.
    reject_fault(fri::Fault::Fixed, super::Error::Fri);
}
#[test]
fn fri_rejects_inconsistent_fold() {
    reject_fault(fri::Fault::FirstFold, super::Error::Fri);
}

#[test]
fn fri_rejects_inconsistent_final_polynomial() {
    reject_fault(fri::Fault::FinalPolynomial, super::Error::Fri);
}

// Pin the zero-based emission index and residual on the target transition.
// The full trace can also fail earlier when entering a modified block.
fn assert_only_residual(trace: &Trace, public: &PublicSlot, row: usize, expected: (usize, Fp)) {
    let cfg = air::AirConfig::default();
    let rc = cfg.constants(fft::root(32).pow((row % 32) as u64));
    let mut residuals = Vec::new();
    air::evaluate(
        &trace.rows[row],
        &trace.rows[row + 1],
        &cfg.program[row],
        &rc,
        &air::public_words(public),
        |v| residuals.push(v),
    );
    let failures: Vec<_> = residuals
        .into_iter()
        .enumerate()
        .filter(|&(_, v)| v != Fp::ZERO)
        .collect();
    assert_eq!(failures, [expected], "row {row}");
}

#[test]
fn constraint_mutations() {
    let _guard = SERIAL.lock().unwrap();
    let f = &*ONE;
    let trace = air::build_batch_trace(&f.witnesses);
    let public = [f.witnesses[0].public];
    air::verify_trace_constraints(&trace, &public).unwrap();
    let params = StarkParams::FAST;
    let last = 2042 * 32 - 1;
    let layer_end = (180 + 1 + 256) * 32 - 1;
    for (name, row, col) in [
        ("forged final root", last, 0),
        ("wrong message limb", 0, 12),
        ("H_msg absorption", 32, 2),
        ("FORS index 13", 96 + 18, 41),
        ("WOTS sum", layer_end, 59),
        ("FORS address", 4 * 32, 2),
        ("Poseidon partial round", 6, 0),
        ("WOTS digit range", 181 * 32, 40),
        ("incomplete WOTS layer", layer_end, 39),
        ("unfinished top tree", last, 20),
        ("FORS sibling order", 5 * 32, 23),
        ("sponge capacity", 180 * 32 - 32, 6),
    ] {
        let mut bad = Trace {
            rows: trace.rows.clone(),
        };
        let delta = if col == 40 {
            Fp::from(4)
        } else if col == 39 {
            -Fp::ONE
        } else {
            Fp::ONE
        };
        // Change whole registers when they are held across a block.
        if row == last && col == 0 {
            // Alter the last sibling, then replay all rounds. Only the
            // segment's final root comparison should fail.
            let block = &mut bad.rows[last - 31..=last];
            let side = block[0][23].as_u64() as usize;
            block[0][6 - 2 * side] += Fp::ONE;
            let cfg = air::AirConfig::default();
            let rc = core::array::from_fn(|i| cfg.constants(fft::root(32).pow(i as u64)));
            let states = air::permutation_rows(block[0][..8].try_into().unwrap(), &rc);
            for (r, state) in block.iter_mut().zip(states) {
                r[..8].copy_from_slice(&state);
            }
        } else if col == 12 {
            for r in &mut bad.rows {
                r[col] += delta;
            }
        } else if col == 41 {
            // Decode bit 36 of lane 2 into its high half as well, so the
            // accumulator agrees and only ZERO_INDEX rejects this pair.
            bad.rows[row][41] = Fp::ONE;
            bad.rows[row][51] += Fp::from(1 << (36 - 32));
        } else if matches!(col, 20 | 23 | 39 | 40 | 59) {
            for r in &mut bad.rows[row / 32 * 32..row / 32 * 32 + 32] {
                r[col] += delta;
            }
        } else {
            bad.rows[row][col] += delta;
        }
        let target = match col {
            41 => Some((row - 1, 125)), // ZERO_INDEX reads the next row
            59 => Some((row, 237)),     // CHECK: digit sum == 240
            39 => Some((row, 235)),     // CHECK: final block is T
            20 => Some((row, 129)),     // FINISH: tree == 0
            _ => None,
        };
        if let Some((at, index)) = target {
            assert_only_residual(&bad, &public[0], at, (index, delta));
            std::println!("{name} isolated at row {at}, constraint {index}");
        }
        let violation = air::verify_trace_constraints(&bad, &public).expect_err(name);
        if row == last && col == 0 {
            assert_eq!(violation.row, last);
        }
        let batch = Batch::new(f.public, PROGRAM, 3, &f.bridge, params).unwrap();
        // Intentionally skip witness validation and generate fresh commitments,
        // grinding and authenticated openings from the malformed execution.
        let proof = prove_trace(batch, bad, None).unwrap();
        assert_eq!(
            verify_batch_proof(f.public, PROGRAM, 3, &proof, params),
            Err(super::Error::Air),
            "{name}"
        );
        std::println!("{name} rejected by trace {violation:?} and STARK OOD check");
    }
}

#[test]
fn committed_v1_vectors_and_fixed_finish() {
    // Match testFixedFinish in the EVM suite, including the byte within Fp2.
    for proof in [
        &include_bytes!("../../../vectors/v1/n1_single_op.bin")[..],
        &include_bytes!("../../../vectors/v1/n2_two_signer_op.bin")[..],
        &include_bytes!("../../../vectors/v1/n3_non_pow2.bin")[..],
        &include_bytes!("../../../vectors/v1/n4_four_ops.bin")[..],
    ] {
        let (bridge, _) = split(proof).unwrap();
        let header = BatchHeader::decode(&bridge[..HEADER_BYTES]).unwrap();
        let public = header.public_inputs_hash().unwrap();
        let verify =
            |bytes: &[u8]| verify_batch_proof(public, header.program_id, 3, bytes, StarkParams::V1);
        verify(proof).unwrap();
        let mut bad = proof.to_vec();
        bad[bridge.len() + 2164 + 35 * 16 + 7] ^= 1;
        assert_eq!(verify(&bad), Err(super::Error::Air));
    }
}
