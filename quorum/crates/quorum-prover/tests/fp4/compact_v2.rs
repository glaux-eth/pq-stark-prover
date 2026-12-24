use super::*;
use ::air::Field;
use pq_field::Fp4;
use pq_hash::{K320, K320Transcript, K384, K384Tag, Transcript};
use quorum_air::fp4::wrap::{QuorumWrapAir, compact_v2_key};
use quorum_prover::compact128_v2 as v2;
use quorum_zk::{
    Layer, prove_blinded_ext,
    stark::{PreprocessedCommit, Proof, compact_v2_fixture_params},
    verify_blinded_ext,
};
use stark_core::{Air, ExtField, Frame};
use std::time::Instant;

fn prefix<const M: usize>() -> K320Transcript {
    compact_v2_key()
        .prefix_ext::<QuorumWrapAir<M>, Fp4>()
        .unwrap()
}

#[test]
fn production_key_and_draws() {
    let label = b"glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320";
    assert_eq!(v2::PROGRAM_ID, keccak256(label));
    let key = compact_v2_key();
    let layer = key.quartic_layer().unwrap();
    assert_eq!(layer, Layer::Fp4Compact128V2);
    assert_eq!(layer.folds(), [8, 8, 4]);
    let d = layer.degree_ext::<Fp4>();
    assert_eq!((d.n(), d.r(), d.k(), d.queries()), (32768, 256, 33024, 19));
    let mut t = K320Transcript::init(label);
    t.absorb_bytes(b"glaux.quorum.wrap.l2.v2.fp4");
    for x in [
        11u64, 256, 8, 32768, 32768, 2048, 19, 1, 28, 8, 129, 85, 0, 0, 8, 123, 12, 26,
    ]
    .into_iter()
    .chain(0..12)
    .chain(71..85)
    .chain([3, 8, 8, 4])
    {
        t.absorb_bytes(&x.to_be_bytes());
    }
    for p in [prefix::<4>(), prefix::<16>(), prefix::<32>()] {
        assert_eq!(t.state(), p.state());
    }
    let mut wrong = key;
    wrong.params.grinding = 24;
    assert!(wrong.quartic_layer().is_err());
    let mut other = air::wrap::l2_key();
    other.params = key.params;
    assert!(other.quartic_layer().is_err());
    assert!(t.valid_nonce(7449395, 24));
    assert!(!t.valid_nonce(7449395, 28));
    assert!(t.valid_nonce(38202934, 28));
    t.absorb_bytes(&38202934u64.to_be_bytes());
    let mut short = t.clone();
    let ids = (0..19).map(|_| t.squeeze_bits(26)).collect::<Vec<_>>();
    assert_eq!(
        ids,
        [
            61439949, 54678516, 47839916, 4029118, 24677211, 30651404, 2376203, 9376859, 16642221,
            35130231, 40109321, 61247583, 6906058, 47419782, 37244786, 57820278, 51535185,
            52657912, 31458078
        ]
    );
    assert_ne!(ids[0], short.squeeze_bits(25));
    assert!(!Fp4::ONE.valid_ood());
    assert!(quorum_zk::Eta::new(Fp4::ZERO).is_err());
}

// Isolated test AIR with the production column layout and real blinded K320 commitments.
struct TestAir([u8; 32]);
impl Air<Fp4> for TestAir {
    const DOMAIN: &'static [u8] = b"glaux.test.fp4.compact128.v2";
    const MAIN_COLS: usize = 85;
    const PREP_COLS: usize = 0;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = QuorumWrapAir::<16>::NEXT_COLS;
    const NUM_CONSTRAINTS: usize = 1;
    const PUBLIC_INPUTS_LEN: usize = 12;
    const MAX_DEGREE: usize = 8;
    fn public_inputs_hash(&self) -> Option<[u8; 32]> {
        Some(self.0)
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        emit(f.current[0] - F::lift(f.public[0]));
    }
}

#[test]
fn synthetic_roundtrip_both_capacities() {
    let cache = PreprocessedCommit::<K320>::new_ext::<TestAir, Fp4>(
        32768,
        compact_v2_fixture_params(),
        vec![],
    )
    .unwrap();
    let key = cache.key();
    assert!(key.quartic_layer().is_err());
    assert!(key.prefix_ext::<QuorumWrapAir<16>, Fp4>().is_err());
    for cap in [Capacity::C64, Capacity::C128] {
        let (stmt, action) = sample_capacity([7; 48], v2::PROGRAM_ID, cap);
        let hash = v2::statement_hash(&stmt.to_bytes());
        let air = TestAir(hash);
        let public = [Fp::from(cap as u32); 12];
        let main = vec![vec![public[0]; key.n]; 85];
        let proof = quorum_zk::ProofRng::with_fixture_seed([cap as u8; 32], || {
            prove_blinded_ext(&air, &cache, &public, main).unwrap()
        });
        let data = proof.to_multiproof_bytes(&air, &key, &public).unwrap();
        let decode = |b: &[u8]| Proof::from_multiproof_bytes(&air, &key, &public, b);
        let parsed = decode(&data).unwrap();
        let (ids, log) = replay(
            key.prefix_ext::<TestAir, Fp4>().unwrap(),
            hash,
            &public,
            &parsed,
            16,
            8,
        );
        let ends = cursors(&ids, 2);
        assert_eq!(ends[4], data.len());
        let vector = format!(
            "synthetic {cap:?} B=2 g=8\nproduction_prefix {}\nl2_keccak256 {}\n{log}tree_ends {ends:?}\n",
            hex(&prefix::<16>().state()),
            hex(&keccak256(&data))
        );
        let pinned = std::fs::read_to_string(format!(
            "../../vectors/quorum/fp4-compact128-v2-c{}-synthetic.txt",
            cap as u8
        ))
        .unwrap();
        assert_eq!(vector, pinned);
        for at in ends {
            assert!(decode(&data[..at - 1]).is_err());
            let mut bad = data.clone();
            bad[at - 1] ^= 1;
            assert!(decode(&bad).is_err());
        }
        assert_eq!(parsed.to_bytes(), proof.to_bytes());
        verify_blinded_ext(&air, &key, &public, &parsed).unwrap();
        let other = TestAir(compact::statement_hash(&stmt.to_bytes()));
        assert!(verify_blinded_ext(&other, &key, &public, &parsed).is_err());
        assert_eq!(
            parsed.queries[0]
                .fri
                .iter()
                .map(|o| o.row.len())
                .collect::<Vec<_>>(),
            [32, 32, 16]
        );
        for at in [0, 40, 80, 3888, 3928, 3968, 4008, 8136, 8144, data.len()] {
            assert!(decode(&data[..at.saturating_sub(1)]).is_err());
        }
        let mut bad = data.clone();
        bad.push(0);
        assert!(decode(&bad).is_err());
        for at in [80, 3888 - 8, 4008, 8136 - 8, 8144] {
            let mut bad = data.clone();
            bad[at..at + 8].copy_from_slice(&P.to_be_bytes());
            assert!(decode(&bad).is_err());
        }
        for at in [3888, 8144 + 19 * 680] {
            let mut bad = data.clone();
            bad[at..at + 80].rotate_left(40);
            assert!(decode(&bad).is_err());
        }
        for i in 0..5 {
            let mut bad = parsed.clone();
            match i {
                0 => bad.queries[0].quotient.row[35] += Fp::ONE,
                1 => bad.queries[0].main.salt = Some([0; 32]),
                2 => bad.queries[0].fri[2].row[15] += Fp::ONE,
                3 => bad.final_poly[128] += Fp4::ONE,
                _ => bad.fri.swap(1, 2),
            }
            assert!(verify_blinded_ext(&air, &key, &public, &bad).is_err());
        }
        let wire = v2::encode_quorum_proof(
            &stmt.to_bytes(),
            &action,
            &[vec![0; CONTEXT_BYTES], data].concat(),
        );
        assert!(v2::verify_quorum_proof(hash, stmt.policy_word, &wire).is_err());
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Replay all quartic transitions and cross-check each draw with the full K384 state.
fn replay(
    mut t: K320Transcript,
    hash: [u8; 32],
    public: &[Fp],
    proof: &Proof<K320, Fp4>,
    bits: u8,
    work: u8,
) -> (Vec<usize>, String) {
    use std::fmt::Write;
    fn challenge(t: &mut K320Transcript, name: &str, log: &mut String) -> Fp4 {
        let mut state = K384::hash(K384Tag::SqueezeFp4, &t.state());
        let expected = Fp4(core::array::from_fn(|_| {
            loop {
                state = K384::hash(K384Tag::TranscriptSqueeze, &state);
                if let Some(x) = Fp::from_be_bytes_checked(*state.first_chunk().unwrap()) {
                    break x;
                }
            }
        }));
        assert_eq!(t.squeeze_fp4(), expected);
        assert_eq!(state, t.state());
        writeln!(
            log,
            "{name} {} state {}",
            hex(&expected.to_be_bytes()),
            hex(&state)
        )
        .unwrap();
        expected
    }
    let mut log = format!("prefix {}\nstatement {}\n", hex(&t.state()), hex(&hash));
    t.absorb_bytes(&hash);
    t.absorb_fp_slice(public);
    t.absorb_digest(proof.main);
    challenge(&mut t, "alpha", &mut log);
    t.absorb_digest(proof.quotient);
    assert!(challenge(&mut t, "z", &mut log).valid_ood());
    t.absorb_fp4_slice(&proof.ood);
    challenge(&mut t, "rho", &mut log);
    challenge(&mut t, "linear", &mut log);
    assert_ne!(challenge(&mut t, "eta", &mut log), Fp4::ZERO);
    for (j, &root) in proof.fri.iter().enumerate() {
        t.absorb_digest(root);
        challenge(&mut t, &format!("beta{j}"), &mut log);
    }
    t.absorb_fp4_slice(&proof.final_poly);
    assert!(t.valid_nonce(proof.nonce, work));
    writeln!(log, "work {} nonce {}", hex(&t.state()), proof.nonce).unwrap();
    t.absorb_bytes(&proof.nonce.to_be_bytes());
    let mut ids = Vec::new();
    while ids.len() < 19 {
        let i = t.squeeze_bits(bits) as usize;
        if !ids.contains(&i) {
            ids.push(i);
        }
    }
    writeln!(log, "draws {ids:?}").unwrap();
    (ids, log)
}

// Independent sibling walk. Cursors are L2-relative and point just past each tree.
fn cursors(ids: &[usize], b: usize) -> Vec<usize> {
    use std::collections::BTreeSet;
    let domain = 32768 * b;
    let mut end = v2::HEADER_BYTES;
    let mut out = vec![];
    for (shift, width) in [(0, 680), (0, 288), (3, 256), (6, 256), (8, 128)] {
        let size = domain >> shift;
        let mut leaves = ids
            .iter()
            .map(|&i| {
                if shift == 0 {
                    (i % b) * 32768 + i / b
                } else {
                    i % size
                }
            })
            .collect::<BTreeSet<usize>>();
        end += leaves.len() * width;
        for _ in 0..size.ilog2() {
            end += 40
                * leaves
                    .iter()
                    .filter(|&&i| !leaves.contains(&(i ^ 1)))
                    .count();
            leaves = leaves.into_iter().map(|i| i / 2).collect();
        }
        out.push(end);
    }
    out
}

#[cfg(feature = "fixtures")]
fn fixture<const M: usize>() {
    let capacity = Capacity::from_m(M).unwrap();
    let (stmt, action, l1b) = super::fixture_inner::<M>(v2::PROGRAM_ID);
    let cert = v2::QuorumCertificate {
        capacity,
        statement: stmt.to_bytes(),
        l1b,
    };
    let wire = v2::wrap(&cert, &action).unwrap();
    let log = production_log::<M>(&wire, &action);
    let name = format!("../../vectors/quorum/fp4-compact128-v2-c{}-test", 4 * M);
    std::fs::write(format!("{name}.bin"), &wire).unwrap();
    std::fs::write(format!("{name}.txt"), &log).unwrap();
    println!(
        "{capacity:?} bytes {} {}",
        wire.len(),
        log.lines().next().unwrap()
    );
}

fn production_log<const M: usize>(wire: &[u8], action: &ActionPreimage) -> String {
    use quorum_air::fp4::wrap::{CONTEXT, L1Transcript};
    let stmt = ParentStatement::from_bytes(*wire.first_chunk().unwrap());
    let hash = v2::statement_hash(&stmt.to_bytes());
    v2::verify_quorum_proof(hash, stmt.policy_word, wire).unwrap();
    let context = core::array::from_fn(|i| {
        Fp::from_be_bytes_checked(*wire[561 + 8 * i..].first_chunk().unwrap()).unwrap()
    });
    let nonce = u64::from_be_bytes(*wire[561 + 8 * CONTEXT..].first_chunk().unwrap());
    let inner = L1Transcript::<M>::replay(&context, nonce, &stmt).unwrap();
    let air = inner.outer_air(hash).unwrap();
    let key = compact_v2_key();
    let proof = Proof::from_multiproof_bytes(&air, &key, inner.public(), &wire[14857..]).unwrap();
    let (ids, log) = replay(prefix::<M>(), hash, inner.public(), &proof, 26, 28);
    let ends = cursors(&ids, 2048);
    assert_eq!(wire.len(), 14857 + ends[4]);
    assert_eq!(wire.len(), v2::wire_size(action, &ids).unwrap());
    assert!(wire.len() <= 123033);
    let digest = hex(&keccak256(wire));
    format!("keccak256 {digest}\n{log}tree_ends {ends:?}\n")
}

#[test]
fn compact128_v2_solidity_vectors() {
    fn check<const M: usize>() {
        let name = format!("../../vectors/quorum/fp4-compact128-v2-c{}-test", 4 * M);
        let wire = std::fs::read(format!("{name}.bin")).unwrap();
        let log = std::fs::read_to_string(format!("{name}.txt")).unwrap();
        let stmt = ParentStatement::from_bytes(*wire.first_chunk().unwrap());
        let cap = Capacity::from_m(M).unwrap();
        let (_, action) = sample_capacity(stmt.roster_root, v2::PROGRAM_ID, cap);
        assert_eq!(production_log::<M>(&wire, &action), log);
    }
    check::<16>();
    check::<32>();
}

#[cfg(feature = "fixtures")]
#[test]
#[ignore = "generates both production-key proofs with repeated inactive fixture witnesses"]
fn compact128_v2_fixture() {
    quorum_zk::ProofRng::with_fixture_seed([64; 32], fixture::<16>);
    quorum_zk::ProofRng::with_fixture_seed([128; 32], fixture::<32>);
}

fn command(cap: &str) -> std::process::Command {
    let threshold = if cap == "16" { "1" } else { "17" };
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_quorum-prover"));
    cmd.args([
        "prove",
        "--blinded",
        "--fp4-compact128-v2",
        "--capacity",
        cap,
        "--threshold",
        threshold,
        "--test-roster-size",
        "17",
        "--chain-id",
        "1",
        "--epoch",
        "1",
        "--valid-after",
        "1",
        "--valid-until",
        "3600",
        "--signer",
        "0x1111111111111111111111111111111111111111",
        "--preimage",
        &format!("0x{}", "35".repeat(32)),
    ]);
    cmd
}

#[test]
#[ignore = "17 distinct SLH approvals and independently blinded production proofs including padding"]
fn compact128_v2_fresh() {
    for cap in ["64", "128"] {
        let start = Instant::now();
        let path = format!("../../target/compact128-v2-c{cap}-fresh.bin");
        let status = command(cap)
            .args([
                "--signers",
                "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16",
                "--out",
                &path,
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let wire = std::fs::read(path).unwrap();
        let stmt = ParentStatement::from_bytes(*wire.first_chunk().unwrap());
        assert_eq!(stmt.policy_word[3].to_string(), cap);
        v2::verify_quorum_proof(
            v2::statement_hash(&stmt.to_bytes()),
            stmt.policy_word,
            &wire,
        )
        .unwrap();
        assert!(wire.len() <= 123033);
        println!(
            "C{cap} bytes {} keccak256 {} elapsed {:?}",
            wire.len(),
            hex(&keccak256(&wire)),
            start.elapsed()
        );
    }
}

#[test]
#[ignore = "fixed public K320 state and production grind benchmark"]
fn compact128_v2_grind() {
    let t = prefix::<16>();
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(16);
    let trials = 1 << 20;
    println!("arch {} prefix {}", std::env::consts::ARCH, hex(&t.state()));
    for workers in [1, threads] {
        let mut times = vec![];
        for _ in 0..3 {
            let start = Instant::now();
            std::thread::scope(|s| {
                for j in 0..workers {
                    let t = &t;
                    s.spawn(move || {
                        for n in (j..trials).step_by(workers) {
                            std::hint::black_box(t.valid_nonce(n as u64, 28));
                        }
                    });
                }
            });
            times.push(start.elapsed().as_secs_f64());
        }
        let mean = times.iter().sum::<f64>() / 3.0;
        let variance = times.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / 3.0;
        println!(
            "workers {workers} trials {trials} seconds {times:?} variance {variance} trials/s {}",
            trials as f64 / mean
        );
    }
    let start = Instant::now();
    let nonce = t.grind(28);
    assert_eq!(nonce, 38202934);
    println!(
        "g=28 workers {threads} nonce {nonce} elapsed {:?}",
        start.elapsed()
    );
}

#[test]
fn actions_policy_and_boundaries() {
    use quorum_prover::RotationContext;
    let successor = Roster::new(&[Member {
        public_key: [3; 32],
        weight: 1,
    }])
    .unwrap();
    assert_eq!(v2::HEADER_BYTES, 8144);
    for cap in [Capacity::C64, Capacity::C128] {
        let (mut stmt, execute) = sample_capacity([7; 48], v2::PROGRAM_ID, cap);
        let ActionPreimage::Execute(words) = &execute else {
            unreachable!()
        };
        let mut cancel: [_; 9] = words[..9].try_into().unwrap();
        cancel[0] = wire::CANCEL_TAG;
        let old_policy = Policy::from_bytes(&stmt.policy_word).unwrap();
        let context = RotationContext {
            chain_id: words[1],
            controller: [1; 20],
            old_root: stmt.roster_root,
            old_policy,
            rotation_nonce: 1,
            valid_after: 1,
            valid_until: 2,
        };
        assert_eq!(
            v2::build_rotate_preimage(context, &successor, old_policy),
            Err(WireError::Preimage)
        );
        let next = Policy::new(Mode::Unweighted, cap as u8, 1, 2).unwrap();
        let rotate = v2::build_rotate_preimage(context, &successor, next).unwrap();
        for (action, tag, size) in [
            (execute, 0xb0, 123033),
            (ActionPreimage::Cancel(cancel), 0xb1, 122873),
            (rotate, 0xb2, 123001),
        ] {
            stmt.action_digest = keccak256(action.as_bytes());
            let hash = v2::statement_hash(&stmt.to_bytes());
            let start = 113 + action.as_bytes().len() + CONTEXT_BYTES;
            let mut wire =
                v2::encode_quorum_proof(&stmt.to_bytes(), &action, &vec![0; CONTEXT_BYTES + 8144]);
            let verify = |w: &[u8]| v2::verify_quorum_proof(hash, stmt.policy_word, w);
            assert_eq!(wire[112], tag);
            assert_eq!(v2::max_wire_size(&action), size);
            let mut draws = (0..19).map(|i| i << 18).collect::<Vec<_>>();
            let exact = v2::wire_size(&action, &draws).unwrap();
            assert_eq!(exact, start + cursors(&draws, 2048)[4]);
            assert!(exact < size);
            draws.reverse();
            assert_eq!(v2::wire_size(&action, &draws), Ok(exact));
            for invalid in [draws[1], 1 << 26] {
                draws[0] = invalid;
                assert_eq!(v2::wire_size(&action, &draws), Err(WireError::Shape));
            }
            assert_eq!(v2::wire_size(&action, &draws[1..]), Err(WireError::Shape));
            for check in [
                compact::verify_quorum_proof,
                fp4::verify_quorum_proof,
                single::verify_quorum_proof,
            ] {
                assert_eq!(check(hash, stmt.policy_word, &wire), Err(WireError::Tag));
            }
            for at in [
                112,
                113,
                start - 1,
                start,
                start + 40,
                start + 80,
                start + 3888,
                start + 3928,
                start + 3968,
                start + 4008,
                start + 8136,
                start + 8143,
            ] {
                assert_eq!(verify(&wire[..at]), Err(WireError::Shape));
            }
            // Reaching canonical decoding demonstrates that action and policy checks passed.
            for at in [
                start - CONTEXT_BYTES,
                start + 80,
                start + 3880,
                start + 4008,
                start + 8128,
            ] {
                wire[at..at + 8].copy_from_slice(&P.to_be_bytes());
                assert_eq!(verify(&wire), Err(WireError::Canonical));
                wire[at..at + 8].fill(0);
            }
            let mut swapped = stmt.policy_word;
            swapped[3] ^= 64 | 128;
            assert_eq!(
                v2::verify_quorum_proof(hash, swapped, &wire),
                Err(WireError::Policy)
            );
            assert_eq!(
                v2::verify_quorum_proof(
                    compact::statement_hash(&stmt.to_bytes()),
                    stmt.policy_word,
                    &wire
                ),
                Err(WireError::Statement)
            );
            for at in [113, 113 + 3 * 32, 113 + 6 * 32 + 3, 113 + 6 * 32 + 19] {
                let mut bad = wire.clone();
                bad[at] ^= 1;
                let digest = keccak256(&bad[113..start - CONTEXT_BYTES]);
                bad[48..80].copy_from_slice(&digest);
                let changed = v2::statement_hash(bad.first_chunk().unwrap());
                assert_eq!(
                    v2::verify_quorum_proof(changed, stmt.policy_word, &bad),
                    Err(WireError::Preimage)
                );
            }
        }
    }
    for name in ["fp4-compact128", "fp4", "fp4-single-l2"] {
        let wire = std::fs::read(format!("../../vectors/quorum/{name}-c16-test.bin")).unwrap();
        assert_eq!(
            v2::verify_quorum_proof([0; 32], [0; 32], &wire),
            Err(WireError::Tag)
        );
    }
    let (stmt, action) = sample_for([7; 48], v2::PROGRAM_ID);
    let bytes = v2::encode_quorum_proof(&stmt.to_bytes(), &action, &vec![0; CONTEXT_BYTES + 8144]);
    assert_eq!(
        v2::verify_quorum_proof(
            v2::statement_hash(&stmt.to_bytes()),
            stmt.policy_word,
            &bytes
        ),
        Err(WireError::Capacity)
    );
}

#[test]
fn cli_signing_domains() {
    for other in ["--fp4", "--fp4-compact128"] {
        let result = command("64")
            .args([other, "--inputs-only"])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&result.stderr).contains("choose one Fp4 profile"));
    }
    assert!(
        !command("16")
            .arg("--inputs-only")
            .output()
            .unwrap()
            .status
            .success()
    );
    let mut previous = None;
    for cap in ["64", "128"] {
        let result = command(cap).arg("--inputs-only").output().unwrap();
        assert!(result.status.success());
        let json = String::from_utf8(result.stdout).unwrap();
        let action = json.split("\"action_preimage\":\"0x").nth(1).unwrap();
        assert_eq!(&action[192..256], hex(&v2::PROGRAM_ID));
        let hash = json.split("\"statement_hash\":\"0x").nth(1).unwrap()[..64].to_owned();
        assert_ne!(previous.as_ref(), Some(&hash));
        previous = Some(hash);
    }
}

#[test]
fn c16_rotation_and_api_guards() {
    use quorum_prover::RotationContext;

    let roster = || {
        Roster::new(&[Member {
            public_key: [3; 32],
            weight: 1,
        }])
        .unwrap()
    };
    let successor = roster();
    let c16_old = Policy::new(Mode::Unweighted, 16, 1, 1).unwrap();
    let c16_next = Policy::new(Mode::Unweighted, 16, 1, 2).unwrap();
    let c64_old = Policy::new(Mode::Unweighted, 64, 1, 1).unwrap();
    let c64_next = Policy::new(Mode::Unweighted, 64, 1, 2).unwrap();
    let c128_next = Policy::new(Mode::Unweighted, 128, 1, 2).unwrap();

    let (stmt64, exec64) =
        sample_capacity(encode_hash(successor.root()), v2::PROGRAM_ID, Capacity::C64);
    let ActionPreimage::Execute(words64) = &exec64 else {
        unreachable!()
    };

    // Old C16 policy must be rejected by build_rotate_preimage.
    let ctx_c16 = RotationContext {
        chain_id: words64[1],
        controller: [1; 20],
        old_root: stmt64.roster_root,
        old_policy: c16_old,
        rotation_nonce: 1,
        valid_after: 1,
        valid_until: 2,
    };
    assert_eq!(
        v2::build_rotate_preimage(ctx_c16, &successor, c64_next),
        Err(WireError::Capacity)
    );

    // Rotating from C64 into C16 would brick an immutable V2 controller and must be rejected.
    let ctx_c64 = RotationContext {
        old_policy: c64_old,
        ..ctx_c16
    };
    assert_eq!(
        v2::build_rotate_preimage(ctx_c64, &successor, c16_next),
        Err(WireError::Capacity)
    );
    // Rotating between supported V2 capacities (C64 -> C128) remains valid.
    let c64_to_c128 = v2::build_rotate_preimage(ctx_c64, &successor, c128_next).unwrap();

    // Craft a raw 0xb2 rotate wire from C64 to C16 (as a malicious prover could assemble).
    let mut raw_rotate = [[0u8; 32]; 13];
    raw_rotate[0] = wire::ROTATE_TAG;
    raw_rotate[1] = ctx_c64.chain_id;
    raw_rotate[2][12..].copy_from_slice(&ctx_c64.controller);
    raw_rotate[3] = v2::PROGRAM_ID;
    raw_rotate[4..6].as_flattened_mut()[..48].copy_from_slice(&stmt64.roster_root);
    raw_rotate[6] = c64_old.to_bytes();
    raw_rotate[7][24..].copy_from_slice(&ctx_c64.rotation_nonce.to_be_bytes());
    raw_rotate[8..10].as_flattened_mut()[..48].copy_from_slice(&encode_hash(successor.root()));
    raw_rotate[10] = c16_next.to_bytes();
    raw_rotate[11][24..].copy_from_slice(&ctx_c64.valid_after.to_be_bytes());
    raw_rotate[12][24..].copy_from_slice(&ctx_c64.valid_until.to_be_bytes());
    let mut rot_stmt = stmt64;
    rot_stmt.action_digest = keccak256(raw_rotate.as_flattened());
    let mut rot_wire = Vec::with_capacity(113 + 13 * 32 + CONTEXT_BYTES + v2::HEADER_BYTES);
    rot_wire.extend_from_slice(&rot_stmt.to_bytes());
    rot_wire.push(v2::PROFILE | 2);
    rot_wire.extend_from_slice(raw_rotate.as_flattened());
    rot_wire.resize(rot_wire.len() + CONTEXT_BYTES + v2::HEADER_BYTES, 0);
    // Must fail with WireError::Capacity BEFORE reaching canonical/transcript checks.
    assert_eq!(
        v2::verify_quorum_proof(
            v2::statement_hash(&rot_stmt.to_bytes()),
            rot_stmt.policy_word,
            &rot_wire
        ),
        Err(WireError::Capacity)
    );

    // Reject C16 and invalid capacity in prove/verify/wrap and cross-profile actions in wrap.
    let (stmt16, exec16) =
        sample_capacity(encode_hash(successor.root()), v2::PROGRAM_ID, Capacity::C16);
    assert_eq!(
        v2::prove(v2::ProveRequest {
            stmt: stmt16,
            roster: roster(),
            approvals: vec![],
        })
        .err(),
        Some(ProveError::Capacity)
    );
    let mut bad_cap_stmt = stmt64;
    bad_cap_stmt.policy_word[3] = 32;
    assert_eq!(
        v2::prove(v2::ProveRequest {
            stmt: bad_cap_stmt,
            roster: roster(),
            approvals: vec![],
        })
        .err(),
        Some(ProveError::Capacity)
    );
    let empty_l1b = air::L1Proof {
        main: [Fp::ZERO; 6],
        aux: None,
        quotient: [Fp::ZERO; 6],
        ood: vec![],
        fri: vec![],
        final_poly: vec![],
        nonce: 0,
        queries: vec![],
    };
    let cert16 = v2::QuorumCertificate {
        capacity: Capacity::C16,
        statement: stmt16.to_bytes(),
        l1b: empty_l1b.clone(),
    };
    assert_eq!(v2::verify(&cert16).err(), Some(ProveError::Capacity));
    assert_eq!(v2::wrap(&cert16, &exec16).err(), Some(WireError::Capacity));

    // wrap rejects capacity mismatch, invalid capacity, cross-profile preimage, and valid C64->C128 reaches Transcript (not Capacity).
    let cert_bad_cap = v2::QuorumCertificate {
        capacity: Capacity::C64,
        statement: bad_cap_stmt.to_bytes(),
        l1b: empty_l1b.clone(),
    };
    assert_eq!(
        v2::wrap(&cert_bad_cap, &exec64).err(),
        Some(WireError::Capacity)
    );
    let cert_mismatch = v2::QuorumCertificate {
        capacity: Capacity::C128,
        statement: stmt64.to_bytes(),
        l1b: empty_l1b.clone(),
    };
    assert_eq!(
        v2::wrap(&cert_mismatch, &exec64).err(),
        Some(WireError::Capacity)
    );
    let (legacy_stmt, legacy_exec) =
        sample_capacity(stmt64.roster_root, compact::PROGRAM_ID, Capacity::C64);
    let cert_legacy = v2::QuorumCertificate {
        capacity: Capacity::C64,
        statement: legacy_stmt.to_bytes(),
        l1b: empty_l1b.clone(),
    };
    assert_eq!(
        v2::wrap(&cert_legacy, &legacy_exec).err(),
        Some(WireError::Preimage)
    );
    let mut stmt_c64_to_c128 = stmt64;
    stmt_c64_to_c128.action_digest = keccak256(c64_to_c128.as_bytes());
    let cert_c64_to_c128 = v2::QuorumCertificate {
        capacity: Capacity::C64,
        statement: stmt_c64_to_c128.to_bytes(),
        l1b: empty_l1b.clone(),
    };
    assert_eq!(
        v2::wrap(&cert_c64_to_c128, &c64_to_c128).err(),
        Some(WireError::Transcript)
    );
    assert_eq!(
        air::wrap::prove_compact_v2::<4>(&stmt16, [0; 32], &empty_l1b),
        Err(stark_core::Error::Parameters)
    );
}
