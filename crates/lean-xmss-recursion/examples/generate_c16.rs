//! Generate `LeanXmssL2AirEval.sol` and the real distinct-key `C = 16` (`H = 32` window)
//! `leanXMSS` L2 STARK fixture `quorum/vectors/quorum/lean-xmss-l2-c16.bin`.
//!
//! Modes:
//! - `cargo run --release -p lean-xmss-recursion --example generate_c16`
//!   Emits `LeanXmssL2AirEval.sol`, proves `16` distinct `H = 32` keys (`L0 -> L1 -> L2`),
//!   verifies the full `ERC-8569` wire natively, writes `quorum/vectors/quorum/lean-xmss-l2-c16.bin`,
//!   and prints timings, RSS, wire size, and finite classical Johnson soundness bits.
//! - `cargo run --release -p lean-xmss-recursion --example generate_c16 -- --codegen-only`
//!   Emits `LeanXmssL2AirEval.sol` without running the full `C = 16` prover.
//! - `cargo run --release -p lean-xmss-recursion --example generate_c16 -- --check`
//!   Verifies `LeanXmssL2AirEval.sol` byte-for-byte against `render_solidity`.

#![forbid(unsafe_code)]

use lean_xmss_air::Instance;
use lean_xmss_poseidon::{GoldilocksPoseidon2W12, keygen_window};
use lean_xmss_recursion::{
    CAPACITY, LeanXmssRoster, Policy, ProverContext, QuorumStatement, SignerRecord, TREE_HEIGHT,
    codegen::write_or_check_solidity, encode_quorum_wire, program_id, reconstruct_public_words,
    soundness_summary, verify_quorum_wire,
};
use pq_hash::keccak256;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::Instant,
};

/// Deterministic fixture parameters shared with `LeanXmssL2Verifier.t.sol`.
const FIXTURE_ACTION_LABEL: &[u8] = b"glaux.quorum.leanxmss.l2.c16.action.v1";
const FIXTURE_POLICY_EPOCH: u64 = 1;
const ROSTER_INDICES: [u8; CAPACITY] = [
    0, 3, 7, 12, 19, 25, 34, 41, 52, 63, 74, 85, 96, 108, 119, 127,
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .to_path_buf()
}

/// Safe (`#![forbid(unsafe_code)]`) RSS probe in KiB via `ps -o rss= -p <pid>`.
fn current_rss_kib() -> u64 {
    let pid = std::process::id().to_string();
    let Ok(out) = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output() else {
        return 0;
    };
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let check_only = args.iter().any(|a| a == "--check");
    let codegen_only = args.iter().any(|a| a == "--codegen-only");

    let root = repo_root();
    let eval_path = root.join("quorum/examples/lean-xmss-stark-l2/LeanXmssL2AirEval.sol");
    let fixture_path = root.join("quorum/vectors/quorum/lean-xmss-l2-c16.bin");

    let mut peak_rss_kib = current_rss_kib();
    let mut track_rss = || {
        peak_rss_kib = peak_rss_kib.max(current_rss_kib());
    };

    let t_setup = Instant::now();
    let ctx = match ProverContext::new() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ProverContext::new failed: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1e3;
    track_rss();

    if let Err(e) = write_or_check_solidity(&ctx, &eval_path, check_only) {
        eprintln!("Solidity codegen failed: {e}");
        return ExitCode::FAILURE;
    }
    if check_only {
        println!("OK: {} matches deterministic codegen", eval_path.display());
        return ExitCode::SUCCESS;
    }
    println!(
        "Emitted {} (setup {:.1} ms, L1 ALU {:?}, L2 ALU {:?})",
        eval_path.display(),
        setup_ms,
        ctx.l1_air.alu_lane_lengths(),
        ctx.l2_template.alu_lane_lengths()
    );
    if codegen_only {
        return ExitCode::SUCCESS;
    }

    let soundness = soundness_summary();
    println!(
        "Finite classical Johnson soundness (Fp4):\n  \
         L0 (per sig): {:.2} bits (16x weighted: {:.2} bits)\n  \
         L1 (16-slot): {:.2} bits\n  \
         L2 (K320):    {:.2} bits\n  \
         3-layer union bound (incl. LogUp poles): {:.2} bits",
        soundness.l0.proven_johnson_bits,
        soundness.l0.proven_johnson_bits - 4.0,
        soundness.l1.proven_johnson_bits,
        soundness.l2.proven_johnson_bits,
        soundness.union_johnson_bits,
    );

    // 1. Generate 16 distinct H=32 window keys at distinct active epochs.
    let t_keygen = Instant::now();
    let action_digest = keccak256(FIXTURE_ACTION_LABEL);
    let policy = Policy::count_mode(CAPACITY as u32, FIXTURE_POLICY_EPOCH)
        .expect("valid C=16 policy")
        .to_be_bytes();

    let mut signers = Vec::with_capacity(CAPACITY);
    let mut roster_members = Vec::with_capacity(CAPACITY);
    for (slot, &roster_idx) in ROSTER_INDICES.iter().enumerate() {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(b"LXMSSC16");
        seed[8..12].copy_from_slice(&(slot as u32).to_be_bytes());
        seed[12] = roster_idx;
        let base_epoch = (slot as u32) * 4;
        // 4-epoch active window (2^2 = 4) inside the full H=32 tree.
        let (pk, mut sk) =
            keygen_window::<GoldilocksPoseidon2W12>(&seed, TREE_HEIGHT, base_epoch, 2)
                .expect("H=32 window keygen");
        let sign_epoch = if slot % 3 == 1 {
            // Advance once so signers exercise odd/non-aligned epochs as well.
            let _ = sk
                .sign(base_epoch, &[0x55; 32])
                .expect("advance stateful epoch");
            base_epoch + 1
        } else {
            base_epoch
        };
        let sig = sk
            .sign(sign_epoch, &action_digest)
            .expect("distinct-key sign");
        roster_members.push((roster_idx, pk));
        signers.push((roster_idx, pk, sig));
    }
    let roster = LeanXmssRoster::new(&roster_members).expect("distinct 128-leaf roster");
    let roster_root = roster.root();
    let keygen_ms = t_keygen.elapsed().as_secs_f64() * 1e3;
    track_rss();

    let records: Vec<SignerRecord> = signers
        .iter()
        .map(|(idx, pk, sig)| {
            let pk_bytes: [u8; 56] = pk.to_bytes().try_into().unwrap();
            let siblings = roster.open(*idx).expect("enrolled member");
            SignerRecord {
                index: *idx,
                pk_bytes,
                siblings,
                epoch: sig.epoch,
            }
        })
        .collect();

    let stmt = QuorumStatement {
        roster_root,
        action_digest,
        policy,
    };
    let (sh, public) = reconstruct_public_words(&stmt, &records).expect("valid statement");

    // 2. Prove 16 L0 proofs over Poseidon2W12 + Fp4.
    let t_l0 = Instant::now();
    let mut l0_vec = Vec::with_capacity(CAPACITY);
    for ((_, pk, sig), rec) in signers.iter().zip(&records) {
        let instance = Instance::new(pk, &action_digest, rec.epoch).expect("valid L0 instance");
        let p0 = ctx.prove_l0(&instance, sig).expect("L0 prove");
        ctx.l0.verify(&instance, &p0).expect("L0 verify");
        l0_vec.push(p0);
    }
    let l0_ms = t_l0.elapsed().as_secs_f64() * 1e3;
    track_rss();

    let l0_bytes_each = l0_vec[0].to_bytes().len();
    let l0_arr: [_; CAPACITY] = l0_vec.try_into().unwrap();

    // 3. Prove 16-slot L1 proof over Poseidon2W12 + Fp4.
    let t_l1 = Instant::now();
    let l1_proof = ctx.prove_l1(&l0_arr, &public).expect("L1 prove");
    let l1_ms = t_l1.elapsed().as_secs_f64() * 1e3;
    track_rss();
    ctx.verify_l1(&public, &l1_proof).expect("L1 verify");
    let l1_bytes = l1_proof.to_bytes().len();

    // 4. Prove Single-Statement L2 proof over K320 + Fp4.
    let t_l2 = Instant::now();
    let l2_proof = ctx.prove_l2(&l1_proof, &public, sh).expect("L2 prove");
    let l2_ms = t_l2.elapsed().as_secs_f64() * 1e3;
    track_rss();
    ctx.verify_l2(&public, sh, &l2_proof).expect("L2 verify");

    // 5. Encode and verify ERC-8569 wire fixture.
    let wire = encode_quorum_wire(&ctx, &stmt, &records, &l2_proof).expect("encode wire");
    let t_verify = Instant::now();
    verify_quorum_wire(&ctx, &stmt, &wire).expect("native wire verify");
    let verify_ms = t_verify.elapsed().as_secs_f64() * 1e3;
    track_rss();

    if let Some(parent) = fixture_path.parent() {
        fs::create_dir_all(parent).expect("create vectors dir");
    }
    fs::write(&fixture_path, &wire).expect("write C16 wire fixture");

    println!(
        "\n=== leanXMSS C=16 Recursive STARK Summary ===\n  \
         PROGRAM_ID:     0x{}\n  \
         roster_root:    0x{}\n  \
         action_digest:  0x{}\n  \
         policy:         0x{}\n  \
         statement_hash: 0x{}\n  \
         Keygen+Sign16:  {:.1} ms\n  \
         L0 Prove (16x): {:.1} ms ({:.2} ms/sig, {} B/proof)\n  \
         L1 Prove:       {:.1} ms ({} B internal)\n  \
         L2 Prove:       {:.1} ms\n  \
         Native Verify:  {:.2} ms\n  \
         Wire Proof:     {} B ({:.2} KiB; prefix {} B + L2 K320 {} B)\n  \
         Peak RSS:       {} KiB ({:.2} MiB)\n  \
         Johnson Bits:   {:.2} bits (3-layer finite classical union bound)\n  \
         Fixture Path:   {}",
        hex(&program_id()),
        hex(&roster_root),
        hex(&action_digest),
        hex(&policy),
        hex(&sh),
        keygen_ms,
        l0_ms,
        l0_ms / (CAPACITY as f64),
        l0_bytes_each,
        l1_ms,
        l1_bytes,
        l2_ms,
        verify_ms,
        wire.len(),
        (wire.len() as f64) / 1024.0,
        CAPACITY * lean_xmss_recursion::RECORD_BYTES,
        wire.len() - CAPACITY * lean_xmss_recursion::RECORD_BYTES,
        peak_rss_kib,
        (peak_rss_kib as f64) / 1024.0,
        soundness.union_johnson_bits,
        fixture_path.display(),
    );

    ExitCode::SUCCESS
}
