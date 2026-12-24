//! Single-run benchmark. The deterministic keys are public test inputs only.
//! Each run signs the same execute action for a given unweighted roster and
//! threshold. The first N members in generation order sign it sequentially.
//! L0 totals include signing and proving, excluding keygen and roster setup.
//! Verification covers the complete wire proof, or L1b alone with --skip-l2.
//!
//! `--distinct-keys N` (and `--preset 9-of-12`) signs all N approvals up front
//! and fails unless the N public keys and N SLH-DSA signatures are pairwise
//! distinct, so no signature can be repeated across slots. Real signer L0
//! proving and padding-slot L0 proving are reported separately. Padding work
//! stays inside `l1a_prove_total_ms` for backward compatibility.
//!
//! `--json` ends with two fields for external checks. Every digest is `0x`
//! plus 64 lowercase hex digits.
//! - `pubkey_digests`: SHA-256 of each active signer's raw 32-byte public key
//!   (`PK.seed || PK.root`). Entry `i` is the signer proved in `l0-{i}.bin`.
//!   L1a sorts approvals by `keyId`, so this is not the order inside groups.
//! - `artifacts`: null without `--checkpoint-dir`. Otherwise the relative file
//!   name, SHA-256 and byte length of the manifest and each layer's proofs.
#![forbid(unsafe_code)]

use crate::command::encode;
use pq_hash::keccak256;
use quorum_air::{
    Word,
    encoding::{Mode, Policy, encode_hash},
    roster::{Member, ROSTER_SIZE, Roster, key_id},
    wrap::prove_wrap,
};
use quorum_prover::{
    ActionPreimage, Approval, Capacity, ParentStatement, ProveRequest, by_capacity,
    checkpoint::{Artifact, Artifacts, Checkpoints, sha256},
    encode_quorum_proof, prove_streaming, verify, verify_quorum_proof,
    wire::{ACTION_TAG, PROGRAM_ID, statement_hash},
};
use std::{
    env::consts::{ARCH, OS},
    ffi::OsString,
    path::PathBuf,
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};

pub const USAGE: &str = "quorum-prover bench (--capacity <16|64|128> \
                         (--approvals N | --distinct-keys N) [--roster-size M] | --preset 9-of-12) \
                         [--checkpoint-dir PATH] [--skip-l2] [--json]";

/// A named council shape. The approvals are the first signers in generation order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Preset {
    pub name: &'static str,
    pub capacity: Capacity,
    pub approvals: u8,
    pub roster_size: u8,
}

/// Arbitrum-style 9-of-12 council, matching `examples/safe-9of12` (C = 16, t = 9).
pub(crate) const PRESET_9_OF_12: Preset = Preset {
    name: "9-of-12",
    capacity: Capacity::C16,
    approvals: 9,
    roster_size: 12,
};

const PRESETS: [Preset; 1] = [PRESET_9_OF_12];

struct Options {
    capacity: Capacity,
    approvals: u8,
    roster_size: u8,
    /// Some(N) enforces N pairwise distinct signer keys and signatures.
    distinct_keys: Option<u8>,
    checkpoint_dir: Option<PathBuf>,
    skip_l2: bool,
    json: bool,
}

/// Index pair of the first repeated item in sorted order, smaller index first.
fn first_repeat<T: AsRef<[u8]>>(items: &[T]) -> Option<(usize, usize)> {
    let mut sorted: Vec<(&[u8], usize)> = items.iter().map(|item| item.as_ref()).zip(0..).collect();
    sorted.sort_unstable();
    sorted
        .windows(2)
        .find(|pair| pair[0].0 == pair[1].0)
        .map(|pair| (pair[0].1.min(pair[1].1), pair[0].1.max(pair[1].1)))
}

/// Require one signature per key, no public padding key, pairwise distinct
/// public keys and pairwise distinct signatures (no signature repetition).
pub(crate) fn check_distinct_signers<K: AsRef<[u8]>, S: AsRef<[u8]>>(
    public_keys: &[K],
    signatures: &[S],
) -> Result<(), String> {
    if public_keys.is_empty() {
        return Err("no signers".into());
    }
    if public_keys.len() != signatures.len() {
        return Err(format!(
            "{} public keys but {} signatures",
            public_keys.len(),
            signatures.len()
        ));
    }
    if let Some(i) = public_keys
        .iter()
        .position(|pk| pk.as_ref() == quorum_prover::keys::DUMMY_PK.as_slice())
    {
        return Err(format!("signer {i} uses the public padding key"));
    }
    if let Some((i, j)) = first_repeat(public_keys) {
        return Err(format!("signer public keys {i} and {j} are identical"));
    }
    if let Some((i, j)) = first_repeat(signatures) {
        return Err(format!("signatures {i} and {j} are identical"));
    }
    Ok(())
}

/// SHA-256 of each raw public key in slot order. Requires exactly one key per
/// active approval and no repeated digest.
fn pubkey_digests(public_keys: &[Word], active: u8) -> Result<Vec<Word>, String> {
    if public_keys.len() != usize::from(active) {
        return Err(format!(
            "{} public keys for {active} active approvals",
            public_keys.len()
        ));
    }
    let digests: Vec<Word> = public_keys.iter().map(|k| sha256(k.as_slice())).collect();
    if let Some((i, j)) = first_repeat(&digests) {
        return Err(format!("public key digests {i} and {j} are identical"));
    }
    Ok(digests)
}

fn parse(args: &[OsString]) -> Result<Options, &'static str> {
    let mut args = args.iter();
    let mut capacity = None;
    let mut approvals = None;
    let mut roster_size = None;
    let mut distinct_keys = None;
    let mut preset = None;
    let mut checkpoint_dir = None;
    let mut skip_l2 = false;
    let mut json = false;
    while let Some(flag) = args.next() {
        let mut number = || {
            args.next()
                .and_then(|v| v.to_str())
                .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<u8>().ok())
                .ok_or("expected an unsigned decimal count in range")
        };
        match flag.to_str() {
            Some("--capacity") if capacity.is_none() => {
                capacity = Some(match args.next().and_then(|v| v.to_str()) {
                    Some("16") => Capacity::C16,
                    Some("64") => Capacity::C64,
                    Some("128") => Capacity::C128,
                    _ => return Err("capacity must be 16, 64 or 128"),
                });
            }
            Some("--approvals") if approvals.is_none() => approvals = Some(number()?),
            Some("--roster-size") if roster_size.is_none() => roster_size = Some(number()?),
            Some("--distinct-keys") if distinct_keys.is_none() => distinct_keys = Some(number()?),
            Some("--preset") if preset.is_none() => {
                let name = args.next().and_then(|v| v.to_str());
                preset = Some(
                    *PRESETS
                        .iter()
                        .find(|p| Some(p.name) == name)
                        .ok_or("unknown preset (supported: 9-of-12)")?,
                );
            }
            Some("--checkpoint-dir") if checkpoint_dir.is_none() => {
                let path = args
                    .next()
                    .filter(|p| !p.is_empty() && !p.as_encoded_bytes().starts_with(b"--"))
                    .ok_or("missing checkpoint directory")?;
                checkpoint_dir = Some(path.into());
            }
            Some("--skip-l2") if !skip_l2 => skip_l2 = true,
            Some("--json") if !json => json = true,
            _ => return Err("unknown or repeated option"),
        }
    }
    if let Some(p) = preset {
        if capacity.is_some()
            || approvals.is_some()
            || roster_size.is_some()
            || distinct_keys.is_some()
        {
            return Err("--preset fixes capacity, approvals, roster size and distinct keys");
        }
        capacity = Some(p.capacity);
        approvals = Some(p.approvals);
        roster_size = Some(p.roster_size);
        distinct_keys = Some(p.approvals);
    }
    if let Some(n) = distinct_keys {
        match approvals {
            Some(a) if a != n => return Err("--distinct-keys must equal --approvals"),
            _ => approvals = Some(n),
        }
    }
    let capacity = capacity.ok_or("missing --capacity")?;
    let approvals = approvals.ok_or("missing --approvals")?;
    let roster_size = roster_size.unwrap_or(capacity as u8);
    if !(1..=capacity as u8).contains(&approvals) {
        return Err("approvals must be between 1 and capacity");
    }
    if roster_size < approvals || usize::from(roster_size) > ROSTER_SIZE {
        return Err("roster size must be between approvals and 128");
    }
    Ok(Options {
        capacity,
        approvals,
        roster_size,
        distinct_keys,
        checkpoint_dir,
        skip_l2,
        json,
    })
}

fn execute(root: quorum_air::DigestBytes, policy: Word) -> ActionPreimage {
    let mut words = [[0; 32]; 14];
    words[0] = ACTION_TAG;
    words[1][31] = 1;
    words[2][31] = 0x11;
    words[3] = PROGRAM_ID;
    words[4..6].as_flattened_mut()[..48].copy_from_slice(&root);
    words[6] = policy;
    words[8][31] = 0x22;
    words[10][24..].copy_from_slice(&100_000u64.to_be_bytes());
    words[11] = keccak256(b"");
    words[13][24..].copy_from_slice(&3600u64.to_be_bytes());
    ActionPreimage::Execute(words)
}

struct Measurements {
    l0_preprocess_ms: f64,
    /// Signing plus proving of newly generated real signer L0 proofs.
    l0_prove_total_ms: f64,
    l1_caches_ms: f64,
    l1a_prove_total_ms: f64,
    l1b_prove_ms: f64,
    l2_wrap_prove_ms: Option<f64>,
    verify_ms: f64,
    wire_bytes: Option<usize>,
    /// Every SLH-DSA signature produced, including up-front distinct-key signing.
    l0_sign_total_ms: f64,
    /// Real signer L0 proving only (no signing, no preprocessing).
    l0_real_prove_ms: f64,
    l0_real_proved: usize,
    /// Padding-slot L0 setup and proving, both already inside `l1a_prove_total_ms`.
    l0_padding_setup_ms: f64,
    l0_padding_prove_ms: f64,
    l0_padding_proved: usize,
    /// One per active approval, in L0 slot order.
    pubkey_digests: Vec<Word>,
    /// Present only with --checkpoint-dir.
    artifacts: Option<Artifacts>,
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn timed<T, E: std::fmt::Debug>(
    stage: &str,
    run: impl FnOnce() -> Result<T, E>,
) -> Result<(T, f64), String> {
    eprintln!("bench: {stage}");
    let start = Instant::now();
    let result = run().map_err(|error| format!("{stage}: {error:?}"))?;
    Ok((result, start.elapsed().as_secs_f64() * 1000.0))
}

pub(crate) fn test_keys(size: u8) -> (Vec<Member>, Vec<slh_dsa::SecretKey>) {
    (0..size)
        .map(|index| {
            let seed = |role| {
                let mut bytes = *b"quorum.bench.1\0\0";
                bytes[14] = role;
                bytes[15] = index;
                bytes
            };
            let (pk, sk) = slh_dsa::keygen_internal(seed(0), seed(1), seed(2));
            (
                Member {
                    public_key: pk.to_bytes(),
                    weight: 1,
                },
                sk,
            )
        })
        .unzip()
}

fn measure(opts: &Options) -> Result<Measurements, String> {
    let (members, keys) = test_keys(opts.roster_size);
    let roster = Roster::new(&members).map_err(|e| format!("roster: {e:?}"))?;
    let roster_root = encode_hash(roster.root());
    let policy_word = Policy::new(
        Mode::Unweighted,
        opts.capacity as u8,
        u32::from(opts.approvals),
        1,
    )
    .map_err(|e| format!("policy: {e:?}"))?
    .to_bytes();
    let action = execute(roster_root, policy_word);
    let stmt = ParentStatement {
        roster_root,
        action_digest: keccak256(action.as_bytes()),
        policy_word,
    };

    let checkpoints = opts
        .checkpoint_dir
        .as_deref()
        .map(|dir| Checkpoints::open(dir, stmt, opts.capacity, opts.approvals, opts.roster_size))
        .transpose()
        .map_err(|e| format!("checkpoint: {e:?}"))?;
    let signers: Vec<_> = members
        .iter()
        .zip(keys)
        .take(usize::from(opts.approvals))
        .collect();
    let public_keys: Vec<Word> = signers.iter().map(|(m, _)| m.public_key).collect();
    let pubkey_digests = pubkey_digests(&public_keys, opts.approvals)?;
    let mut l0_sign_total_ms = 0.0;
    // Distinct-key mode signs every approval before proving, even for slots a
    // checkpoint will resume, so the distinctness check always sees all N.
    let presigned = match opts.distinct_keys {
        None => None,
        Some(n) => {
            if usize::from(n) != signers.len() {
                return Err(format!("expected {n} signers, found {}", signers.len()));
            }
            eprintln!("bench: signing {n} approvals with distinct keys");
            let mut signatures = Vec::with_capacity(signers.len());
            let mut sign_ms = Vec::with_capacity(signers.len());
            for (_, sk) in &signers {
                let start = Instant::now();
                signatures.push(slh_dsa::sign_pure(sk, &stmt.action_digest, None));
                sign_ms.push(ms(start.elapsed()));
            }
            l0_sign_total_ms = sign_ms.iter().sum::<f64>();
            let raw: Vec<&[u8]> = signatures.iter().map(|s| s.0.as_slice()).collect();
            check_distinct_signers(&public_keys, &raw)
                .map_err(|e| format!("distinct keys: {e}"))?;
            eprintln!("bench: {n} public keys and {n} signatures are pairwise distinct");
            Some((signatures, sign_ms))
        }
    };

    let mut cache = None;
    let mut l0_preprocess_ms = 0.0;
    let mut approvals = Vec::with_capacity(usize::from(opts.approvals));
    let mut l0_prove_total_ms = 0.0;
    let mut l0_real_prove_ms = 0.0;
    let mut l0_real_proved = 0;
    for (member, sk) in &signers {
        let public_key = member.public_key;
        let path = roster
            .path(&encode_hash(key_id(&public_key)))
            .ok_or("missing roster path")?;
        let slot = approvals.len();
        let l0 = Checkpoints::l0_or_prove(
            checkpoints.as_ref(),
            slot,
            &public_key,
            &stmt.action_digest,
            || {
                let prep = match &cache {
                    Some(prep) => prep,
                    None => {
                        eprintln!("bench: L0 preprocessing");
                        let start = Instant::now();
                        let prep = cache.insert(quorum_air::l0::preprocess_slh_l0()?);
                        l0_preprocess_ms = ms(start.elapsed());
                        prep
                    }
                };
                eprintln!(
                    "bench: L0 signing and proving ({}/{})",
                    slot + 1,
                    opts.approvals
                );
                let owned;
                let (sig, sign_ms) = match &presigned {
                    Some((signatures, per_signature_ms)) => {
                        (&signatures[slot], per_signature_ms[slot])
                    }
                    None => {
                        let start = Instant::now();
                        owned = slh_dsa::sign_pure(sk, &stmt.action_digest, None);
                        let elapsed = ms(start.elapsed());
                        l0_sign_total_ms += elapsed;
                        (&owned, elapsed)
                    }
                };
                let start = Instant::now();
                let proof = quorum_air::l0::prove_l0_slot(
                    prep,
                    &public_key,
                    &stmt.action_digest,
                    sig,
                    slot as u32,
                )?;
                let prove_ms = ms(start.elapsed());
                l0_real_prove_ms += prove_ms;
                l0_real_proved += 1;
                l0_prove_total_ms += sign_ms + prove_ms;
                Ok(proof)
            },
        )
        .map_err(|e| format!("L0 slot {slot}: {e:?}"))?;
        approvals.push(Approval {
            public_key,
            weight: member.weight,
            index: path.index,
            path: path.siblings,
            l0,
        });
    }
    drop(cache);
    drop(presigned);
    drop(signers);

    let request = ProveRequest {
        stmt,
        roster,
        approvals,
    };
    let (certificate, times) =
        prove_streaming(request, checkpoints.as_ref()).map_err(|e| format!("L1 fold: {e:?}"))?;
    let l1_caches_ms = ms(times.preprocessing);
    let l1a_prove_total_ms = ms(times.l1a);
    let l1b_prove_ms = ms(times.l1b);

    let (l2_wrap_prove_ms, wire, verify_ms) = if opts.skip_l2 {
        let ((), ms) = timed("verify L1b (L2 skipped)", || verify(&certificate))?;
        (None, None, ms)
    } else {
        let hash = statement_hash(&stmt.to_bytes());
        let (wrapped, wrap_ms) = timed("L2 wrap", || {
            by_capacity!(opts.capacity, prove_wrap(&stmt, hash, &certificate.l1b))
        })?;
        let wire = encode_quorum_proof(&certificate.statement, &action, &wrapped);
        let ((), ms) = timed("verify L2 wire", || {
            verify_quorum_proof(hash, policy_word, &wire)
        })?;
        (Some(wrap_ms), Some(wire), ms)
    };
    // Written after verification and outside every timed stage.
    let artifacts = checkpoints
        .as_ref()
        .map(|files| files.publish_proofs(&certificate.l1b.to_bytes(), wire.as_deref()))
        .transpose()
        .map_err(|e| format!("checkpoint: {e:?}"))?;
    Ok(Measurements {
        l0_preprocess_ms,
        l0_prove_total_ms,
        l1_caches_ms,
        l1a_prove_total_ms,
        l1b_prove_ms,
        l2_wrap_prove_ms,
        verify_ms,
        wire_bytes: wire.as_ref().map(Vec::len),
        l0_sign_total_ms,
        l0_real_prove_ms,
        l0_real_proved,
        l0_padding_setup_ms: ms(times.padding_l0_setup),
        l0_padding_prove_ms: ms(times.padding_l0),
        l0_padding_proved: times.padding_l0_proved,
        pubkey_digests,
        artifacts,
    })
}

// Linux reports a process high-water mark. On macOS sample throughout the
// run since a single ps after dropping the proving caches misses the peak.
fn vm_hwm(status: &str) -> Option<u64> {
    let line = status.lines().find_map(|s| s.strip_prefix("VmHWM:"))?;
    line.trim().strip_suffix(" kB")?.trim().parse().ok()
}

fn sample_rss() -> Option<u64> {
    let output = std::process::Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn with_peak_rss<T>(run: impl FnOnce() -> T) -> (T, Option<u64>) {
    if cfg!(target_os = "linux") {
        let result = run();
        let peak = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| vm_hwm(&s));
        return (result, peak);
    }
    if !cfg!(target_os = "macos") {
        return (run(), None);
    }
    use std::sync::mpsc::{self, RecvTimeoutError};
    let (stop, rx) = mpsc::channel::<()>();
    let sampler = thread::Builder::new().spawn(move || {
        let mut peak = sample_rss()?;
        while rx.recv_timeout(Duration::from_millis(250)) == Err(RecvTimeoutError::Timeout) {
            peak = peak.max(sample_rss()?);
        }
        Some(peak)
    });
    let result = run();
    drop(stop);
    (result, sampler.ok().and_then(|t| t.join().ok()).flatten())
}

fn nullable(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "null".into(), |v| v.to_string())
}

fn per_slot(total_ms: f64, proved: usize) -> Option<String> {
    (proved > 0).then(|| format!("{:.3}", total_ms / proved as f64))
}

fn json_list<T>(items: &[T], render: impl Fn(&T) -> String) -> String {
    let items: Vec<_> = items.iter().map(render).collect();
    format!("[{}]", items.join(","))
}

// File names come from fixed ASCII patterns, so they need no JSON escaping.
fn artifact_json(artifact: &Artifact) -> String {
    format!(
        r#"{{"file":"{}","sha256":"{}","bytes":{}}}"#,
        artifact.file,
        encode(&artifact.sha256),
        artifact.bytes
    )
}

fn artifacts_json(artifacts: &Artifacts) -> String {
    format!(
        r#"{{"manifest":{},"l0":{},"l1a":{},"l1b":{},"l2":{}}}"#,
        artifact_json(&artifacts.manifest),
        json_list(&artifacts.l0, artifact_json),
        json_list(&artifacts.l1a, artifact_json),
        artifact_json(&artifacts.l1b),
        nullable(artifacts.l2.as_ref().map(artifact_json))
    )
}

impl Measurements {
    fn report(&self, opts: &Options, peak: Option<u64>, threads: Option<usize>) -> String {
        let capacity = opts.capacity as u8;
        let l1_fold_prove_ms = self.l1a_prove_total_ms + self.l1b_prove_ms;
        let per_sig = self.l0_prove_total_ms / f64::from(opts.approvals);
        let padding_slots = capacity - opts.approvals;
        let real_per_slot = per_slot(self.l0_real_prove_ms, self.l0_real_proved);
        let padding_per_slot = per_slot(self.l0_padding_prove_ms, self.l0_padding_proved);
        if opts.json {
            // New fields are appended after the original ones, which keep their order.
            return format!(
                concat!(
                    r#"{{"capacity":{},"approvals":{},"roster_size":{},"skip_l2":{},"#,
                    r#""hardware":{{"os":"{}","arch":"{}","cpu_threads":{}}},"#,
                    r#""l0_preprocess_ms":{:.3},"l0_prove_total_ms":{:.3},"l0_prove_per_sig_ms":{:.3},"#,
                    r#""l1_caches_ms":{:.3},"l1a_prove_total_ms":{:.3},"l1b_prove_ms":{:.3},"#,
                    r#""l1_fold_prove_ms":{:.3},"l2_wrap_prove_ms":{},"#,
                    r#""verify_ms":{:.3},"wire_bytes":{},"peak_rss_kib":{},"#,
                    r#""distinct_keys":{},"padding_slots":{},"l0_sign_total_ms":{:.3},"#,
                    r#""l0_real_prove_ms":{:.3},"l0_real_proved":{},"l0_real_prove_per_slot_ms":{},"#,
                    r#""l0_padding_setup_ms":{:.3},"l0_padding_prove_ms":{:.3},"#,
                    r#""l0_padding_proved":{},"l0_padding_prove_per_slot_ms":{},"#,
                    r#""pubkey_digests":{},"artifacts":{}}}"#,
                ),
                capacity,
                opts.approvals,
                opts.roster_size,
                opts.skip_l2,
                OS,
                ARCH,
                nullable(threads),
                self.l0_preprocess_ms,
                self.l0_prove_total_ms,
                per_sig,
                self.l1_caches_ms,
                self.l1a_prove_total_ms,
                self.l1b_prove_ms,
                l1_fold_prove_ms,
                nullable(self.l2_wrap_prove_ms.map(|ms| format!("{ms:.3}"))),
                self.verify_ms,
                nullable(self.wire_bytes),
                nullable(peak),
                nullable(opts.distinct_keys),
                padding_slots,
                self.l0_sign_total_ms,
                self.l0_real_prove_ms,
                self.l0_real_proved,
                nullable(real_per_slot),
                self.l0_padding_setup_ms,
                self.l0_padding_prove_ms,
                self.l0_padding_proved,
                nullable(padding_per_slot),
                json_list(&self.pubkey_digests, |d| format!("\"{}\"", encode(d))),
                nullable(self.artifacts.as_ref().map(artifacts_json)),
            );
        }
        let l2 = match (self.l2_wrap_prove_ms, self.wire_bytes) {
            (Some(ms), Some(bytes)) => format!("{ms:.3} ms ({bytes} wire bytes)"),
            _ => "skipped".into(),
        };
        let threads = threads.map_or_else(|| "unknown".into(), |n| n.to_string());
        let peak = peak.map_or_else(|| "unavailable".into(), |n| format!("{n} KiB"));
        let distinct = opts.distinct_keys.map_or_else(
            || "not checked".into(),
            |n| format!("{n} public keys and {n} signatures pairwise distinct"),
        );
        let real_per_slot = real_per_slot.map_or_else(|| "n/a".into(), |v| format!("{v} ms/slot"));
        let padding_per_slot =
            padding_per_slot.map_or_else(|| "n/a".into(), |v| format!("{v} ms/slot"));
        format!(
            "Quorum capacity {capacity}, {} approvals, roster size {}\n\
             {OS} {ARCH}, {threads} CPU threads\n\
             Distinct keys      {distinct}\n\
             L0 preprocessing   {:.3} ms\n\
             L0 sign and prove  {:.3} ms ({per_sig:.3} ms/signature)\n\
             L0 signing         {:.3} ms\n\
             L0 real signers    {:.3} ms proving, {} of {} proved ({real_per_slot})\n\
             L0 padding slots   {:.3} ms proving, {:.3} ms setup, {} of {padding_slots} proved \
             ({padding_per_slot}, inside L1a)\n\
             L1 caches          {:.3} ms\n\
             L1a groups         {:.3} ms\n\
             L1b proof          {:.3} ms\n\
             L1a + L1b fold     {:.3} ms\n\
             L2 wrap            {l2}\n\
             Verification       {:.3} ms\n\
             Peak RSS           {peak}",
            opts.approvals,
            opts.roster_size,
            self.l0_preprocess_ms,
            self.l0_prove_total_ms,
            self.l0_sign_total_ms,
            self.l0_real_prove_ms,
            self.l0_real_proved,
            opts.approvals,
            self.l0_padding_prove_ms,
            self.l0_padding_setup_ms,
            self.l0_padding_proved,
            self.l1_caches_ms,
            self.l1a_prove_total_ms,
            self.l1b_prove_ms,
            l1_fold_prove_ms,
            self.verify_ms,
        )
    }
}

pub fn run(args: &[OsString]) -> ExitCode {
    let opts = match parse(args) {
        Ok(opts) => opts,
        Err(error) => {
            eprintln!("bench: {error}\nUsage: {USAGE}");
            return ExitCode::from(2);
        }
    };
    let threads = thread::available_parallelism().ok().map(usize::from);
    let (result, peak) = with_peak_rss(|| measure(&opts));
    match result {
        Ok(measurements) => {
            println!("{}", measurements.report(&opts, peak, threads));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("bench: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(line: &str) -> Result<Options, &'static str> {
        parse(
            &line
                .split_whitespace()
                .map(OsString::from)
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn checkpoint_dir_resumes_verified_slots_and_rejects_tampering() {
        use quorum_prover::keys::{DUMMY_MSG, DUMMY_PK};
        use std::fs;

        let dir = std::env::temp_dir().join(format!("quorum-bench-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let mut args: Vec<OsString> = "--capacity 128 --approvals 1 --checkpoint-dir"
            .split_whitespace()
            .map(OsString::from)
            .collect();
        args.push(dir.clone().into_os_string());
        let opts = parse(&args).unwrap();
        let stmt = ParentStatement {
            roster_root: [7; 48],
            action_digest: [8; 32],
            policy_word: Policy::new(Mode::Unweighted, 128, 1, 1).unwrap().to_bytes(),
        };
        let open = || {
            Checkpoints::open(
                opts.checkpoint_dir.as_deref().unwrap(),
                stmt,
                opts.capacity,
                opts.approvals,
                opts.roster_size,
            )
            .unwrap()
        };
        let fixture = include_bytes!("../tests/fixtures/dummy.bin");
        Checkpoints::l0_or_prove(Some(&open()), 127, &DUMMY_PK, &DUMMY_MSG, || {
            Ok(quorum_air::l0::decode_l0(fixture)?)
        })
        .unwrap();
        fs::write(dir.join("l0-127.tmp"), b"interrupted").unwrap();
        let resume = |msg: &Word| {
            Checkpoints::l0_or_prove(Some(&open()), 127, &DUMMY_PK, msg, || {
                panic!("checkpoint should never be reproved")
            })
        };
        assert_eq!(resume(&DUMMY_MSG).unwrap().to_bytes(), fixture.as_slice());
        assert!(resume(&[0; 32]).is_err());

        let mut bad = fixture.to_vec();
        bad[7] ^= 1;
        fs::write(dir.join("l0-127.bin"), &bad).unwrap();
        assert!(resume(&DUMMY_MSG).is_err());
        assert_eq!(fs::read(dir.join("l0-127.bin")).unwrap(), bad);
        for (approvals, roster) in [(2, 128), (1, 127)] {
            assert!(Checkpoints::open(&dir, stmt, opts.capacity, approvals, roster).is_err());
        }
        let mut other = stmt;
        other.action_digest[0] ^= 1;
        assert!(Checkpoints::open(&dir, other, opts.capacity, 1, 128).is_err());
        assert!(Checkpoints::open(&dir, stmt, Capacity::C64, 1, 128).is_err());
        let manifest = dir.join("manifest.bin");
        let mut bytes = fs::read(&manifest).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&manifest, bytes).unwrap();
        assert!(Checkpoints::open(&dir, stmt, opts.capacity, 1, 128).is_err());
        fs::remove_file(manifest).unwrap();
        assert!(Checkpoints::open(&dir, stmt, opts.capacity, 1, 128).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn capacity_and_roster_boundaries() {
        for capacity in Capacity::ALL {
            let n = capacity as u8;
            let opts = options(&format!("--approvals {n} --capacity {n}")).unwrap();
            assert_eq!(opts.capacity, capacity);
            assert_eq!(opts.approvals, n);
            assert_eq!(opts.roster_size, n);
            assert!(!opts.skip_l2 && !opts.json);
            assert!(options(&format!("--capacity {n} --approvals {}", n + 1)).is_err());
        }
        for size in [1, 128] {
            let opts = options(&format!(
                "--json --roster-size {size} --approvals 1 --skip-l2 --capacity 16"
            ))
            .unwrap();
            assert_eq!(opts.roster_size, size);
            assert!(opts.skip_l2 && opts.json);
        }
    }

    #[test]
    fn rejects_invalid_counts_and_incomplete_or_repeated_options() {
        for line in [
            "",
            "--capacity 16",
            "--approvals 1",
            "--capacity 32 --approvals 1",
            "--capacity 16 --approvals 0",
            "--capacity 16 --approvals 17 --roster-size 128",
            "--capacity 16 --approvals 2 --roster-size 1",
            "--capacity 16 --approvals 1 --roster-size 129",
            "--capacity 16 --approvals -1",
            "--capacity 16 --approvals 257",
            "--capacity 16 --approvals 1.0",
            "--capacity 16 --approvals --json",
            "--capacity 16 --approvals 1 --roster-size",
            "--capacity 16 --approvals 1 --unknown",
            "--capacity 16 --approvals 1 --checkpoint-dir",
            "--capacity 16 --approvals 1 --checkpoint-dir --json",
            "--capacity 16 --approvals 1 --checkpoint-dir a --checkpoint-dir b",
            "--capacity 16 --approvals 1 --capacity 64",
            "--capacity 16 --approvals 1 --approvals 2",
            "--capacity 16 --approvals 1 --roster-size 1 --roster-size 1",
            "--capacity 16 --approvals 1 --skip-l2 --skip-l2",
            "--capacity 16 --approvals 1 --json --json",
        ] {
            assert!(options(line).is_err(), "{line}");
        }
    }

    fn sample_measurements() -> Measurements {
        Measurements {
            l0_preprocess_ms: 1.25,
            l0_prove_total_ms: 5.0,
            l1_caches_ms: 3.0,
            l1a_prove_total_ms: 2.5,
            l1b_prove_ms: 1.5,
            l2_wrap_prove_ms: None,
            verify_ms: 0.125,
            wire_bytes: None,
            l0_sign_total_ms: 1.0,
            l0_real_prove_ms: 4.0,
            l0_real_proved: 2,
            l0_padding_setup_ms: 0.5,
            l0_padding_prove_ms: 1.75,
            l0_padding_proved: 14,
            pubkey_digests: vec![[0x0a; 32], [0xb0; 32]],
            artifacts: None,
        }
    }

    #[test]
    fn pubkey_digests_are_deterministic_ordered_and_unique() {
        // SHA-256 of 32 zero bytes pins the hash and its input.
        assert_eq!(
            encode(&pubkey_digests(&[[0; 32]], 1).unwrap()[0]),
            "0x66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
        for capacity in Capacity::ALL {
            let n = capacity as u8;
            let keys: Vec<Word> = (1..=n).map(|i| [i; 32]).collect();
            let digests = pubkey_digests(&keys, n).unwrap();
            assert_eq!(digests.len(), usize::from(n));
            assert_eq!(first_repeat(&digests), None);
            assert_eq!(pubkey_digests(&keys, n).unwrap(), digests);
            let mut reversed = keys.clone();
            reversed.reverse();
            let mut expected = digests.clone();
            expected.reverse();
            assert_eq!(pubkey_digests(&reversed, n).unwrap(), expected);

            let mut repeated = keys.clone();
            repeated[9] = repeated[4];
            assert_eq!(
                pubkey_digests(&repeated, n),
                Err("public key digests 4 and 9 are identical".into())
            );
            assert_eq!(
                pubkey_digests(&keys[1..], n),
                Err(format!("{} public keys for {n} active approvals", n - 1))
            );
        }
    }

    #[test]
    fn json_lists_one_prefixed_lowercase_digest_per_distinct_key() {
        let opts = options("--capacity 16 --distinct-keys 16 --json").unwrap();
        let keys: Vec<Word> = (1..=16u8).map(|i| [i; 32]).collect();
        let mut m = sample_measurements();
        m.pubkey_digests = pubkey_digests(&keys, opts.approvals).unwrap();
        let report = m.report(&opts, None, None);
        let (_, rest) = report.split_once("\"pubkey_digests\":[").unwrap();
        let (list, rest) = rest.split_once(']').unwrap();
        assert_eq!(rest, ",\"artifacts\":null}");
        let digests: Vec<&str> = list
            .split(',')
            .map(|item| {
                item.strip_prefix("\"0x")
                    .and_then(|d| d.strip_suffix('"'))
                    .unwrap()
            })
            .collect();
        assert_eq!(digests.len(), 16);
        assert_eq!(first_repeat(&digests), None);
        for digest in digests {
            assert_eq!(digest.len(), 64);
            assert!(
                digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );
        }
    }

    #[test]
    fn json_describes_every_artifact_and_nulls_a_skipped_l2() {
        let opts = options("--capacity 16 --approvals 2 --json").unwrap();
        let artifact = |file: &str, byte: u8, bytes: usize| Artifact {
            file: file.into(),
            sha256: [byte; 32],
            bytes,
        };
        let mut artifacts = Artifacts {
            manifest: artifact("manifest.bin", 0x01, 10),
            l0: vec![
                artifact("l0-0.bin", 0x02, 20),
                artifact("l0-1.bin", 0x03, 30),
            ],
            l1a: vec![artifact("l1a-0.bin", 0x04, 40)],
            l1b: artifact("l1b-proof.bin", 0x05, 50),
            l2: Some(artifact("l2-proof.bin", 0xab, 103993)),
        };
        let [h1, h2, h3, h4, h5, hab] =
            ["01", "02", "03", "04", "05", "ab"].map(|byte| byte.repeat(32));
        let expected = format!(
            "\"artifacts\":{{\
             \"manifest\":{{\"file\":\"manifest.bin\",\"sha256\":\"0x{h1}\",\"bytes\":10}},\
             \"l0\":[{{\"file\":\"l0-0.bin\",\"sha256\":\"0x{h2}\",\"bytes\":20}},\
             {{\"file\":\"l0-1.bin\",\"sha256\":\"0x{h3}\",\"bytes\":30}}],\
             \"l1a\":[{{\"file\":\"l1a-0.bin\",\"sha256\":\"0x{h4}\",\"bytes\":40}}],\
             \"l1b\":{{\"file\":\"l1b-proof.bin\",\"sha256\":\"0x{h5}\",\"bytes\":50}},\
             \"l2\":{{\"file\":\"l2-proof.bin\",\"sha256\":\"0x{hab}\",\"bytes\":103993}}}}}}"
        );
        let mut m = sample_measurements();
        m.artifacts = Some(artifacts.clone());
        let report = m.report(&opts, None, None);
        assert!(report.ends_with(&expected), "{report}");

        artifacts.l2 = None;
        m.artifacts = Some(artifacts);
        let report = m.report(&opts, None, None);
        assert!(report.ends_with("\"bytes\":50},\"l2\":null}}"), "{report}");
    }

    #[test]
    fn json_has_stable_fields_and_marks_skipped_work() {
        let mut opts = options("--capacity 16 --approvals 2 --json --skip-l2").unwrap();
        let mut measurements = sample_measurements();
        let report = measurements.report(&opts, None, Some(8));
        let [first, second] = ["0a", "b0"].map(|byte| byte.repeat(32));
        // The original 18 fields keep their names and order. New fields follow them.
        assert_eq!(
            report,
            format!(
                "{{\"capacity\":16,\"approvals\":2,\"roster_size\":16,\"skip_l2\":true,\
                 \"hardware\":{{\"os\":\"{OS}\",\"arch\":\"{ARCH}\",\"cpu_threads\":8}},\
                 \"l0_preprocess_ms\":1.250,\"l0_prove_total_ms\":5.000,\"l0_prove_per_sig_ms\":2.500,\
                 \"l1_caches_ms\":3.000,\"l1a_prove_total_ms\":2.500,\"l1b_prove_ms\":1.500,\
                 \"l1_fold_prove_ms\":4.000,\"l2_wrap_prove_ms\":null,\
                 \"verify_ms\":0.125,\"wire_bytes\":null,\"peak_rss_kib\":null,\
                 \"distinct_keys\":null,\"padding_slots\":14,\"l0_sign_total_ms\":1.000,\
                 \"l0_real_prove_ms\":4.000,\"l0_real_proved\":2,\"l0_real_prove_per_slot_ms\":2.000,\
                 \"l0_padding_setup_ms\":0.500,\"l0_padding_prove_ms\":1.750,\
                 \"l0_padding_proved\":14,\"l0_padding_prove_per_slot_ms\":0.125,\
                 \"pubkey_digests\":[\"0x{first}\",\"0x{second}\"],\"artifacts\":null}}"
            )
        );
        opts.skip_l2 = false;
        measurements.l2_wrap_prove_ms = Some(6.5);
        measurements.wire_bytes = Some(103993);
        assert_eq!(
            measurements.report(&opts, Some(1234), Some(8)),
            report
                .replace("true", "false")
                .replace("wrap_prove_ms\":null", "wrap_prove_ms\":6.500")
                .replace("wire_bytes\":null", "wire_bytes\":103993")
                .replace("peak_rss_kib\":null", "peak_rss_kib\":1234")
        );
    }

    #[test]
    fn json_separates_real_and_padding_l0_and_nulls_unproved_rates() {
        let opts = options("--preset 9-of-12 --json").unwrap();
        let mut m = sample_measurements();
        m.l0_real_proved = 0;
        m.l0_padding_proved = 0;
        let report = m.report(&opts, None, None);
        assert!(report.contains("\"capacity\":16,\"approvals\":9,\"roster_size\":12,"));
        assert!(report.contains("\"distinct_keys\":9,\"padding_slots\":7,"));
        assert!(report.contains("\"l0_real_prove_per_slot_ms\":null,"));
        assert!(report.contains("\"l0_padding_prove_per_slot_ms\":null,\"pubkey_digests\""));
        let original = [
            "capacity",
            "approvals",
            "roster_size",
            "skip_l2",
            "hardware",
            "l0_preprocess_ms",
            "l0_prove_total_ms",
            "l0_prove_per_sig_ms",
            "l1_caches_ms",
            "l1a_prove_total_ms",
            "l1b_prove_ms",
            "l1_fold_prove_ms",
            "l2_wrap_prove_ms",
            "verify_ms",
            "wire_bytes",
            "peak_rss_kib",
        ];
        let mut cursor = 0;
        for field in original {
            let at = report[cursor..]
                .find(&format!("\"{field}\":"))
                .unwrap_or_else(|| panic!("{field} missing or reordered"));
            cursor += at + 1;
        }
        assert!(cursor < report.find("\"distinct_keys\"").unwrap());

        let text = options("--preset 9-of-12").unwrap();
        let mut m = sample_measurements();
        m.l0_padding_proved = 7;
        let report = m.report(&text, None, None);
        assert!(
            report.contains("Distinct keys      9 public keys and 9 signatures pairwise distinct")
        );
        assert!(report.contains("L0 signing         1.000 ms"));
        assert!(
            report.contains("L0 real signers    4.000 ms proving, 2 of 9 proved (2.000 ms/slot)")
        );
        assert!(report.contains(
            "L0 padding slots   1.750 ms proving, 0.500 ms setup, 7 of 7 proved (0.250 ms/slot, inside L1a)"
        ));
        let plain = options("--capacity 16 --approvals 2").unwrap();
        assert!(
            sample_measurements()
                .report(&plain, None, None)
                .contains("Distinct keys      not checked")
        );
    }

    #[test]
    fn preset_9_of_12_fixes_the_council_shape() {
        assert_eq!(PRESET_9_OF_12.name, "9-of-12");
        assert_eq!(PRESET_9_OF_12.capacity, Capacity::C16);
        assert_eq!(
            (PRESET_9_OF_12.approvals, PRESET_9_OF_12.roster_size),
            (9, 12)
        );
        let opts = options("--preset 9-of-12").unwrap();
        assert_eq!(opts.capacity, Capacity::C16);
        assert_eq!(opts.approvals, 9);
        assert_eq!(opts.roster_size, 12);
        assert_eq!(opts.distinct_keys, Some(9));
        assert!(!opts.skip_l2 && !opts.json && opts.checkpoint_dir.is_none());
        let opts = options("--skip-l2 --preset 9-of-12 --json --checkpoint-dir dir").unwrap();
        assert!(opts.skip_l2 && opts.json && opts.checkpoint_dir.is_some());
        assert_eq!(opts.distinct_keys, Some(9));
        // The policy the preset proves is the Safe example's count-mode t = 9, C = 16.
        let policy = Policy::new(
            Mode::Unweighted,
            opts.capacity as u8,
            u32::from(opts.approvals),
            1,
        )
        .unwrap();
        assert_eq!(policy.threshold(), 9);
        for line in [
            "--preset",
            "--preset 8-of-11",
            "--preset 9-of-12 --preset 9-of-12",
            "--preset 9-of-12 --capacity 16",
            "--preset 9-of-12 --approvals 9",
            "--preset 9-of-12 --roster-size 12",
            "--preset 9-of-12 --distinct-keys 9",
        ] {
            assert!(options(line).is_err(), "{line}");
        }
    }

    #[test]
    fn distinct_keys_sets_approvals_and_must_agree_with_them() {
        let opts = options("--capacity 16 --distinct-keys 9 --roster-size 12").unwrap();
        assert_eq!((opts.approvals, opts.roster_size), (9, 12));
        assert_eq!(opts.distinct_keys, Some(9));
        let opts = options("--capacity 64 --approvals 33 --distinct-keys 33").unwrap();
        assert_eq!((opts.approvals, opts.roster_size), (33, 64));
        assert_eq!(opts.distinct_keys, Some(33));
        assert_eq!(
            options("--capacity 16 --approvals 2")
                .unwrap()
                .distinct_keys,
            None
        );
        for line in [
            "--distinct-keys 9",
            "--capacity 16 --distinct-keys",
            "--capacity 16 --distinct-keys 0",
            "--capacity 16 --distinct-keys 17",
            "--capacity 16 --distinct-keys 13 --roster-size 12",
            "--capacity 16 --approvals 8 --distinct-keys 9",
            "--capacity 16 --distinct-keys 9 --approvals 8",
            "--capacity 16 --distinct-keys 9 --distinct-keys 9",
            "--capacity 16 --distinct-keys -9",
        ] {
            assert!(options(line).is_err(), "{line}");
        }
    }

    #[test]
    fn distinct_signer_validator_rejects_any_repetition() {
        let keys: Vec<Word> = (1..=9u8).map(|i| [i; 32]).collect();
        let sigs: Vec<Vec<u8>> = (1..=9u8).map(|i| vec![i; slh_dsa::SIG_LEN]).collect();
        assert_eq!(check_distinct_signers(&keys, &sigs), Ok(()));

        let mut repeated = keys.clone();
        repeated[7] = repeated[2];
        assert_eq!(
            check_distinct_signers(&repeated, &sigs),
            Err("signer public keys 2 and 7 are identical".into())
        );
        let mut repeated = sigs.clone();
        repeated[8] = repeated[0].clone();
        assert_eq!(
            check_distinct_signers(&keys, &repeated),
            Err("signatures 0 and 8 are identical".into())
        );
        // A single differing byte keeps signatures distinct.
        let mut close = sigs.clone();
        close[1] = close[0].clone();
        *close[1].last_mut().unwrap() ^= 1;
        assert_eq!(check_distinct_signers(&keys, &close), Ok(()));

        let mut padding = keys.clone();
        padding[4] = quorum_prover::keys::DUMMY_PK;
        assert_eq!(
            check_distinct_signers(&padding, &sigs),
            Err("signer 4 uses the public padding key".into())
        );
        assert!(check_distinct_signers(&keys[..8], &sigs).is_err());
        assert!(check_distinct_signers::<Word, Vec<u8>>(&[], &[]).is_err());
        assert_eq!(first_repeat(&[[0u8; 1]; 1]), None);
        assert_eq!(first_repeat(&[[3u8], [1], [2], [1]]), Some((1, 3)));
    }

    #[test]
    fn preset_9_of_12_keys_and_signatures_are_pairwise_distinct() {
        let p = PRESET_9_OF_12;
        let (members, keys) = test_keys(p.roster_size);
        assert_eq!(members.len(), 12);
        let digest = keccak256(b"quorum.bench.distinct");
        let n = usize::from(p.approvals);
        let public_keys: Vec<Word> = members[..n].iter().map(|m| m.public_key).collect();
        let signatures: Vec<_> = keys[..n]
            .iter()
            .map(|sk| slh_dsa::sign_pure(sk, &digest, None))
            .collect();
        let raw: Vec<&[u8]> = signatures.iter().map(|s| s.0.as_slice()).collect();
        assert_eq!(check_distinct_signers(&public_keys, &raw), Ok(()));
        // The whole 12-member roster is distinct, and builds a valid tree.
        let all: Vec<Word> = members.iter().map(|m| m.public_key).collect();
        assert_eq!(first_repeat(&all), None);
        assert!(Roster::new(&members).is_ok());
        for (pk, sig) in public_keys.iter().zip(&signatures) {
            assert!(slh_dsa::verify_pure(
                &slh_dsa::PublicKey::from_bytes(pk),
                &digest,
                sig
            ));
        }
    }

    #[test]
    fn linux_memory_uses_the_high_water_mark_only() {
        assert_eq!(vm_hwm("VmHWM:\t  321 kB\nVmRSS: 111 kB\n"), Some(321));
        assert_eq!(vm_hwm("VmRSS: 111 kB\n"), None);
        assert_eq!(vm_hwm("VmHWM: 321 B\n"), None);
        assert_eq!(vm_hwm("VmHWM: ? kB\n"), None);
    }
}
