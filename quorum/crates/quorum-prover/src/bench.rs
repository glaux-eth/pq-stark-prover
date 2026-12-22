//! Single-run benchmark. The deterministic keys are public test inputs only.
//! Each run signs the same execute action for a given unweighted roster and
//! threshold. The first N members in generation order sign it sequentially.
//! L0 totals include signing and proving, excluding keygen and roster setup.
//! Verification covers the complete wire proof, or L1b alone with --skip-l2.
#![forbid(unsafe_code)]

use pq_hash::keccak256;
use quorum_air::{
    Word,
    encoding::{Mode, Policy, encode_hash},
    roster::{Member, ROSTER_SIZE, Roster, key_id},
    wrap::prove_wrap,
};
use quorum_prover::{
    ActionPreimage, Approval, Capacity, ParentStatement, ProveRequest, by_capacity,
    checkpoint::Checkpoints,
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

pub const USAGE: &str = "quorum-prover bench --capacity <16|64|128> --approvals N \
                         [--roster-size M] [--checkpoint-dir PATH] [--skip-l2] [--json]";

struct Options {
    capacity: Capacity,
    approvals: u8,
    roster_size: u8,
    checkpoint_dir: Option<PathBuf>,
    skip_l2: bool,
    json: bool,
}

fn parse(args: &[OsString]) -> Result<Options, &'static str> {
    let mut args = args.iter();
    let mut capacity = None;
    let mut approvals = None;
    let mut roster_size = None;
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
    l0_prove_total_ms: f64,
    l1_caches_ms: f64,
    l1a_prove_total_ms: f64,
    l1b_prove_ms: f64,
    l2_wrap_prove_ms: Option<f64>,
    verify_ms: f64,
    wire_bytes: Option<usize>,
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
    let mut cache = None;
    let mut l0_preprocess_ms = 0.0;
    let mut approvals = Vec::with_capacity(usize::from(opts.approvals));
    let mut l0_prove_total_ms = 0.0;
    for (member, sk) in members.iter().zip(keys).take(usize::from(opts.approvals)) {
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
                        l0_preprocess_ms = start.elapsed().as_secs_f64() * 1000.0;
                        prep
                    }
                };
                eprintln!(
                    "bench: L0 signing and proving ({}/{})",
                    slot + 1,
                    opts.approvals
                );
                let start = Instant::now();
                let sig = slh_dsa::sign_pure(&sk, &stmt.action_digest, None);
                let proof = quorum_air::l0::prove_l0_slot(
                    prep,
                    &public_key,
                    &stmt.action_digest,
                    &sig,
                    slot as u32,
                )?;
                l0_prove_total_ms += start.elapsed().as_secs_f64() * 1000.0;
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

    let request = ProveRequest {
        stmt,
        roster,
        approvals,
    };
    let (certificate, times) =
        prove_streaming(request, checkpoints.as_ref()).map_err(|e| format!("L1 fold: {e:?}"))?;
    let l1_caches_ms = times.preprocessing.as_secs_f64() * 1000.0;
    let l1a_prove_total_ms = times.l1a.as_secs_f64() * 1000.0;
    let l1b_prove_ms = times.l1b.as_secs_f64() * 1000.0;

    let (l2_wrap_prove_ms, wire_bytes, verify_ms) = if opts.skip_l2 {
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
        (Some(wrap_ms), Some(wire.len()), ms)
    };
    Ok(Measurements {
        l0_preprocess_ms,
        l0_prove_total_ms,
        l1_caches_ms,
        l1a_prove_total_ms,
        l1b_prove_ms,
        l2_wrap_prove_ms,
        verify_ms,
        wire_bytes,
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

impl Measurements {
    fn report(&self, opts: &Options, peak: Option<u64>, threads: Option<usize>) -> String {
        let capacity = opts.capacity as u8;
        let l1_fold_prove_ms = self.l1a_prove_total_ms + self.l1b_prove_ms;
        let per_sig = self.l0_prove_total_ms / f64::from(opts.approvals);
        if opts.json {
            return format!(
                concat!(
                    r#"{{"capacity":{},"approvals":{},"roster_size":{},"skip_l2":{},"#,
                    r#""hardware":{{"os":"{}","arch":"{}","cpu_threads":{}}},"#,
                    r#""l0_preprocess_ms":{:.3},"l0_prove_total_ms":{:.3},"l0_prove_per_sig_ms":{:.3},"#,
                    r#""l1_caches_ms":{:.3},"l1a_prove_total_ms":{:.3},"l1b_prove_ms":{:.3},"#,
                    r#""l1_fold_prove_ms":{:.3},"l2_wrap_prove_ms":{},"#,
                    r#""verify_ms":{:.3},"wire_bytes":{},"peak_rss_kib":{}}}"#,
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
            );
        }
        let l2 = match (self.l2_wrap_prove_ms, self.wire_bytes) {
            (Some(ms), Some(bytes)) => format!("{ms:.3} ms ({bytes} wire bytes)"),
            _ => "skipped".into(),
        };
        let threads = threads.map_or_else(|| "unknown".into(), |n| n.to_string());
        let peak = peak.map_or_else(|| "unavailable".into(), |n| format!("{n} KiB"));
        format!(
            "Quorum capacity {capacity}, {} approvals, roster size {}\n\
             {OS} {ARCH}, {threads} CPU threads\n\
             L0 preprocessing   {:.3} ms\n\
             L0 sign and prove  {:.3} ms ({per_sig:.3} ms/signature)\n\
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

    #[test]
    fn json_has_stable_fields_and_marks_skipped_work() {
        let mut opts = options("--capacity 16 --approvals 2 --json --skip-l2").unwrap();
        let mut measurements = Measurements {
            l0_preprocess_ms: 1.25,
            l0_prove_total_ms: 5.0,
            l1_caches_ms: 3.0,
            l1a_prove_total_ms: 2.5,
            l1b_prove_ms: 1.5,
            l2_wrap_prove_ms: None,
            verify_ms: 0.125,
            wire_bytes: None,
        };
        let report = measurements.report(&opts, None, Some(8));
        assert_eq!(
            report,
            format!(
                "{{\"capacity\":16,\"approvals\":2,\"roster_size\":16,\"skip_l2\":true,\
                 \"hardware\":{{\"os\":\"{OS}\",\"arch\":\"{ARCH}\",\"cpu_threads\":8}},\
                 \"l0_preprocess_ms\":1.250,\"l0_prove_total_ms\":5.000,\"l0_prove_per_sig_ms\":2.500,\
                 \"l1_caches_ms\":3.000,\"l1a_prove_total_ms\":2.500,\"l1b_prove_ms\":1.500,\
                 \"l1_fold_prove_ms\":4.000,\"l2_wrap_prove_ms\":null,\
                 \"verify_ms\":0.125,\"wire_bytes\":null,\"peak_rss_kib\":null}}"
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
    fn linux_memory_uses_the_high_water_mark_only() {
        assert_eq!(vm_hwm("VmHWM:\t  321 kB\nVmRSS: 111 kB\n"), Some(321));
        assert_eq!(vm_hwm("VmRSS: 111 kB\n"), None);
        assert_eq!(vm_hwm("VmHWM: 321 B\n"), None);
        assert_eq!(vm_hwm("VmHWM: ? kB\n"), None);
    }
}
