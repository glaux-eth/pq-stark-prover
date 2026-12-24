"""Offline tests for the distinct-key prover benchmark. No test runs cargo."""

import copy
import hashlib
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import bench_offchain_distinct_keys as bench

CANONICAL = [
    "slh-dsa-sha2-128s",
    "leansphincs-160",
    "falcon-512",
    "ml-dsa-65",
    "calendar-shrincs",
    "lean-xmss-poseidon2",
]
HOST = {
    "cpu_model": "Test CPU",
    "logical_cores": 8,
    "os": "Darwin",
    "os_release": "1.0",
    "arch": "arm64",
    "ram_gib": 16.0,
}
GIT = ("a" * 40, False, "b" * 64)

# Both reports describe the 2,368,225,280-byte peak in docs/evidence-v3.md.
DARWIN_TIME = """\
      345.38 real      1901.22 user        12.34 sys
          2368225280  maximum resident set size
                   0  average shared memory size
                   0  average unshared data size
                   0  average unshared stack size
              289341  page reclaims
                  12  page faults
                   0  swaps
                   0  block input operations
                   0  block output operations
                   0  messages sent
                   0  messages received
                   0  signals received
                 103  voluntary context switches
               90211  involuntary context switches
       9812345678901  instructions retired
       2812345678901  cycles elapsed
          4011364576  peak memory footprint
"""
LINUX_TIME = """\
	Command being timed: "quorum/target/release/quorum-prover bench"
	User time (seconds): 1901.22
	System time (seconds): 12.34
	Percent of CPU this job got: 554%
	Elapsed (wall clock) time (h:mm:ss or m:ss): 5:45.38
	Average shared text size (kbytes): 0
	Average unshared data size (kbytes): 0
	Average stack size (kbytes): 0
	Average total size (kbytes): 0
	Maximum resident set size (kbytes): 2312720
	Average resident set size (kbytes): 0
	Major (requiring I/O) page faults: 12
	Minor (reclaiming a frame) page faults: 289341
	Voluntary context switches: 103
	Involuntary context switches: 90211
	Swaps: 0
	File system inputs: 0
	File system outputs: 0
	Socket messages sent: 0
	Socket messages received: 0
	Signals delivered: 0
	Page size (bytes): 4096
	Exit status: 0
"""
PEAK_MB = 2368.22528

# Stands in for /usr/bin/time: run the command, then append a fixed report.
FAKE_TIME = """\
import pathlib, subprocess, sys
code = subprocess.run(sys.argv[2:]).returncode
sys.stderr.write(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
raise SystemExit(code)
"""
FAKE_PROVER = """\
import hashlib, json, os, pathlib, sys
mode = sys.argv[1]
if mode == "fail":
    raise SystemExit(7)
if mode == "compile":
    print("   Compiling example v0.1.0", file=sys.stderr)
if mode != "no-proof":
    directory = pathlib.Path(os.environ["OFFCHAIN_BENCH_ARTIFACT_DIR"])
    (directory / "proof.bin").write_bytes(b"proof bytes")
digests = [hashlib.sha256(bytes([i])).hexdigest() for i in range(4)]
if mode == "repeat":
    digests[3] = digests[0]
report = {
    "slot_count": 4,
    "distinct_keys_count": 3 if mode == "undercount" else 4,
    "pubkey_digests": digests,
    "l0_s": 0.003,
    "l1_s": 0.002,
    "l2_s": 0.001,
    "proof_bytes": 11,
    "l0_proof_bytes": 5,
    "soundness_bits": 100.5,
}
if mode == "count-only":
    del report["pubkey_digests"]
if mode != "silent":
    print("OFFCHAIN_BENCH " + json.dumps(report))
"""

QUORUM_JSON = {
    "capacity": 16,
    "approvals": 16,
    "roster_size": 16,
    "skip_l2": False,
    "hardware": {"os": "macos", "arch": "aarch64", "cpu_threads": 8},
    "l0_preprocess_ms": 1500.0,
    "l0_prove_total_ms": 1616000.0,
    "l0_prove_per_sig_ms": 101000.0,
    "l1_caches_ms": 3000.0,
    "l1a_prove_total_ms": 240000.5,
    "l1b_prove_ms": 30000.25,
    "l1_fold_prove_ms": 270000.75,
    "l2_wrap_prove_ms": 45000.125,
    "verify_ms": 11.75,
    "wire_bytes": 103993,
    "peak_rss_kib": 2312000,
    "distinct_keys": 16,
    "padding_slots": 0,
    "l0_sign_total_ms": 16000.0,
    "l0_real_prove_ms": 1600000.0,
    "l0_real_proved": 16,
    "l0_real_prove_per_slot_ms": 100000.0,
    "l0_padding_setup_ms": 0.0,
    "l0_padding_prove_ms": 0.0,
    "l0_padding_proved": 0,
    "l0_padding_prove_per_slot_ms": None,
}


def digest(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


def artifact(names=("proof.bin",)):
    files = [{"name": name, "bytes": 10, "sha256": digest(name)} for name in sorted(names)]
    return {"sha256": bench.manifest_sha256(files), "files": files}


def make_sample(index=1, **changes):
    result = {
        "l0_s": 10.0 + index,
        "l1_s": 5.0,
        "l2_s": 2.0,
        "total_s": 20.0 + index,
        "peak_rss_mb": 1000.0 + index,
        "proof_bytes": 103_000 + index,
        "l0_proof_bytes": 500_000,
        "load_avg_1m": 0.5,
        "exit_code": 0,
        "stdout_sha256": digest("stdout"),
        "stderr_sha256": digest("stderr"),
        "artifact": artifact(),
        "evidence_dir": f"receipt.json.evidence/run-{index}",
    }
    result.update(changes)
    return result


def make_entry(name, samples=None, digests=None, **changes):
    values = {
        "slot_count": 4,
        "distinct_keys_count": 4,
        "evidence": "pubkey-digests",
        "l0_s": 1.0,
        "soundness_bits": 100.5,
        "soundness_source": "test",
        "pubkey_digests": [digest(i) for i in range(4)] if digests is None else digests,
    }
    values.update(changes)
    samples = samples or [
        make_sample(i, evidence_dir=f"receipt.json.evidence/{name}/run-{i}") for i in range(1, 4)
    ]
    reports = [bench.Report(**values)] * len(samples)
    return bench.build_entry(name, ["prover"], "override", reports, samples)


def make_receipt(**entries):
    receipt = bench.new_receipt(copy.deepcopy(HOST), GIT)
    for name in ("calendar-shrincs", "lean-xmss-poseidon2"):
        receipt["schemes"][name] = make_entry(name)
    receipt["schemes"].update(entries)
    return receipt


class RssTests(unittest.TestCase):
    def test_macos_bytes_become_decimal_mb(self):
        self.assertEqual(bench.parse_peak_rss_mb(DARWIN_TIME, "Darwin"), PEAK_MB)
        self.assertEqual(
            bench.parse_peak_rss_mb("1048576  maximum resident set size\n", "Darwin"),
            1.048576,
        )

    def test_linux_kib_become_decimal_mb(self):
        self.assertEqual(bench.parse_peak_rss_mb(LINUX_TIME, "Linux"), PEAK_MB)
        self.assertEqual(
            bench.parse_peak_rss_mb("Maximum resident set size (kbytes): 1024\n", "Linux"),
            1.048576,
        )

    def test_formats_are_not_interchangeable(self):
        for text, system in ((DARWIN_TIME, "Linux"), (LINUX_TIME, "Darwin"), ("", "Linux")):
            with self.subTest(system=system), self.assertRaises(bench.BenchError):
                bench.parse_peak_rss_mb(text, system)
        with self.assertRaises(bench.BenchError):
            bench.time_command("Windows")

    def test_last_report_wins_and_zero_is_rejected(self):
        spoof = "1048576  maximum resident set size\n"
        self.assertEqual(bench.parse_peak_rss_mb(spoof + DARWIN_TIME, "Darwin"), PEAK_MB)
        with self.assertRaisesRegex(bench.BenchError, "zero"):
            bench.parse_peak_rss_mb("0  maximum resident set size\n", "Darwin")

    def test_rss_requires_one_line_with_a_native_integer(self):
        for system, line, split in (
            ("Darwin", "{}  maximum resident set size", "1\nmaximum resident set size"),
            ("Linux", "Maximum resident set size (kbytes): {}", "Maximum resident set size (kbytes):\n1"),
        ):
            with self.subTest(system=system):
                self.assertGreater(bench.parse_peak_rss_mb(line.format("1") + "\r\n", system), 0)
                with self.assertRaisesRegex(bench.BenchError, "no maximum resident"):
                    bench.parse_peak_rss_mb(split, system)
                for bad in ("-1", "1.5", "１", "9" * 5000):
                    with self.subTest(value=bad[:12]), self.assertRaisesRegex(
                        bench.BenchError, "invalid resident set size"
                    ):
                        bench.parse_peak_rss_mb(line.format("2") + "\n" + line.format(bad), system)

    @unittest.skipUnless(
        platform.system() in bench.TIME_FORMATS and os.access("/usr/bin/time", os.X_OK),
        "/usr/bin/time is not installed",
    )
    def test_installed_time_utility_is_parsed(self):
        system = platform.system()
        result = subprocess.run(
            [*bench.time_command(system), sys.executable, "-c", "pass"],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            check=False,
        )
        if (
            system == "Darwin" and result.returncode != 0
            and "time: sysctl kern.clockrate: Operation not permitted" in result.stderr
        ):
            self.skipTest("macOS sandbox denies the clockrate sysctl used by /usr/bin/time -l")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertGreater(bench.parse_peak_rss_mb(result.stderr, system), 1)


class StatisticsTests(unittest.TestCase):
    def test_single_run(self):
        self.assertEqual(
            bench.summarize([4.0]), {"min": 4.0, "median": 4.0, "p95": 4.0, "max": 4.0, "runs": 1}
        )

    def test_odd_and_even_medians_ignore_order(self):
        self.assertEqual(bench.summarize([3.0, 1.0, 2.0])["median"], 2.0)
        self.assertEqual(bench.summarize([4.0, 1.0, 3.0, 2.0])["median"], 2.5)

    def test_median_preserves_half_microseconds_and_stays_finite(self):
        for values, expected in (([0.0, 0.000001], 0.0000005), ([1e308, 1.6e308], 1.3e308)):
            with self.subTest(values=values):
                self.assertEqual(bench.summarize(values)["median"], expected)

    def test_p95_uses_nearest_rank(self):
        for n, expected in ((3, 3), (19, 19), (20, 19), (21, 20), (100, 95)):
            with self.subTest(n=n):
                result = bench.summarize(list(range(1, n + 1)))
                self.assertEqual((result["min"], result["p95"], result["max"]), (1, expected, n))
                self.assertEqual(result["runs"], n)

    def test_no_samples(self):
        with self.assertRaises(bench.BenchError):
            bench.summarize([])


class DistinctKeyTests(unittest.TestCase):
    def test_accepts_distinct_digests(self):
        bench.check_distinct_keys(3, 3, [digest(i) for i in range(3)])
        bench.check_distinct_keys(3, 3)

    def test_rejects_duplicate_digest(self):
        with self.assertRaisesRegex(bench.BenchError, "duplicate"):
            bench.check_distinct_keys(3, 3, [digest(0), digest(1), digest(0)])

    def test_rejects_count_mismatch(self):
        for slots, keys in ((16, 1), (16, 15), (1, 16)):
            with self.subTest(slots=slots, keys=keys), self.assertRaisesRegex(
                bench.BenchError, "does not equal"
            ):
                bench.check_distinct_keys(slots, keys)

    def test_rejects_malformed_counts_and_digests(self):
        for slots, keys in ((0, 0), (True, True), (2.0, 2.0), (None, None), ("2", "2")):
            with self.subTest(slots=slots), self.assertRaises(bench.BenchError):
                bench.check_distinct_keys(slots, keys)
        for digests in (
            [digest(0)],
            [digest(0), digest(1), digest(2)],
            [digest(0), digest(1).upper()],
            [digest(0), "00"],
            [digest(0), None],
            "ab",
        ):
            with self.subTest(digests=digests), self.assertRaises(bench.BenchError):
                bench.check_distinct_keys(2, 2, digests)


class ProverOutputTests(unittest.TestCase):
    def quorum(self, **changes):
        text = json.dumps({**QUORUM_JSON, **changes})
        return bench.parse_quorum(text + "\n", "", artifact(bench.QUORUM_FILES))

    def test_quorum_layers_are_separated(self):
        report = self.quorum()
        self.assertEqual((report.slot_count, report.distinct_keys_count), (16, 16))
        self.assertEqual((report.l0_s, report.l1_s, report.l2_s), (1600.0, 270.00075, 45.000125))
        self.assertEqual((report.proof_bytes, report.l0_proof_bytes), (103_993, 10))
        self.assertEqual(report.soundness_bits, 101.578338)

    def test_quorum_rejects_unchecked_keys_padding_and_resumed_proofs(self):
        for changes in (
            {"distinct_keys": None},
            {"distinct_keys": 9},
            {"approvals": 9},
            {"padding_slots": 7},
            {"l0_real_proved": 15},
            {"skip_l2": True},
            {"l1b_prove_ms": -1},
            {"l2_wrap_prove_ms": None},
            {"wire_bytes": None},
            {"wire_bytes": True},
        ):
            with self.subTest(changes=changes), self.assertRaises(bench.BenchError):
                self.quorum(**changes)
        for files in (None, artifact(["manifest.bin", "l0-0.bin"])):
            with self.assertRaisesRegex(bench.BenchError, "proof files"):
                bench.parse_quorum(json.dumps(QUORUM_JSON), "", files)

    def test_quorum_accepts_v1_digests_and_artifacts_and_rejects_mismatch(self):
        disk = artifact(bench.QUORUM_FILES)
        for item in disk["files"]:
            if item["name"] == "l2-proof.bin":
                item["bytes"] = QUORUM_JSON["wire_bytes"]
        disk["sha256"] = bench.manifest_sha256(disk["files"])
        by_name = {item["name"]: item for item in disk["files"]}

        def entry(name):
            item = by_name[name]
            return {"file": name, "sha256": "0x" + item["sha256"], "bytes": item["bytes"]}

        artifacts_json = {
            "manifest": entry("manifest.bin"),
            "l0": [entry(f"l0-{i}.bin") for i in range(16)],
            "l1a": [entry(f"l1a-{i}.bin") for i in range(4)],
            "l1b": entry("l1b-proof.bin"),
            "l2": entry("l2-proof.bin"),
        }
        digests = [digest(f"pk-{i}") for i in range(16)]
        payload = {
            **QUORUM_JSON,
            "pubkey_digests": [f"0x{d}" for d in digests],
            "artifacts": artifacts_json,
        }
        report = bench.parse_quorum(json.dumps(payload) + "\n", "", disk)
        self.assertEqual(report.evidence, "pubkey-digests")
        self.assertEqual(report.pubkey_digests, digests)
        self.assertEqual(report.proof_bytes, QUORUM_JSON["wire_bytes"])

        # Builtin SLH receipt with pubkey_digests validates cleanly.
        sample = make_sample(
            1,
            l0_s=report.l0_s,
            l1_s=report.l1_s,
            l2_s=report.l2_s,
            total_s=report.l0_s + report.l1_s + report.l2_s + 5.0,
            proof_bytes=report.proof_bytes,
            l0_proof_bytes=report.l0_proof_bytes,
            artifact=disk,
            evidence_dir="receipt.json.evidence/slh/run-1",
        )
        slh_entry = bench.build_entry(
            "slh-dsa-sha2-128s",
            list(bench.SCHEMES["slh-dsa-sha2-128s"].command),
            "builtin",
            [report],
            [sample],
        )
        bench.validate_receipt(make_receipt(**{"slh-dsa-sha2-128s": slh_entry}))

        # Reject missing l1b/l2 files, null artifacts, tampered hashes, size mismatch, bad digests.
        with self.assertRaisesRegex(bench.BenchError, "proof files"):
            bench.parse_quorum(json.dumps(payload), "", artifact(bench.QUORUM_FILES_LEGACY))
        with self.assertRaisesRegex(bench.BenchError, "expected an object"):
            bench.parse_quorum(json.dumps({**payload, "artifacts": None}), "", disk)
        bad_artifacts = copy.deepcopy(artifacts_json)
        bad_artifacts["l1b"]["sha256"] = "0x" + "0" * 64
        with self.assertRaisesRegex(bench.BenchError, "disagree"):
            bench.parse_quorum(json.dumps({**payload, "artifacts": bad_artifacts}), "", disk)
        bad_size = copy.deepcopy(artifacts_json)
        bad_size["l2"]["bytes"] = 10
        with self.assertRaisesRegex(bench.BenchError, "disagree"):
            bench.parse_quorum(json.dumps({**payload, "artifacts": bad_size}), "", disk)
        with self.assertRaisesRegex(bench.BenchError, "duplicate"):
            bench.parse_quorum(
                json.dumps({**payload, "pubkey_digests": [f"0x{digests[0]}"] * 16}),
                "",
                disk,
            )
        with self.assertRaisesRegex(bench.BenchError, "0x-prefixed"):
            bench.parse_quorum(
                json.dumps({**payload, "pubkey_digests": digests}),
                "",
                disk,
            )

    def test_protocol_rejects_null_digests_and_multi_slot_count_only_reports(self):
        fields = dict.fromkeys(bench.PROTOCOL_KEYS)
        # One slot holds one key, so a count is enough.
        fields.update(slot_count=1, distinct_keys_count=1, l0_s=0.1)
        report = bench.parse_protocol(bench.PROTOCOL_PREFIX + json.dumps(fields), "", None)
        self.assertEqual(report.evidence, "prover-check")
        self.assertIsNone(report.pubkey_digests)
        # With more slots an external prover's own count is not evidence: a repeated
        # witness reports slot_count == distinct_keys_count just as easily.
        for slots in (2, 16):
            fields.update(slot_count=slots, distinct_keys_count=slots)
            with self.assertRaisesRegex(bench.BenchError, "must list pubkey_digests"):
                bench.parse_protocol(bench.PROTOCOL_PREFIX + json.dumps(fields), "", None)
        fields["pubkey_digests"] = [digest(0), digest(1)]
        fields.update(slot_count=2, distinct_keys_count=2)
        report = bench.parse_protocol(bench.PROTOCOL_PREFIX + json.dumps(fields), "", None)
        self.assertEqual(report.evidence, "pubkey-digests")
        fields["pubkey_digests"] = [digest(0), digest(0)]
        with self.assertRaisesRegex(bench.BenchError, "duplicate public-key digest"):
            bench.parse_protocol(bench.PROTOCOL_PREFIX + json.dumps(fields), "", None)
        fields["pubkey_digests"] = None
        with self.assertRaisesRegex(bench.BenchError, "pubkey_digests must be a list when present"):
            bench.parse_protocol(bench.PROTOCOL_PREFIX + json.dumps(fields), "", None)

    def test_quorum_rejects_nonfinite_number_in_unused_field(self):
        text = json.dumps(QUORUM_JSON).replace('"verify_ms": 11.75', '"verify_ms": 1e9999')
        with self.assertRaisesRegex(bench.BenchError, "non-finite"):
            bench.parse_quorum(text, "", artifact(bench.QUORUM_FILES))

    def test_single_signature_tests_report_l0_only(self):
        cases = (
            (
                bench.parse_falcon,
                (
                    "rows=512 main=3046 fixed=25 aux=0 constraints=3085 degree=7 setup_ms=18.921 "
                    "prove_ms=5357.042 verify_ms=184.866 bytes=2914680"
                ),
                5.357042,
                2_914_680,
            ),
            (
                bench.parse_ml_dsa,
                (
                    "rows=1024 main=4761 fixed=272 aux=15 constraints=6814 degree=8 "
                    "setup=205.0165ms prove=25.130647541s verifier_setup=333.253917ms "
                    "verify=64.909208ms bytes=5394464"
                ),
                25.130648,
                5_394_464,
            ),
            (
                bench.parse_lean,
                (
                    "EF key0_0 L0->L1a quorum binding: prove_recursive=161.879s "
                    "bridge_verify=137.850ms l0_proof_bytes=3173576"
                ),
                161.879,
                3_173_576,
            ),
            (
                bench.parse_calendar_shrincs,
                (
                    "path=fast rows=16384 slots=548 permutations=13700 main=2590 fixed=82 "
                    "aux=0 shifted=10 constraints=4706 degree=8 setup_ms=123.456 "
                    "prove_ms=34867.123 verify_ms=24.635 bytes=2853912"
                ),
                34.867123,
                2_853_912,
            ),
            (
                bench.parse_lean_xmss,
                (
                    "rows=256 main=244 fixed=10 aux=0 next=8 constraints=261 degree=8 "
                    "setup_ms=12.345 prove_ms=219.543 verify_ms=3.478 "
                    "bytes=480832 johnson_bits=143.51"
                ),
                0.219543,
                480_832,
            ),
        )
        for parse, line, seconds, size in cases:
            with self.subTest(line=line[:20]):
                for streams in ((line, ""), ("", line)):
                    report = parse(*streams, None)
                    self.assertEqual((report.l0_s, report.l0_proof_bytes), (seconds, size))
                    self.assertIsNone(report.l1_s)
                    self.assertIsNone(report.l2_s)
                    self.assertIsNone(report.proof_bytes)
                # A filter that matches no test still exits with status zero.
                with self.assertRaisesRegex(bench.BenchError, "found 0"):
                    parse("running 0 tests", "", None)

    def test_calendar_shrincs_and_lean_xmss_reject_malformed_lines(self):
        good_cal = (
            "path=fast rows=16384 slots=548 permutations=13700 main=2590 fixed=82 "
            "aux=0 shifted=10 constraints=4706 degree=8 setup_ms=123.456 "
            "prove_ms=34867.123 verify_ms=24.635 bytes=2853912"
        )
        good_xmss = (
            "rows=256 main=244 fixed=10 aux=0 next=8 constraints=261 degree=8 "
            "setup_ms=12.345 prove_ms=219.543 verify_ms=3.478 "
            "bytes=480832 johnson_bits=143.51"
        )
        falcon_line = (
            "rows=512 main=3046 fixed=25 aux=0 constraints=3085 degree=7 "
            "setup_ms=18.921 prove_ms=5357.042 verify_ms=184.866 bytes=2914680"
        )
        bad_cal = (
            good_cal.replace("path=fast", "path=fallback"),
            good_cal.replace("bytes=2853912", "bytes=0"),
            good_cal + "extra",
            good_cal + " extra=1",
            "x" + good_cal,
            good_cal.replace(" rows=", "  rows="),
            good_cal.replace("rows=16384", "rows=016384"),
            good_cal.replace("aux=0", "aux=1"),
            good_cal.replace("setup_ms=123.456", "setup_ms=NaN"),
            good_cal.replace("setup_ms=123.456", "setup_ms=123"),
            good_cal.replace("prove_ms=34867.123", "prove_ms=34867.12"),
            good_cal.replace("verify_ms=24.635", "verify_ms=-1.0"),
            good_cal.replace("verify_ms=24.635", "verify_ms=24.6350"),
            good_cal.replace("prove_ms=34867.123", "prove_s=34.867"),
            good_cal.replace("shifted=10 ", ""),
            falcon_line,
            good_xmss,
            good_cal + "\n" + good_cal,
        )
        for text in bad_cal:
            with self.subTest(parser="calendar-shrincs", text=text[:48]), self.assertRaises(
                bench.BenchError
            ):
                bench.parse_calendar_shrincs(text, "", None)

        bad_xmss = (
            good_xmss.replace("bytes=480832", "bytes=0"),
            good_xmss.replace("johnson_bits=143.51", "johnson_bits=NaN"),
            good_xmss.replace("johnson_bits=143.51", "johnson_bits=143.510"),
            good_xmss + "extra",
            good_xmss + " extra=1",
            "x" + good_xmss,
            good_xmss.replace(" main=", "\tmain="),
            good_xmss.replace("rows=256", "rows=２56"),
            good_xmss.replace("aux=0", "aux=1"),
            good_xmss.replace("setup_ms=12.345", "setup_ms=inf"),
            good_xmss.replace("setup_ms=12.345", "setup_ms=12.34"),
            good_xmss.replace("prove_ms=219.543", "prove_ms=-5.0"),
            good_xmss.replace("prove_ms=219.543", "prove_ms=219"),
            good_xmss.replace("prove_ms=219.543", "prove_s=0.219"),
            good_xmss.replace("verify_ms=3.478", "verify_ms=3.4780"),
            good_xmss.replace("next=8 ", ""),
            falcon_line,
            good_cal,
            good_xmss + "\n" + good_xmss,
        )
        for text in bad_xmss:
            with self.subTest(parser="lean-xmss-poseidon2", text=text[:48]), self.assertRaises(
                bench.BenchError
            ):
                bench.parse_lean_xmss(text, "", None)

        # Libtest can print a prefix before the measurement and other lines after it.
        report_cal = bench.parse_calendar_shrincs(
            f"test tests::measured_fast_proof ... {good_cal}\nok\n", "", None
        )
        self.assertEqual((report_cal.slot_count, report_cal.l0_proof_bytes), (1, 2_853_912))
        report_xmss = bench.parse_lean_xmss(f"  {good_xmss}\r\ntest ok\r\n", "", None)
        self.assertEqual((report_xmss.slot_count, report_xmss.l0_proof_bytes), (1, 480_832))


class ReceiptTests(unittest.TestCase):
    def reject(self, receipt, pattern):
        with self.assertRaisesRegex(bench.BenchError, pattern):
            bench.validate_receipt(receipt)

    def edit(self, name, **changes):
        receipt = make_receipt()
        receipt["schemes"][name].update(changes)
        return receipt

    def test_valid_receipt_survives_json(self):
        receipt = make_receipt()
        bench.validate_receipt(receipt)
        bench.validate_receipt(bench.strict_json(json.dumps(receipt)))
        self.assertEqual(list(receipt["schemes"]), CANONICAL)
        entry = receipt["schemes"]["calendar-shrincs"]
        self.assertEqual(entry["status"], "MEASURED")
        self.assertEqual(entry["peak_rss_mb"], 1003.0)
        self.assertEqual(entry["proof_bytes"], 103_003)

    def test_missing_rss(self):
        receipt = make_receipt()
        del receipt["schemes"]["calendar-shrincs"]["peak_rss_mb"]
        self.reject(receipt, "missing field peak_rss_mb")
        self.reject(self.edit("calendar-shrincs", peak_rss_mb=None), "peak_rss_mb")
        receipt = make_receipt()
        receipt["schemes"]["calendar-shrincs"]["samples"][0]["peak_rss_mb"] = None
        self.reject(receipt, "peak_rss_mb must be a positive number")

    def test_negative_duration(self):
        for key in bench.TIMINGS:
            with self.subTest(key=key):
                receipt = make_receipt()
                receipt["schemes"]["calendar-shrincs"]["samples"][0][key] = -1.0
                self.reject(receipt, f"{key} must be a nonnegative number")

    def test_unknown_and_absent_schemes(self):
        receipt = make_receipt()
        receipt["schemes"]["rsa-2048"] = copy.deepcopy(receipt["schemes"]["falcon-512"])
        self.reject(receipt, "unknown scheme rsa-2048")
        receipt = make_receipt()
        del receipt["schemes"]["falcon-512"]
        self.reject(receipt, "missing falcon-512")

    def test_canonical_experimental_flags(self):
        self.assertIs(bench.SCHEMES["slh-dsa-sha2-128s"].experimental, False)
        self.assertIs(bench.SCHEMES["leansphincs-160"].experimental, False)
        self.assertIs(bench.SCHEMES["falcon-512"].experimental, False)
        self.assertIs(bench.SCHEMES["ml-dsa-65"].experimental, False)
        self.assertIs(bench.SCHEMES["calendar-shrincs"].experimental, True)
        self.assertIs(bench.SCHEMES["lean-xmss-poseidon2"].experimental, False)
        receipt = make_receipt()
        del receipt["schemes"]["calendar-shrincs"]["experimental"]
        self.reject(receipt, "missing field experimental")
        for value in (False, None, 1):
            with self.subTest(value=value):
                self.reject(
                    self.edit("calendar-shrincs", experimental=value), "experimental must be true"
                )
        for name in ("leansphincs-160", "lean-xmss-poseidon2"):
            with self.subTest(scheme=name):
                self.reject(
                    self.edit(name, experimental=True), "experimental must be false"
                )

    def test_lean_xmss_requires_stateful_flag(self):
        receipt = make_receipt()
        del receipt["schemes"]["lean-xmss-poseidon2"]["stateful"]
        self.reject(receipt, "missing field stateful")
        self.reject(self.edit("lean-xmss-poseidon2", stateful=False), "stateful must be true")

    def test_repeated_keys_in_a_receipt(self):
        repeated = [digest(0), digest(1), digest(2), digest(0)]
        self.reject(self.edit("calendar-shrincs", pubkey_digests=repeated), "duplicate")
        self.reject(self.edit("calendar-shrincs", distinct_keys_count=1), "does not equal")
        self.reject(
            self.edit("calendar-shrincs", distinct_key_evidence="prover-check"),
            "inconsistent distinct_key_evidence",
        )

    def test_multi_slot_override_must_list_its_key_digests(self):
        # make_entry records an override command over four slots.
        counted = self.edit(
            "calendar-shrincs", distinct_key_evidence="prover-check", pubkey_digests=None
        )
        self.assertEqual(counted["schemes"]["calendar-shrincs"]["command_source"], "override")
        self.reject(counted, "a multi-slot override must list pubkey_digests")
        # A single-slot override may still report a count alone.
        name = "calendar-shrincs"
        single = make_entry(
            name, slot_count=1, distinct_keys_count=1, evidence="prover-check", pubkey_digests=None
        )
        bench.validate_receipt(make_receipt(**{name: single}))
        with patch.dict(single, distinct_key_evidence="single-slot"):
            self.reject(make_receipt(**{name: single}), "an override must report its key count")

    def test_recorded_command_cannot_carry_a_repeat_flag(self):
        for command in (
            ["prover", "--repeat"],
            ["prover", "--repeat=4"],
            ["prover", "--repeat", "4"],
            ["prover", "--repeat-witness"],
            ["prover", "--repeat_witness", "16"],
            ["sh", "-c", "prover --slots 4 --repeat-witness"],
            ["sh", "-c", 'prover "--repeat"'],
            ["sh", "-c", "prover --repeat|tee out"],
            ["sh", "-c", "prover --repeat;true"],
            ["sh", "-c", "(prover --repeat)"],
        ):
            with self.subTest(command=command):
                self.reject(self.edit("calendar-shrincs", command=command), "--repeat flag")
        # The same flag in a builtin command is refused before the registry comparison.
        builtin = self.edit(
            "calendar-shrincs", command=["prover", "--repeat"], command_source="builtin"
        )
        self.reject(builtin, "--repeat flag")
        for command in (["prover", "--repeatable"], ["prover", "--no-repeat"], ["prover", "repeat"]):
            with self.subTest(command=command):
                bench.validate_receipt(self.edit("calendar-shrincs", command=command))

    def test_summary_must_match_samples(self):
        receipt = make_receipt()
        receipt["schemes"]["calendar-shrincs"]["l0_s"]["median"] = 0.5
        self.reject(receipt, "l0_s does not match")
        self.reject(self.edit("calendar-shrincs", proof_bytes=1), "proof_bytes does not match")
        self.reject(self.edit("calendar-shrincs", status="PARTIAL"), "status does not match")

    def test_receipt_accepts_legacy_rounded_medians(self):
        name = "calendar-shrincs"
        samples = [make_sample(1, l1_s=0.0), make_sample(2, l1_s=0.000001)]
        entry = make_entry(name, samples=samples)
        receipt = make_receipt(**{name: entry})
        self.assertEqual(entry["l1_s"]["median"], 0.0000005)
        entry["l1_s"]["median"] = 0.0
        bench.validate_receipt(receipt)
        entry["l1_s"]["median"] = 0.0000004
        self.reject(receipt, "l1_s does not match the samples")

    def test_summaries_reject_boolean_numbers_and_fractional_run_counts(self):
        name = "calendar-shrincs"
        entry = make_entry(name, samples=[make_sample(l1_s=1.0, proof_bytes=1)])
        receipt = make_receipt(**{name: entry})
        for key, value in (("median", True), ("runs", True), ("runs", 1.0)):
            with self.subTest(key=key, value=value), patch.dict(entry["l1_s"], {key: value}):
                self.reject(receipt, rf"l1_s\.{key} must be")
        with patch.dict(entry, proof_bytes=True):
            self.reject(receipt, "invalid proof_bytes summary")

    def test_evidence_locations_must_be_canonical_and_unique_across_schemes(self):
        receipt = make_receipt()
        first = receipt["schemes"]["calendar-shrincs"]["samples"][0]
        second = receipt["schemes"]["lean-xmss-poseidon2"]["samples"][0]
        for path, error in (
            (first["evidence_dir"], "runs share an evidence_dir"),
            ("./" + first["evidence_dir"], "beside the receipt"),
            (".", "beside the receipt"),
            ("\0", "beside the receipt"),
        ):
            with self.subTest(path=path), patch.dict(second, evidence_dir=path):
                self.reject(receipt, error)

    def test_accounting_boundaries(self):
        for changes, pattern in (
            ({"total_s": 5.0}, "exceed the wall clock"),
            ({"peak_rss_mb": 17_200.0}, "exceeds physical memory"),
            ({"exit_code": 1}, "nonzero exit"),
            ({"evidence_dir": "../elsewhere"}, "beside the receipt"),
        ):
            with self.subTest(changes=changes):
                receipt = make_receipt()
                receipt["schemes"]["calendar-shrincs"]["samples"][0].update(changes)
                self.reject(receipt, pattern)

    def test_partial_results_list_what_is_missing(self):
        sample = make_sample(l1_s=None, l2_s=None, proof_bytes=None, artifact=None)
        report = bench.Report(1, 1, "single-slot", l0_s=11.0, l0_proof_bytes=500_000)
        command = list(bench.SCHEMES["falcon-512"].command)
        entry = bench.build_entry("falcon-512", command, "builtin", [report], [sample])
        self.assertEqual(entry["status"], "PARTIAL")
        self.assertEqual(
            entry["missing"], ["l1_s", "l2_s", "proof_bytes", "soundness_bits", "artifact"]
        )
        receipt = make_receipt(**{"falcon-512": entry})
        bench.validate_receipt(receipt)
        with patch.dict(entry, distinct_key_evidence="prover-check"):
            self.reject(receipt, "distinct_key_evidence differs from the registry")
        entry["status"] = "MEASURED"
        self.reject(receipt, "status does not match")

    def test_unmeasured_scheme_cannot_carry_numbers(self):
        self.reject(self.edit("falcon-512", l0_s=1.0), "must be null when unmeasured")
        self.reject(self.edit("falcon-512", reason=None), "needs a reason")

    def test_artifact_digest_binds_the_files(self):
        receipt = make_receipt()
        item = receipt["schemes"]["calendar-shrincs"]["samples"][0]["artifact"]
        item["files"][0]["sha256"] = digest("other")
        self.reject(receipt, "SHA-256 does not match files")

    def test_strict_json(self):
        for text in (
            '{"outer": {"a": 1, "\\u0061": 2}}', '{"a": NaN}', '{"a": Infinity}',
            '{"a": -Infinity}', '{"a": 1e9999}', '{"a": -1e9999}', '"\\ud800"',
            '"' + b"\x80".decode("utf-8", errors="surrogateescape") + '"', "{", "[" * 100_000,
        ):
            with self.subTest(text=text[:16]), self.assertRaises(bench.BenchError):
                bench.strict_json(text)
        self.assertEqual(bench.strict_json('"\\ud83d\\ude00"'), "😀")


class CommandTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.out = self.root / "receipt.json"
        self.prover = self.root / "prover.py"
        self.prover.write_text(FAKE_PROVER, encoding="utf-8")
        self.timer = self.root / "timer.py"
        self.timer.write_text(FAKE_TIME, encoding="utf-8")
        self.host = dict(HOST)
        for target, name, value in (
            (bench, "LOCK_PATH", self.root / "lock"),
            (bench, "time_command", self.time_command),
            (bench, "detect_host", lambda system: dict(self.host, os=system)),
            (bench, "git_state", lambda: GIT),
        ):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.use_system("Darwin")

    def use_system(self, system):
        patcher = patch.object(bench.platform, "system", return_value=system)
        patcher.start()
        self.addCleanup(patcher.stop)

    def time_command(self, system):
        report = self.root / f"{system}.txt"
        report.write_text({"Darwin": DARWIN_TIME, "Linux": LINUX_TIME}[system], encoding="utf-8")
        return [sys.executable, "-B", str(self.timer), str(report)]

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = bench.main([str(arg) for arg in args])
        return code, out.getvalue(), err.getvalue()

    def run_mock(self, mode="ok", scheme="calendar-shrincs", runs=1, extra=()):
        command = (sys.executable, "-B", self.prover, mode)
        options = ("--run", "--scheme", scheme, "--runs", runs, "--out", self.out, *extra)
        return self.invoke(*options, "--", *command)

    def load(self):
        return json.loads(self.out.read_text(encoding="utf-8"))

    def test_plan_covers_every_scheme_without_running_anything(self):
        with patch.object(bench.subprocess, "run", side_effect=AssertionError("spawned")):
            code, text, _ = self.invoke("--plan")
        self.assertEqual(code, 0)
        self.assertEqual(list(bench.SCHEMES), CANONICAL)
        for name in CANONICAL:
            self.assertIn(f"--scheme {name} ", text)
        self.assertIn("--capacity 16 --distinct-keys 16 --json", text)
        self.assertIn("tests::measured_round3_proof", text)
        self.assertIn("calendar-shrincs-air", text)
        self.assertIn("tests::measured_fast_proof", text)
        self.assertIn("lean-xmss-air", text)
        self.assertIn("tests::measured_proof", text)
        self.assertEqual(text.count("# NOT RUNNABLE"), 0)
        for line in text.splitlines():
            self.assertTrue(not line or line.startswith(("# ", "cargo ", "python3 ")), line)

    def test_all_six_schemes_are_wired_with_zero_blockers(self):
        self.assertEqual(len(bench.SCHEMES), 6)
        for name, scheme in bench.SCHEMES.items():
            with self.subTest(scheme=name):
                self.assertEqual(scheme.blocker, "")
                self.assertTrue(scheme.command)
                self.assertIsNotNone(scheme.parser)
        bench.check_specs()

    def test_dry_run_checks_commands_and_emits_a_valid_skeleton(self):
        code, text, err = self.invoke("--dry-run")
        self.assertEqual(code, 0, err)
        receipt = json.loads(text)
        bench.validate_receipt(receipt)
        self.assertEqual(receipt["schema_version"], "pq-stark-prover.offchain-bench.v1")
        self.assertEqual(list(receipt["schemes"]), CANONICAL)
        for entry in receipt["schemes"].values():
            self.assertEqual(entry["status"], "UNMEASURED")
            self.assertIsNone(entry["l0_s"])

    def test_dry_run_detects_a_stale_command(self):
        stale = bench.Scheme("x", False, False, anchors=(("README.md", "no such text here"),))
        with patch.dict(bench.SCHEMES, {"falcon-512": stale}):
            code, _, err = self.invoke("--dry-run")
        self.assertEqual(code, 1)
        self.assertIn("README.md lacks", err)

    def test_run_records_timings_rss_and_proof_digest_on_both_systems(self):
        for system in ("Darwin", "Linux"):
            with self.subTest(system=system):
                self.use_system(system)
                self.out = self.root / f"{system}.json"
                code, text, err = self.run_mock(runs=3)
                self.assertEqual(code, 0, err)
                self.assertIn("MEASURED", text)
                receipt = self.load()
                self.assertEqual(receipt["git_sha"], GIT[0])
                self.assertEqual(receipt["host"]["os"], system)
                entry = receipt["schemes"]["calendar-shrincs"]
                self.assertEqual(entry["peak_rss_mb"], PEAK_MB)
                self.assertEqual(entry["l0_s"]["runs"], 3)
                self.assertEqual(entry["l1_s"]["median"], 0.002)
                self.assertGreater(entry["total_s"]["min"], 0)
                self.assertIs(entry["experimental"], True)
                sample = entry["samples"][0]
                proof = hashlib.sha256(b"proof bytes").hexdigest()
                self.assertEqual(sample["artifact"]["files"][0]["sha256"], proof)
                listing = hashlib.sha256(f"{proof}  proof.bin\n".encode()).hexdigest()
                self.assertEqual(sample["artifact"]["sha256"], listing)
                stdout = self.root / sample["evidence_dir"] / "stdout.txt"
                self.assertIn("OFFCHAIN_BENCH", stdout.read_text(encoding="utf-8"))
                code, text, err = self.invoke("--validate", self.out)
                self.assertEqual(code, 0, err)
                self.assertIn("3 run(s) rehashed", text)

    def test_bad_runs_fail_without_a_receipt(self):
        for mode, message in (
            ("repeat", "duplicate public-key digest"),
            ("undercount", "does not equal slot_count"),
            ("count-only", "must list pubkey_digests when slot_count is above 1"),
            ("fail", "status 7"),
            ("silent", "found 0"),
            ("compile", "cargo compiled code"),
        ):
            with self.subTest(mode=mode):
                code, _, err = self.run_mock(mode)
                self.assertEqual(code, 1)
                self.assertIn(message, err)
                self.assertFalse(self.out.exists())

    def test_override_with_a_repeat_flag_is_refused_before_it_runs(self):
        for flag in (("--repeat",), ("--repeat=4",), ("--repeat-witness",), ("--repeat_witness", "4")):
            with self.subTest(flag=flag):
                with patch.object(bench.subprocess, "run", side_effect=AssertionError("spawned")):
                    code, _, err = self.invoke(
                        "--run", "--scheme", "calendar-shrincs", "--out", self.out,
                        "--", sys.executable, "-B", self.prover, "ok", *flag,
                    )
                self.assertEqual(code, 1)
                self.assertIn("--repeat flag", err)
                self.assertFalse(self.out.exists())
                self.assertFalse(self.out.with_name(self.out.name + ".evidence").exists())
        # The same prover without the flag is measured.
        self.assertEqual(self.run_mock()[0], 0)

    def test_run_without_a_saved_proof_is_only_partial(self):
        code, text, err = self.run_mock("no-proof")
        self.assertEqual(code, 0, err)
        self.assertIn("not recorded: artifact", text)
        self.assertEqual(self.load()["schemes"]["calendar-shrincs"]["status"], "PARTIAL")

    def test_validate_detects_changed_or_absent_evidence(self):
        self.assertEqual(self.run_mock()[0], 0)
        sample = self.load()["schemes"]["calendar-shrincs"]["samples"][0]
        directory = self.root / sample["evidence_dir"]
        (directory / "artifacts" / "proof.bin").write_bytes(b"other bytes")
        code, _, err = self.invoke("--validate", self.out)
        self.assertEqual(code, 1)
        self.assertIn("proof files do not match", err)
        directory.rename(self.root / "moved")
        code, text, _ = self.invoke("--validate", self.out)
        self.assertEqual(code, 0)
        self.assertIn("1 without local evidence", text)

    def test_validate_binds_key_claims_and_metrics_to_the_saved_logs(self):
        self.assertEqual(self.run_mock()[0], 0)
        original = self.load()
        for field in ("keys", "rss", "artifact size"):
            with self.subTest(field=field):
                receipt = copy.deepcopy(original)
                entry = receipt["schemes"]["calendar-shrincs"]
                sample = entry["samples"][0]
                if field == "keys":
                    # Four other distinct digests: valid on their own, but not the
                    # ones the saved prover output lists.
                    entry["pubkey_digests"] = [digest(i) for i in range(4)]
                    message = "pubkey_digests differs from the prover output"
                elif field == "rss":
                    entry["peak_rss_mb"] = sample["peak_rss_mb"] = 1.0
                    message = "peak_rss_mb differs from the time report"
                else:
                    sample["artifact"]["files"][0]["bytes"] += 1
                    message = "proof files do not match the receipt"
                bench.write_receipt(self.out, receipt)
                code, _, err = self.invoke("--validate", self.out)
                self.assertEqual(code, 1)
                self.assertIn(message, err)

    def test_validate_rejects_symlinked_evidence(self):
        self.assertEqual(self.run_mock()[0], 0)
        sample = self.load()["schemes"]["calendar-shrincs"]["samples"][0]
        directory = self.root / sample["evidence_dir"]
        for path, error in (
            (directory / "stdout.txt", "invalid stdout.txt"),
            (directory / "artifacts", "symlink in artifacts"),
            (directory.parent, "symlink in evidence_dir"),
        ):
            with self.subTest(path=path):
                moved = self.root / "moved"
                path.rename(moved)
                path.symlink_to(moved)
                try:
                    code, _, err = self.invoke("--validate", self.out)
                    self.assertEqual(code, 1)
                    self.assertIn(error, err)
                finally:
                    path.unlink()
                    moved.rename(path)

    def test_runs_accumulate_and_need_replace_to_overwrite(self):
        self.assertEqual(self.run_mock()[0], 0)
        self.assertEqual(self.run_mock(scheme="lean-xmss-poseidon2")[0], 0)
        first = self.load()
        for name in ("calendar-shrincs", "lean-xmss-poseidon2"):
            self.assertEqual(first["schemes"][name]["status"], "MEASURED")
        code, _, err = self.run_mock()
        self.assertEqual(code, 1)
        self.assertIn("--replace", err)
        self.assertEqual(self.load(), first)
        self.assertEqual(self.run_mock(runs=2, extra=("--replace",))[0], 0)
        self.assertEqual(len(self.load()["schemes"]["calendar-shrincs"]["samples"]), 2)

    def test_receipt_from_another_host_is_not_extended(self):
        self.assertEqual(self.run_mock()[0], 0)
        original = self.out.read_bytes()
        for field, value in (
            ("cpu_model", "Another CPU"), ("os_release", "2.0"), ("ram_gib", 32.0),
            ("logical_cores", 16), ("arch", "x86_64"),
        ):
            with self.subTest(field=field), patch.dict(self.host, {field: value}):
                code, _, err = self.run_mock(scheme="lean-xmss-poseidon2", extra=("--replace",))
                self.assertEqual(code, 1)
                self.assertIn("another host or commit", err)
                self.assertEqual(self.out.read_bytes(), original)

    def test_receipt_from_another_commit_is_not_extended(self):
        self.assertEqual(self.run_mock()[0], 0)
        with patch.object(bench, "git_state", return_value=("c" * 40, *GIT[1:])):
            code, _, err = self.run_mock(scheme="lean-xmss-poseidon2")
        self.assertEqual(code, 1)
        self.assertIn("another host or commit", err)

    def test_changes_to_an_already_dirty_worktree_abort_the_run(self):
        before = (GIT[0], True, GIT[2])
        after = (GIT[0], True, "c" * 64)
        with patch.object(bench, "git_state", side_effect=[before, after]):
            code, _, err = self.run_mock()
        self.assertEqual(code, 1)
        self.assertIn("tracked files changed", err)
        self.assertFalse(self.out.exists())

    def test_scheme_with_a_blocker_is_refused(self):
        blocked = bench.Scheme(
            standard="blocked",
            stateful=True,
            experimental=False,
            blocker="no prover wired",
        )
        with patch.dict(bench.SCHEMES, {"calendar-shrincs": blocked}):
            code, _, err = self.invoke("--run", "--scheme", "calendar-shrincs", "--out", self.out)
        self.assertEqual(code, 1)
        self.assertIn("cannot be measured", err)
        self.assertFalse(self.out.exists())

    def test_second_benchmark_cannot_start(self):
        with bench.exclusive_lock():
            for mode in ("run", "dry-run"):
                with self.subTest(mode=mode):
                    code, _, err = (
                        self.run_mock() if mode == "run" else self.invoke("--dry-run", "--out", self.out)
                    )
                    self.assertEqual(code, 1)
                    self.assertIn("another off-chain benchmark is running", err)
        self.assertEqual(self.run_mock()[0], 0)

    def test_lock_rejects_symlinks_and_nonprivate_files(self):
        target = self.root / "other"
        target.write_text("untouched", encoding="utf-8")
        bench.LOCK_PATH.symlink_to(target)
        with self.assertRaises(OSError), bench.exclusive_lock():
            self.fail("acquired a symlinked lock")
        bench.LOCK_PATH.unlink()
        os.link(target, bench.LOCK_PATH)
        target.chmod(0o600)
        with self.assertRaisesRegex(bench.BenchError, "private regular file"), bench.exclusive_lock():
            self.fail("acquired a hard-linked lock")
        bench.LOCK_PATH.unlink()
        bench.LOCK_PATH.touch()
        bench.LOCK_PATH.chmod(0o644)
        with self.assertRaisesRegex(bench.BenchError, "private regular file"), bench.exclusive_lock():
            self.fail("acquired a nonprivate lock")
        self.assertEqual(target.read_text(encoding="utf-8"), "untouched")

    def test_default_lock_path_is_per_user_and_independent_of_tmpdir(self):
        script = "import bench_offchain_distinct_keys as bench; print(bench.LOCK_PATH)"
        expected = f"/tmp/pq-stark-prover-offchain-bench-{os.getuid()}.lock"
        for directory in (self.root, bench.ROOT):
            with self.subTest(tmpdir=directory):
                result = subprocess.run(
                    [sys.executable, "-B", "-c", script], cwd=bench.ROOT / "scripts",
                    env={**os.environ, "TMPDIR": str(directory)},
                    capture_output=True, text=True, check=True,
                )
                self.assertEqual(result.stdout.strip(), expected)

    def test_recorded_command_hides_local_directories(self):
        home = str(Path.home())
        recorded = bench.portable_argv([f"{bench.ROOT}/prover", f"{home}/prover", "--flag"])
        self.assertEqual(recorded[0], "{repo}/prover")
        self.assertEqual(recorded[2], "--flag")
        if len(home) > 1:
            self.assertEqual(recorded[1], "~/prover")

    def test_usage_errors(self):
        for args in (
            (),
            ("--plan", "--dry-run"),
            ("--run", "--scheme", "falcon-512"),
            ("--run", "--scheme", "rsa-2048", "--out", self.out),
            ("--run", "--scheme", "falcon-512", "--runs", "0", "--out", self.out),
            ("--run", "--scheme", "falcon-512", "--out", self.out, "--"),
            ("--plan", "--", "prover"),
        ):
            with self.subTest(args=args), self.assertRaises(SystemExit) as caught:
                self.invoke(*args)
            self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
