"""Check the v1.0.0 campaign probes without building or running any prover.

The fake tools below exist only inside temporary directories. They exercise the
launcher's parsing and refusals and are never a source of published figures.
"""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bench_full_6schemes_capacity as capacity
import run_v1_full_benchmark_suite as suite
import v1_schema_adapter as adapter

ROOT = Path(__file__).resolve().parents[2]
PROBES = ROOT / "quorum/benchmarks/v1"
BENCH = PROBES / "bench"
SOLIDITY = ("V1Benchmark.sol", "DirectGas.t.sol", "StarkGas.t.sol")


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    # dataclass looks its module up here while the class is being built.
    sys.modules[name] = module
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


bench = load("v1_bench_launcher", BENCH)
harness = load("v1_offchain_harness", ROOT / "scripts/bench_offchain_distinct_keys.py")


class TemporaryRepository(unittest.TestCase):
    """A repository root holding a copy of the launcher and fake tools."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.launcher = self.write("quorum/benchmarks/v1/bench", BENCH.read_text(encoding="utf-8"), 0o755)

    def write(self, name, text, mode=0o644):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        target.chmod(mode)
        return target

    def launch(self, *args, env=None):
        return subprocess.run(
            [sys.executable, "-B", str(self.launcher), *args], cwd=self.root,
            env={"PATH": str(self.bin), **(env or {})}, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, encoding="utf-8", check=False,
        )

    def assert_refused(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn("OFFCHAIN_BENCH ", result.stdout)
        self.assertNotIn('"rows"', result.stdout)


class ArgumentTests(TemporaryRepository):
    def test_documented_forms(self):
        self.assertEqual(bench.parse_args(["direct"]), ("direct",))
        self.assertEqual(bench.parse_args(["stage"]), ("stage",))
        for scheme in suite.SCHEMES:
            for n in suite.SWEEP:
                argv = ["prove", "--scheme", scheme, "--n", str(n)]
                self.assertEqual(bench.parse_args(argv), ("prove", scheme, n))

    def test_bad_arguments_are_refused(self):
        slh = "slh-dsa-sha2-128s"
        cases = (
            [], ["prove"], ["direct", "extra"], ["build"],
            ["direct", "--repeat"], ["direct", "--synthetic"],
            ["prove", "--scheme", slh, "--n", "16", "--repeat"],
            ["prove", "--scheme", slh, "--n", "16", "--repeat=16"],
            ["prove", "--scheme", slh, "--n", "16", "--synthetic"],
            ["prove", "--scheme", "rsa", "--n", "1"],
            ["prove", "--scheme", slh, "--n", "3"],
            ["prove", "--scheme", slh, "--n", "01"],
            ["prove", "--n", "1", "--scheme", slh],
            ["prove", "--sch", slh, "--n", "1"],
            ["prove", "--scheme", "../" + slh, "--n", "1"],
            ["prove", "--scheme", "..", "--n", "1"],
            ["prove", "--scheme", ".env", "--n", "1"],
            ["prove", "--scheme", slh, "--n", "/tmp/1"],
        )
        for argv in cases:
            with self.subTest(argv=argv):
                result = self.launch(*argv)
                self.assert_refused(result, "error:")

    def test_launcher_symlink_is_refused(self):
        link = self.root / "quorum/benchmarks/v1/alias"
        link.symlink_to(self.launcher)
        self.launcher = link
        self.assert_refused(self.launch("direct"), "symlink")

    def test_launcher_through_symlinked_directory_is_refused(self):
        link = self.root / "alias"
        link.symlink_to(self.launcher.parent, target_is_directory=True)
        self.launcher = link / "bench"
        self.assert_refused(self.launch("direct"), "symlink")


class DispatchTests(unittest.TestCase):
    def test_schemes_and_counts_match_the_campaign(self):
        self.assertEqual(bench.SCHEMES, suite.SCHEMES)
        self.assertEqual(bench.SWEEP, suite.SWEEP)
        self.assertEqual(bench.DIRECT_COUNTS, suite.DIRECT)

    def test_only_real_provers_are_dispatched(self):
        real = {("slh-dsa-sha2-128s", n): c for n, c in ((1, 16), (2, 16), (16, 16), (64, 64), (128, 128))}
        for scheme in suite.SCHEMES:
            for n in suite.SWEEP:
                with self.subTest(scheme=scheme, n=n):
                    if (scheme, n) in real:
                        self.assertEqual(bench.prover_capacity(scheme, n), real[scheme, n])
                    else:
                        with self.assertRaisesRegex(bench.ProbeError, "no distinct-key prover"):
                            bench.prover_capacity(scheme, n)

    def test_cited_soundness_matches_the_repository_table(self):
        profile = (ROOT / "quorum/PROFILE.md").read_text(encoding="utf-8")
        for size, bits in bench.JOHNSON_BITS.items():
            self.assertRegex(profile, rf"(?m)^\| {size} \|.*\| {bits:.6f} \|$")

    def test_prover_label_is_not_an_on_chain_label(self):
        self.assertNotIn(bench.PROVER_VERIFIER, capacity.VERIFIERS)

    def test_parsed_formats_still_exist_in_the_examples(self):
        formats = {
            "crates/falcon-512/examples/benchmark.rs": "{} KAT(s), ns/verify median {} min",
            "crates/calendar-shrincs-bench/examples/benchmark.rs":
                "{label}: median {median_us:.3} us ({} ns)",
            "crates/lean-xmss-poseidon/examples/bench.rs":
                "single runs: keygen {keygen:?}, sign {sign:?}",
            "quorum/crates/quorum-prover/src/bench.rs": '"--distinct-keys"',
        }
        for name, text in formats.items():
            with self.subTest(source=name):
                self.assertIn(text, (ROOT / name).read_text(encoding="utf-8"))


FAKE_PROVER = """\
import json
import sys
from pathlib import Path

args = sys.argv
n = int(args[args.index("--distinct-keys") + 1])
size = int(args[args.index("--capacity") + 1])
out = Path(args[args.index("--checkpoint-dir") + 1])
for slot in range(n):
    (out / f"l0-{slot}.bin").write_bytes(b"x" * (10 + slot))
(out / "l2-proof.bin").write_bytes(b"y" * 99)
report = {
    "capacity": size, "approvals": n, "distinct_keys": n, "l0_real_proved": n, "skip_l2": False,
    "l0_real_prove_ms": 1.0, "l1a_prove_total_ms": 2.0, "l1b_prove_ms": 3.0,
    "l2_wrap_prove_ms": 4.0, "verify_ms": 0.5, "wire_bytes": 99,
    "pubkey_digests": ["0x" + format(slot + 1, "064x") for slot in range(n)],
}
if Path("override.json").exists():
    report.update(json.loads(Path("override.json").read_text()))
print(json.dumps(report))
"""


class ProveTests(TemporaryRepository):
    ARGS = ("prove", "--scheme", "slh-dsa-sha2-128s", "--n", "2")

    def setUp(self):
        super().setUp()
        self.artifacts = self.root / "evidence/artifacts"
        self.artifacts.mkdir(parents=True)

    def install(self):
        self.write("quorum/target/release/quorum-prover", f"#!{sys.executable}\n{FAKE_PROVER}", 0o755)

    def prove(self, directory=None):
        return self.launch(*self.ARGS, env={bench.ARTIFACT_ENV: str(directory or self.artifacts)})

    def test_protocol_and_metrics_satisfy_the_harness(self):
        self.install()
        result = self.prove()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = harness.parse_protocol(result.stdout, result.stderr, None)
        self.assertEqual((report.slot_count, report.distinct_keys_count), (2, 2))
        self.assertEqual((report.l0_s, report.l1_s, report.l2_s), (0.001, 0.005, 0.004))
        self.assertEqual((report.proof_bytes, report.l0_proof_bytes), (99, 11))
        self.assertEqual(report.soundness_bits, 101.578338)
        self.assertEqual(len(set(report.pubkey_digests)), 2)
        names = [item["name"] for item in harness.hash_artifacts(self.artifacts)["files"]]
        self.assertIn("metrics.json", names)
        metrics = json.loads((self.artifacts / "metrics.json").read_text(encoding="utf-8"))
        self.assertEqual(
            set(metrics),
            {"cpu_s", "verify_ms", "johnson_bits", "conjectured_bits", "verifier", "model_id",
             "signature_verification"},
        )
        self.assertGreater(metrics["cpu_s"], 0)
        self.assertEqual(metrics["verify_ms"], 0.5)
        self.assertIsNone(metrics["conjectured_bits"])
        self.assertEqual(metrics["verifier"], bench.PROVER_VERIFIER)

        scheme = "slh-dsa-sha2-128s"
        host = {
            "cpu_model": "fixture CPU", "logical_cores": 1, "os": "Linux",
            "os_release": "fixture", "arch": "x86_64", "ram_gib": 1.0,
        }
        receipt = harness.new_receipt(host, ("1" * 40, False))
        sample = {
            "exit_code": 0, "evidence_dir": "sample/artifacts",
            "total_s": 0.02, "l0_s": report.l0_s, "l1_s": report.l1_s, "l2_s": report.l2_s,
            "proof_bytes": report.proof_bytes, "l0_proof_bytes": report.l0_proof_bytes,
            "peak_rss_mb": 10.0, "load_avg_1m": 0.0, "stdout_sha256": "1" * 64,
            "stderr_sha256": "2" * 64, "artifact": harness.hash_artifacts(self.artifacts),
        }
        receipt["schemes"][scheme] = harness.build_entry(
            scheme, ["./quorum/benchmarks/v1/bench", *self.ARGS], "override", [report], [sample]
        )
        mapped, _ = adapter.convert_offchain(receipt, executive=True)
        self.assertEqual(mapped[scheme]["C2"]["soundness_bits"], report.soundness_bits)

    def test_missing_binary_is_refused(self):
        self.assert_refused(self.prove(), "missing quorum/target/release/quorum-prover")

    def test_unsupported_slot_is_refused_before_anything_runs(self):
        self.install()
        result = self.launch(
            "prove", "--scheme", "falcon-512", "--n", "1", env={bench.ARTIFACT_ENV: str(self.artifacts)}
        )
        self.assert_refused(result, "no distinct-key prover")
        self.assertEqual(list(self.artifacts.iterdir()), [])

    def test_artifact_directory_guards(self):
        self.install()
        self.assert_refused(self.launch(*self.ARGS), "is not set")
        self.assert_refused(self.prove("relative/dir"), "must be absolute")
        self.assert_refused(self.prove(f"{self.artifacts}/../artifacts"), "path traversal")
        dotenv = self.root / ".env.d"
        dotenv.mkdir()
        self.assert_refused(self.prove(dotenv), ".env paths")
        link = self.root / "link"
        link.symlink_to(self.artifacts, target_is_directory=True)
        self.assert_refused(self.prove(link), "symlinks are not allowed")
        self.assert_refused(self.prove(link / "."), "symlinks are not allowed")
        (self.artifacts / "l0-0.bin").write_bytes(b"resume me")
        self.assert_refused(self.prove(), "must be empty")

    def test_external_artifact_paths_check_all_components(self):
        self.install()
        with tempfile.TemporaryDirectory() as external:
            base = Path(external).resolve()
            artifacts = base / "real/artifacts"
            artifacts.mkdir(parents=True)
            link = base / "alias"
            link.symlink_to(artifacts.parent, target_is_directory=True)
            self.assert_refused(self.prove(link / artifacts.name), "symlinks are not allowed")
            self.assertEqual(list(artifacts.iterdir()), [])
            result = self.prove(artifacts)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_dotenv_component_is_rejected_before_io(self):
        self.install()
        path = self.root / ".ENV.example"
        self.assert_refused(self.prove(path), ".env paths")

    def test_symlinked_binary_is_refused(self):
        real = self.write("elsewhere/quorum-prover", "#!/bin/sh\n", 0o755)
        link = self.root / "quorum/target/release/quorum-prover"
        link.parent.mkdir(parents=True)
        link.symlink_to(real)
        self.assert_refused(self.prove(), "symlinks are not allowed")

    def test_reports_that_are_not_fresh_distinct_key_runs_are_refused(self):
        self.install()
        repeated = ["0x" + "1" * 64] * 2
        for override, message in (
            ({"l0_real_proved": 0}, "l0_real_proved"),
            ({"distinct_keys": None}, "distinct_keys"),
            ({"skip_l2": True}, "skip_l2"),
            ({"synthetic": True}, "synthetic evidence"),
            ({"repeat": True}, "repeat evidence"),
            ({"pubkey_digests": repeated}, "repeated"),
            ({"wire_bytes": 100}, "L2 proof size"),
        ):
            with self.subTest(override=override):
                shutil.rmtree(self.artifacts)
                self.artifacts.mkdir()
                self.write("override.json", json.dumps(override))
                self.assert_refused(self.prove(), message)
                self.assertFalse((self.artifacts / "metrics.json").exists())

    def test_empty_l0_proof_is_refused(self):
        body = FAKE_PROVER.replace('b"x" * (10 + slot)', 'b""')
        self.write("quorum/target/release/quorum-prover", f"#!{sys.executable}\n{body}", 0o755)
        self.assert_refused(self.prove(), "empty proof file l0-")


FAKE_OPENSSL = """\
#!/bin/sh
out= in= previous=
for arg in "$@"; do
    [ "$previous" = -out ] && out=$arg
    [ "$previous" = -in ] && in=$arg
    previous=$arg
done
case $1 in
    genpkey) printf '%s\\n' "$out" > "$out" ;;
    pkey) IFS= read -r key < "$in"; printf '%s\\n' "$key" > "$out" ;;
    pkeyutl) case " $* " in *" -sign "*) printf 'signature\\n' > "$out" ;; esac ;;
    *) exit 9 ;;
esac
"""

FAKE_EXAMPLES = {
    "falcon-512/release/examples/benchmark": (
        "1 KAT(s), ns/verify median 2000000 min 1 max 3\n"
        "16 KAT(s), ns/verify median 9000000 min 1 max 3\n"
    ),
    "calendar-shrincs-bench/release/examples/benchmark": (
        "Calendar-SHRINCS fast (0x01): median 3000.000 us (3000000 ns), range 1.000..2.000 us\n"
        "Calendar-SHRINCS fallback (0x02): median 9000.000 us (9000000 ns), range 1.000..2.000 us\n"
    ),
    "lean-xmss-poseidon/release/examples/bench": (
        "Eip8310KoalaBear H=32 param_id=0x1 (window)\n"
        "  verify median 111.000 us, range 1.000..2.000 us\n"
        "  single runs: keygen 1s, sign 9ms\n"
        "GoldilocksPoseidon2W12 H=32 param_id=0x2 (window)\n"
        "  verify median 4000.000 us, range 1.000..2.000 us\n"
        "  single runs: keygen 1s, sign 250.5\u00b5s\n"
        "GoldilocksPoseidon2W12 H=10 param_id=0x3 (full tree)\n"
        "  verify median 222.000 us, range 1.000..2.000 us\n"
        "  single runs: keygen 1s, sign 7ms\n"
    ),
}


class DirectTests(TemporaryRepository):
    def install(self, skip=None):
        self.write("bin/openssl", FAKE_OPENSSL, 0o755)
        for name, output in FAKE_EXAMPLES.items():
            if name != skip:
                self.write(
                    f"quorum/target/v1-native/{name}",
                    f"#!/bin/sh\nwhile IFS= read -r line; do printf '%s\\n' \"$line\"; done <<'END'\n{output}END\n",
                    0o755,
                )

    def test_rows_are_parsed_and_unmeasured_slots_stay_absent(self):
        self.install()
        result = self.launch("direct")
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(result.stdout)
        self.assertEqual(document["schema_version"], 1)
        rows = suite.indexed_rows(document["rows"], suite.DIRECT, "direct timing")
        _, _, offchain, _, _ = capacity.load_evidence({"offchain": document})
        self.assertEqual(set(offchain), {(scheme, "direct", n) for scheme, n in rows})
        self.assertEqual(
            set(rows),
            {("slh-dsa-sha2-128s", 1), ("slh-dsa-sha2-128s", 2), ("ml-dsa-65", 1), ("ml-dsa-65", 2),
             ("falcon-512", 1), ("calendar-shrincs", 1), ("lean-xmss-poseidon2", 1)},
        )
        for (_, n), row in rows.items():
            self.assertEqual((row["regime"], row["distinct_keys"]), ("direct", n))
        self.assertEqual(rows["falcon-512", 1]["verify_ms"], 2.0)
        self.assertNotIn("sign_ms", rows["falcon-512", 1])
        self.assertEqual(rows["calendar-shrincs", 1]["verify_ms"], 3.0)
        self.assertEqual(rows["lean-xmss-poseidon2", 1]["verify_ms"], 4.0)
        self.assertAlmostEqual(rows["lean-xmss-poseidon2", 1]["sign_ms"], 0.2505)
        self.assertIn("leansphincs-160", result.stderr)

    def test_missing_openssl_is_refused(self):
        self.assert_refused(self.launch("direct"), "openssl is not on PATH")

    def test_symlinked_openssl_is_refused(self):
        self.install()
        openssl = self.bin / "openssl"
        real = openssl.with_name("real-openssl")
        openssl.rename(real)
        openssl.symlink_to(real)
        self.assert_refused(self.launch("direct"), "symlinks are not allowed")

    def test_openssl_without_post_quantum_support_is_refused(self):
        self.write("bin/openssl", "#!/bin/sh\nexit 1\n", 0o755)
        self.assert_refused(self.launch("direct"), "OpenSSL 3.5 or newer")

    def test_missing_example_is_refused(self):
        self.install(skip="falcon-512/release/examples/benchmark")
        self.assert_refused(self.launch("direct"), "--example benchmark")


class StageTests(TemporaryRepository):
    XMSS = "quorum/examples/direct-lean-xmss/fixtures/quorum-2of3.bin"
    FALCON = "crates/falcon-512/tests/vectors/real-quorum-vectors.txt"
    CALENDAR = "quorum/target/calendar-shrincs-fixtures.json"
    STAGED = "quorum/out-osaka/v1-bench-fixtures"

    def test_missing_export_stages_nothing(self):
        self.write(self.XMSS, "xmss")
        self.write(self.FALCON, "falcon")
        self.assert_refused(self.launch("stage"), "export_solidity_fixtures")
        self.assertFalse((self.root / self.STAGED).exists())

    def test_copies_all_fixtures_and_can_run_again(self):
        self.write(self.XMSS, "xmss")
        self.write(self.FALCON, "falcon")
        self.write(self.CALENDAR, "{}")
        for _ in range(2):
            result = self.launch("stage")
            self.assertEqual(result.returncode, 0, result.stderr)
        staged = self.root / self.STAGED
        self.assertEqual(
            {path.name: path.read_text() for path in staged.iterdir()},
            {
                "lean-xmss-quorum-2of3.bin": "xmss",
                "falcon-512-real-quorum-vectors.txt": "falcon",
                "calendar-shrincs-fixtures.json": "{}",
            },
        )

    def test_symlinked_source_is_refused(self):
        self.write(self.FALCON, "falcon")
        self.write(self.CALENDAR, "{}")
        real = self.write("elsewhere", "xmss")
        link = self.root / self.XMSS
        link.parent.mkdir(parents=True)
        link.symlink_to(real)
        self.assert_refused(self.launch("stage"), "symlinks are not allowed")

    def test_symlinked_second_destination_stages_nothing(self):
        self.write(self.XMSS, "xmss")
        self.write(self.FALCON, "falcon")
        self.write(self.CALENDAR, "{}")
        original = self.write(f"{self.STAGED}/lean-xmss-quorum-2of3.bin", "original")
        real = self.write("elsewhere", "unchanged")
        original.with_name("calendar-shrincs-fixtures.json").symlink_to(real)
        self.assert_refused(self.launch("stage"), "symlinks are not allowed")
        self.assertEqual(original.read_text(), "original")
        self.assertEqual(real.read_text(), "unchanged")


class PrerequisiteTests(TemporaryRepository):
    def check(self):
        output = io.StringIO()
        with patch.dict(os.environ, {"PATH": str(self.bin)}), contextlib.redirect_stdout(output):
            code = suite.main(["--check-prereqs"], root=self.root)
        return code, json.loads(output.getvalue())

    def test_committed_probes_satisfy_check_prereqs_once_executable(self):
        for name in suite.TOOLS:
            self.write(f"bin/{name}", "#!/bin/sh\nexit 99\n", 0o755)
        for name in suite.SCRIPTS.values():
            self.write(name, "")
        self.write("quorum/foundry.toml", "")
        for name in SOLIDITY:
            self.write(f"quorum/benchmarks/v1/{name}", (PROBES / name).read_text(encoding="utf-8"))
        # /usr/bin/time belongs to the host, not to the probes.
        host = set() if os.access("/usr/bin/time", os.X_OK) else {"/usr/bin/time"}
        self.launcher.chmod(0o644)
        code, report = self.check()
        self.assertEqual(code, 1)
        self.assertEqual(set(report["missing"]) - host, {"bench executable"})
        self.launcher.chmod(0o755)
        code, report = self.check()
        self.assertEqual(set(report["missing"]) - host, set())
        self.assertEqual(code, int(bool(host)))


class SoliditySourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = {name: (PROBES / name).read_text(encoding="utf-8") for name in SOLIDITY}

    def test_compiler_and_imports(self):
        for name, source in self.sources.items():
            with self.subTest(source=name):
                self.assertIn("pragma solidity 0.8.30;", source)
                imports = re.findall(r'^import\b[^;]*?"([^"]+\.sol)"\s*;', source, re.MULTILINE)
                self.assertEqual(len(imports), len(re.findall(r"^import\b", source, re.MULTILINE)))
                for target in imports:
                    self.assertTrue((PROBES / target).is_file(), target)

    def test_synthetic_calls_require_opt_in_and_label_the_rows(self):
        direct = self.sources["DirectGas.t.sol"]
        self.assertNotIn("WeakFalcon512", direct)
        falcon = direct.split("contract DirectFalconGasProbe", 1)[1].split("\ncontract ", 1)[0]
        self.assertNotIn("_syntheticEnabled()", falcon)
        self.assertRegex(falcon, r'_measure\(Case\("falcon-512",[^;]+,\s*""\)\);')
        self.assertNotRegex(falcon, r'_measure\(\s*Case\("falcon-512",[^;]+,\s*true\s*\);')
        self.assertIn("""if (synthetic) row = string.concat(row, ',"synthetic":true');""", direct)
        merge = self.sources["StarkGas.t.sol"].split("contract StarkMergeTreeGasProbe", 1)[1]
        self.assertRegex(merge, r'function testStarkMergeTreeSynthetic\(\) public \{\s+if \(!_syntheticEnabled\(\)\) return;')
        self.assertEqual(merge.count('"synthetic":true'), 2)

    def test_merge_fixture_is_not_attributed_to_a_campaign_scheme(self):
        proof = (ROOT / "quorum/vectors/quorum/merge-compact-c16-k320.bin").read_bytes()
        self.assertGreater(int.from_bytes(proof[112:116], "big"), len(suite.SCHEMES))
        self.assertRegex(
            self.sources["StarkGas.t.sol"],
            r'if \(scheme < 1 \|\| scheme > 6\) \{[^}]*return;\s*\}',
        )

    def test_stark_probe_deployments_use_imported_artifacts(self):
        stark = self.sources["StarkGas.t.sol"]
        large_contracts = set(re.findall(r"^import \{(\w+(?:AirEval|Verifier))\} from ", stark, re.MULTILINE))
        large_contracts.remove("IQuorumVerifier")
        artifact_names = set(re.findall(r'_deploy\(\s*"(\w+)"', stark))
        self.assertGreaterEqual(len(large_contracts), 14)
        self.assertEqual(artifact_names, large_contracts)
        self.assertNotRegex(stark, rf"\bnew (?:{'|'.join(sorted(large_contracts))})\b")

    def test_log_lines_open_a_row_or_a_model(self):
        openings = []
        for source in self.sources.values():
            openings += re.findall(r"'(V1_BENCHMARK [^']*)'", source)
        self.assertGreaterEqual(len(openings), 3)
        for opening in openings:
            self.assertIn(opening, ('V1_BENCHMARK {"row":', 'V1_BENCHMARK {"model":'))

    def test_every_json_field_is_one_the_campaign_reads(self):
        allowed = (
            capacity.IDENTITY | capacity.CALL_FIELDS | capacity.CALL_OPTIONAL | capacity.FLAGS
            | capacity.MODEL_FIELDS | capacity.MODEL_OPTIONAL
            | {"scheme", "verifier", "model_id", "row", "model", "dossier", "runtime_bytes",
               "proof_bytes", "soundness_bits", "signature_verification", "signing_path"}
        )
        found = {}
        for name, source in self.sources.items():
            found[name] = set(re.findall(r'"([a-z0-9_]+)":', source))
            self.assertLessEqual(found[name], allowed, name)
        self.assertLessEqual(capacity.IDENTITY | capacity.CALL_FIELDS, found["V1Benchmark.sol"])
        self.assertLessEqual(capacity.MODEL_FIELDS | {"scheme"}, found["StarkGas.t.sol"])

    def test_no_measurement_is_written_as_a_constant(self):
        measured = (
            "exec_gas", "calldata_bytes", "zero_bytes", "runtime_bytes", "proof_bytes",
            "fixed_exec_gas", "fixed_proof_bytes", "fixed_zero_bytes",
            "fixed_calldata_overhead_bytes",
        )
        for name, source in self.sources.items():
            with self.subTest(source=name):
                self.assertNotRegex(source, rf'"(?:{"|".join(measured)})":\s*[0-9]')
                # Apart from the 21,000 intrinsic cost, no literal is large enough to be a gas figure.
                code = re.sub(r"//[^\n]*|'[^'\n]*'|\"[^\"\n]*\"|0x[0-9a-fA-F]+", "", source)
                literals = {int(value.replace("_", "")) for value in re.findall(r"\b\d[\d_]*\b", code)}
                self.assertLessEqual({value for value in literals if value >= 10_000}, {21_000})
        self.assertIn("vm.lastCallGas()", self.sources["V1Benchmark.sol"])
        for name in ("DirectGas.t.sol", "StarkGas.t.sol"):
            self.assertIn("_lastGas()", self.sources[name])

    def test_model_ids_and_committed_fixtures(self):
        stark = self.sources["StarkGas.t.sol"]
        ids = re.findall(r'modelId: "([^"]+)"', stark)
        self.assertEqual(len(ids), len(set(ids)))
        for model in ids:
            self.assertEqual(capacity.model_id(model, "probe"), model)
        names = re.findall(r'_proofFile\("([^"]+)"\)', stark)
        self.assertGreaterEqual(len(names), 7)
        for name in names:
            self.assertTrue((ROOT / "quorum/vectors/quorum" / name).is_file(), name)
        direct = self.sources["DirectGas.t.sol"]
        for name in ("glaux-slh-verifier-runtime.bin", "real-fips205-k4.bin"):
            self.assertIn(name, direct)
            self.assertTrue((ROOT / "quorum/examples/direct-slh/fixtures" / name).is_file(), name)
        for name in ("leansphincs-verifier-runtime.bin", "real-leansphincs-k9.bin"):
            self.assertIn(name, direct)
            self.assertTrue((ROOT / "quorum/examples/direct-leansphincs/fixtures" / name).is_file(), name)
        falcon_source = bench.STAGED["falcon-512-real-quorum-vectors.txt"][0]
        self.assertTrue((ROOT / falcon_source).is_file(), falcon_source)

    def test_staged_names_agree_with_the_launcher(self):
        for name in bench.STAGED:
            self.assertIn(f"{bench.STAGE_DIR}/{name}", self.sources["DirectGas.t.sol"])


if __name__ == "__main__":
    unittest.main()
