"""Integration and ablation tests for offline Ethereum PQ replay."""

import copy
import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

if __package__:
    from . import bench_ethereum_pq as bench
    from . import check_benchmark_report as checker
    from . import verify_benchmark_manifest as pins
else:
    import bench_ethereum_pq as bench
    import check_benchmark_report as checker
    import verify_benchmark_manifest as pins


def run_script(name, *args):
    return subprocess.run(
        [sys.executable, "-B", f"scripts/{name}.py", *map(str, args)],
        cwd=pins.ROOT,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class BenchmarkCLI(unittest.TestCase):
    def setUp(self):
        # A repository-local temp directory works on restricted executors as well as CI.
        self.temporary = self.enterContext(tempfile.TemporaryDirectory(dir=pins.ROOT))
        self.directory = Path(self.temporary)
        self.output = self.directory / "run"

    def assert_passes(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_rejects(self, result, reason):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(reason, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def replay(self, *args, suite="full"):
        self.assert_passes(run_script(
            "bench_ethereum_pq", "--offline", "--suite", suite, "--output-dir", self.output, *args,
        ))
        return self.load_results()

    def strict(self):
        return run_script("check_benchmark_report", "--input", self.output / "results.json", "--strict")

    def load_results(self):
        return json.loads((self.output / "results.json").read_bytes())

    def rehash(self):
        ledger = self.output / bench.CHECKSUMS
        files = sorted(path for path in self.output.iterdir() if path != ledger)
        ledger.write_text("".join(
            f"{pins.sha256(path.read_bytes())}  {path.name}\n" for path in files
        ), encoding="ascii")

    def write_results(self, results):
        (self.output / "results.json").write_text(bench.json_text(results), encoding="utf-8")
        self.rehash()

    def modify_manifest(self, change):
        manifest = json.loads((pins.ROOT / pins.MANIFEST).read_bytes())
        change(manifest)
        path = self.directory / "manifest.json"
        path.write_text(bench.json_text(manifest), encoding="utf-8")
        return run_script("verify_benchmark_manifest", "--offline", "--manifest", path)

    def test_manifest_verifies_real_checkout(self):
        self.assert_passes(run_script("verify_benchmark_manifest", "--offline"))

    def test_manifest_rejects_tampered_checksum(self):
        def tamper(manifest):
            fixture = next(entry for entry in manifest["local_artifacts"] if entry["path"] == pins.FIXTURE)
            fixture["sha256"] = "0" * 64

        self.assert_rejects(self.modify_manifest(tamper), f"SHA-256 mismatch for {pins.FIXTURE}")

    def test_manifest_rejects_missing_artifact(self):
        manifest = self.directory / pins.MANIFEST
        manifest.parent.mkdir(parents=True)
        manifest.write_bytes((pins.ROOT / pins.MANIFEST).read_bytes())
        with self.assertRaisesRegex(pins.BenchmarkError, "Cannot read README.md"):
            pins.verify_manifest(root=self.directory)

    def test_manifest_rejects_wrong_fixture_size(self):
        def resize(manifest):
            fixture = next(entry for entry in manifest["local_artifacts"] if entry["path"] == pins.FIXTURE)
            fixture["bytes"] += 1

        self.assert_rejects(self.modify_manifest(resize), f"Byte size mismatch for {pins.FIXTURE}")

    def test_manifest_rejects_mutable_upstream_ref_as_commit(self):
        _, artifacts = pins.verify_manifest()
        source_data = json.loads(artifacts[pins.SOURCES])
        source_data["sources"]["evm-pq-verifiers"]["revision"] = "main"
        with self.assertRaisesRegex(pins.BenchmarkError, "Unpinned upstream commit"):
            pins.verify_upstream(source_data, artifacts)

    def test_full_replay_is_deterministic_and_passes_strict(self):
        results = self.replay()
        self.assert_passes(self.strict())
        self.assertEqual({row["column"] for row in results["rows"]}, {"A", "B", "C"})
        first = {path.name: path.read_bytes() for path in self.output.iterdir()}
        self.replay()
        self.assertEqual(first, {path.name: path.read_bytes() for path in self.output.iterdir()})
        self.assertNotIn("experimental", results)
        self.assertEqual(set(json.loads(first["environment.json"])), {"os", "arch", "python"})
        with (self.output / "results.csv").open(newline="", encoding="utf-8") as file:
            csv_rows = list(csv.DictReader(file))
        self.assertEqual([row["id"] for row in csv_rows], [row["id"] for row in results["rows"]])

    def test_full_evidence_and_floor_figures(self):
        rows = {row["id"]: row for row in self.replay()["rows"]}
        batch = rows["one-key-128"]
        metrics = batch["metrics"]
        self.assertEqual(batch["key_regime"], "one-key")
        self.assertEqual((metrics["chain_id"], metrics["block"], metrics["signatures"]), (1, 26640928, 128))
        self.assertEqual((metrics["verification_gas_per_signature"], metrics["tx_gas_per_signature"]),
                         (24203, 38277))
        local = rows["one-key-128-local"]
        self.assertEqual(local["metrics"]["fixture_bytes"], (pins.ROOT / pins.FIXTURE).stat().st_size)
        self.assertEqual(local["calldata"]["floor_40_gas"], 4290160)
        self.assertEqual(rows["quorum-safe-9of12-local"]["key_regime"], "distinct-keys")
        direct = rows["quorum-ethereum-sepolia-1"]
        self.assertEqual(direct["calldata"]["floor_40_gas"], 305580)
        self.assertEqual(direct["calldata"]["floor_64_gas"], 478104)
        self.assertEqual(direct["metrics"]["tx_gas"], 478104)
        self.assertEqual(rows["quorum-op-sepolia-1"]["metrics"]["tx_gas"], 305580)
        self.assertEqual(rows["mldsa65-mainnet"]["metrics"]["registration_gas"], 10654970)
        self.assertEqual(rows["slhdsa128s-mainnet"]["metrics"]["tx_gas"], 665583)
        self.assertIs(rows["fndsa512-evm-run"]["metrics"]["mainnet_deployed"], False)
        self.assertEqual(rows["eip8288-pr13057-proof-frame"]["metrics"]["MAX_PROOF_SIZE"], 1048576)
        self.assertIs(rows["leanvm-mergetreel2"]["metrics"]["signature_verification"], False)
        self.assertIs(rows["leanvm-mergetreel2"]["metrics"]["mempool_discard_set"], False)

    def test_suite_filters_and_prover_dry_run(self):
        for suite, columns, options in (
            ("replay", {"A", "B", "C"}, []), ("raw-evm", {"B"}, []), ("eip8288", {"C"}, []),
            ("prover", {"A"}, ["--dry-run-prover"]),
        ):
            with self.subTest(suite=suite):
                results = self.replay(*options, suite=suite)
                self.assertEqual({row["column"] for row in results["rows"]}, columns)
                self.assert_passes(self.strict())
                if suite == "prover":
                    probe = json.loads((self.output / "inputs.json").read_bytes())["prover"]
                    self.assertIs(probe["dry_run"], True)
                    self.assertEqual(probe["measurement_class"], "historical-prover-replay")

    def test_experimental_opt_in_is_quarantined(self):
        baseline = self.replay()
        results = self.replay("--include-experimental", "r30")
        self.assert_passes(self.strict())
        self.assertEqual(baseline["rows"], results["rows"])
        candidate, = results["experimental"]
        self.assertEqual(candidate, bench.EXPERIMENTAL)
        report = (self.output / "report.md").read_text(encoding="utf-8")
        self.assertIn("R30 PORS", report.split("## Experimental")[1])
        for name in ("results.csv", "measurements.jsonl"):
            self.assertNotIn("r30", (self.output / name).read_text(encoding="utf-8").lower())
        self.assertNotIn("experimental", self.replay())
        self.assert_passes(self.strict())

    def test_strict_rejects_mixed_key_regimes(self):
        results = self.replay()
        batch = next(row for row in results["rows"] if row["id"] == "one-key-128")
        batch["key_regime"] = "distinct-keys"
        self.write_results(results)
        self.assert_rejects(self.strict(), "Key regime disagrees")

    def test_invariants_reject_generator_defects(self):
        rows = self.replay()["rows"]
        checker.check_invariants(rows, "full")

        def edit(id_, section, field, value):
            changed = copy.deepcopy(rows)
            entry = next(row for row in changed if row["id"] == id_)
            (entry if section is None else entry[section])[field] = value
            return changed

        for changed, reason in (
            (edit("one-key-128", None, "key_regime", "distinct-keys"), "Key regime is invalid"),
            (edit("one-key-128-local", None, "key_regime", "distinct-keys"), "Anchored evidence disagrees"),
            (edit("eip8288-pr13057-proof-frame", None, "measurement_class", "mainnet-tx"), "Key regime is invalid"),
            (edit("mldsa65-mainnet", "calldata", "zero_bytes", 0), "Calldata floor formula disagrees"),
            (edit("one-key-128", "calldata", "floor_64_gas", 0), "Calldata floor formula disagrees"),
            (edit("slhdsa128s-mainnet", "metrics", "tx_gas", 1), "Anchored evidence disagrees"),
            ([row for row in rows if row["id"] != "one-key-128"], "Anchored evidence row one-key-128 is missing"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(pins.BenchmarkError, reason):
                    checker.check_invariants(changed, "full")

    def test_strict_rejects_unsupported_cross_regime_comparison(self):
        results = self.replay()
        results["comparisons"] = [["quorum-safe-9of12-local", "one-key-128"]]
        self.write_results(results)
        self.assert_rejects(self.strict(), "unsupported comparisons")

    def test_strict_rejects_missing_measurement_class(self):
        results = self.replay()
        del results["rows"][0]["measurement_class"]
        self.write_results(results)
        self.assert_rejects(self.strict(), "Measurement class disagrees")

    def test_strict_rejects_missing_64_gas_floor(self):
        results = self.replay()
        del results["rows"][0]["calldata"]["floor_64_gas"]
        self.write_results(results)
        self.assert_rejects(self.strict(), "Dual calldata floors are required")

    def test_strict_rejects_local_path_leaks(self):
        for prefix in ("Users", "home"):
            with self.subTest(prefix=prefix):
                self.replay()
                path = self.output / "measurements.jsonl"
                with path.open("a", encoding="utf-8") as stream:
                    stream.write(f"/{prefix}/fake/fixture\n")
                self.rehash()
                self.assert_rejects(self.strict(), "Local path leak in measurements.jsonl")

    def test_strict_rejects_forbidden_pronouns(self):
        self.replay()
        with (self.output / "report.md").open("a", encoding="utf-8") as stream:
            stream.write("\nWe used these figures.\n")
        self.rehash()
        self.assert_rejects(self.strict(), "Forbidden pronoun in report.md")

    def test_strict_rejects_experimental_without_opt_in(self):
        results = self.replay()
        results["experimental"] = [bench.EXPERIMENTAL]
        self.write_results(results)
        self.assert_rejects(self.strict(), "Experimental output requires explicit r30 opt-in")

    def test_strict_rejects_experimental_in_main_table_with_opt_in(self):
        results = self.replay("--include-experimental", "r30")
        results["rows"].append(bench.EXPERIMENTAL)
        self.write_results(results)
        self.assert_rejects(self.strict(), "Experimental candidate is outside its quarantined section")

    def test_strict_rejects_tampered_checksums(self):
        self.replay()
        ledger = self.output / bench.CHECKSUMS
        content = ledger.read_text(encoding="ascii")
        ledger.write_text("0" * 64 + content[64:], encoding="ascii")
        self.assert_rejects(self.strict(), "Checksum mismatch for environment.json")

    def test_strict_rejects_report_divergence_with_valid_checksums(self):
        self.replay()
        with (self.output / "report.md").open("a", encoding="utf-8") as stream:
            stream.write("\nAn unsupported comparison.\n")
        self.rehash()
        self.assert_rejects(self.strict(), "Output disagrees with offline replay for report.md")


if __name__ == "__main__":
    unittest.main()
