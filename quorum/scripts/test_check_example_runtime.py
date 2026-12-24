"""Exercise the example runtime checker with synthetic Foundry artifacts."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import check_example_runtime as checker


def source_map(count: int) -> str:
    return ";".join(["0:1:0"] * count)


class ExampleRuntimeChecks(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "target"
        self.examples = self.root / "examples"
        (self.examples / "demo").mkdir(parents=True)
        (self.examples / "demo" / "Demo.sol").write_text("")
        (self.examples / "demo" / "Demo.t.sol").write_text("")

    def write(self, fork: str, source: str, name: str, runtime: str, mapping: str | None = None) -> None:
        suffix = "-out" if fork == "prague" else "-out-osaka"
        path = self.target / f"demo{suffix}" / source / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        deployed = {"object": "0x" + runtime}
        if mapping is not None:
            deployed["sourceMap"] = mapping
        path.write_text(json.dumps({"deployedBytecode": deployed}))

    def both(self, source: str, name: str, runtime: str, mapping: str | None = None) -> None:
        for fork in ("prague", "osaka"):
            self.write(fork, source, name, runtime, mapping)

    def check(self, example: str = "demo") -> int:
        return checker.check_example(
            self.target / "demo-out", self.target / "demo-out-osaka", self.examples / example
        )

    def test_counts_identical_non_test_runtimes(self):
        # PUSH1 0x1e is data, so this runtime holds no CLZ instruction.
        self.both("Demo.sol", "Demo", "601e00", source_map(2))
        self.both("Demo.sol", "IDemo", "")
        # Test contracts may differ between forks and exceed EIP-170.
        self.write("prague", "Demo.t.sol", "DemoTest", "1e" * 30_000)
        self.write("osaka", "Demo.t.sol", "DemoTest", "00")
        self.assertEqual(self.check(), 1)

    def test_rejects_clz_instruction(self):
        self.both("Demo.sol", "Demo", "5f1e00", source_map(3))
        with self.assertRaisesRegex(ValueError, "CLZ opcode at 1"):
            self.check()

    def test_checks_both_source_maps(self):
        self.write("prague", "Demo.sol", "Demo", "00fe1e", source_map(1))
        self.write("osaka", "Demo.sol", "Demo", "00fe1e", source_map(3))
        with self.assertRaisesRegex(ValueError, "CLZ opcode at 2"):
            self.check()

    def test_rejects_clz_after_long_push_without_source_map(self):
        self.both("Demo.sol", "Demo", "7f" + "1e" * 32 + "1e")
        with self.assertRaisesRegex(ValueError, "CLZ opcode at 33"):
            self.check()

    def test_source_map_excludes_data_after_invalid(self):
        self.both("Demo.sol", "Demo", "00fe1e", source_map(1))
        self.assertEqual(self.check(), 1)
        # Without a source map every byte counts as code.
        self.both("Demo.sol", "Demo", "00fe1e")
        with self.assertRaisesRegex(ValueError, "CLZ opcode at 2"):
            self.check()

    def test_rejects_fork_mismatch_and_missing_artifact(self):
        self.write("prague", "Demo.sol", "Demo", "00", source_map(1))
        self.write("osaka", "Demo.sol", "Demo", "5f00", source_map(2))
        with self.assertRaisesRegex(ValueError, "runtimes differ"):
            self.check()
        self.write("osaka", "Demo.sol", "Demo", "00", source_map(1))
        self.write("prague", "Demo.sol", "Extra", "00", source_map(1))
        with self.assertRaisesRegex(ValueError, "only one fork"):
            self.check()

    def test_rejects_oversized_runtime(self):
        self.both("Demo.sol", "Demo", "00" * (checker.EIP170_LIMIT + 1))
        with self.assertRaisesRegex(ValueError, "exceeds EIP-170"):
            self.check()
        self.both("Demo.sol", "Demo", "00" * checker.EIP170_LIMIT)
        self.assertEqual(self.check(), 1)

    def test_fails_closed_without_checked_artifacts(self):
        with self.assertRaisesRegex(ValueError, "missing build directory"):
            self.check()
        self.both("Demo.t.sol", "DemoTest", "00", source_map(1))
        self.both("Demo.sol", "IDemo", "")
        with self.assertRaisesRegex(ValueError, "no non-test runtime"):
            self.check()
        self.both("Shared.sol", "Shared", "00", source_map(1))
        with self.assertRaisesRegex(ValueError, "no runtime artifact for Demo.sol"):
            self.check()
        self.both("Demo.sol", "Demo", "00", source_map(1))
        self.assertEqual(self.check(), 2)

    def test_missing_or_empty_example_cannot_pass_on_shared_artifacts(self):
        self.both("Shared.sol", "Shared", "00")
        for name in ("missing", "empty"):
            if name == "empty":
                (self.examples / name).mkdir()
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "example"):
                self.check(name)

    def test_library_stub_cannot_replace_benchmark_in_both_forks(self):
        example = self.examples / "fp4-bench"
        example.mkdir()
        (example / "GoldilocksExt4.sol").touch()
        self.both("GoldilocksExt4.sol", "GoldilocksExt4", "5f5ffd")
        for runtime in (None, ""):
            if runtime is not None:
                self.both("GoldilocksExt4.sol", "GoldilocksExt4Bench", runtime)
            with self.subTest(runtime=runtime), self.assertRaisesRegex(ValueError, "GoldilocksExt4Bench"):
                self.check(example.name)
        self.both("GoldilocksExt4.sol", "GoldilocksExt4Bench", "00")
        self.assertEqual(self.check(example.name), 2)

    def test_fp4_erc8569_requires_concrete_adapter_and_signer(self):
        example = self.examples / "fp4-erc8569"
        example.mkdir()
        (example / "Fp4Compact128Erc8569Adapter.sol").touch()
        (example / "SafeFp4Compact128Signer.sol").touch()
        (example / "Fp4Compact128Safe.t.sol").touch()
        # A library stub alone must not satisfy the adapter requirement.
        self.both("Fp4Compact128Erc8569Adapter.sol", "Fp4VerifierCall", "5f5ffd")
        self.both("SafeFp4Compact128Signer.sol", "SafeFp4Compact128Signer", "00")
        with self.assertRaisesRegex(ValueError, "Fp4Compact128Erc8569Adapter"):
            self.check(example.name)
        self.both("Fp4Compact128Erc8569Adapter.sol", "Fp4Compact128Erc8569Adapter", "00")
        self.assertEqual(self.check(example.name), 3)

    def test_delegated_owner_requires_imported_signer(self):
        example = self.examples / "delegated-owner"
        example.mkdir()
        (example / "QuorumSigner7702.t.sol").touch()
        self.both("ZeroDkgQuorumVerifierAdapter.sol", "ZeroDkgQuorumVerifierAdapter", "00")
        self.both("Unrelated.sol", "ZeroDkgSafeTxSigner", "00")
        with self.assertRaisesRegex(ValueError, "SafeQuorumErc1271Signer.sol"):
            self.check(example.name)

    def test_direct_leansphincs_requires_imported_verifier(self):
        example = self.examples / "direct-leansphincs"
        example.mkdir()
        (example / "DirectLeanSphincsQuorum.t.sol").touch()
        self.both("Unrelated.sol", "DirectLeanSphincsQuorumErc8569Verifier", "00")
        with self.assertRaisesRegex(ValueError, "DirectLeanSphincsQuorumErc8569Verifier.sol"):
            self.check(example.name)
        self.both(
            "DirectLeanSphincsQuorumErc8569Verifier.sol",
            "DirectLeanSphincsQuorumErc8569Verifier",
            "00",
        )
        self.assertEqual(self.check(example.name), 2)

    def test_merge_dispatch_and_storage(self):
        source = self.examples / "demo" / "Demo.sol"
        source.write_text("MergeTreeL2AirEval(AIR).evaluate(args)")
        artifact = {
            "id": 0,
            "metadata": {"settings": {"evmVersion": "prague"}},
            "deployedBytecode": {"sourceMap": f"0:{source.stat().st_size}:0"},
        }

        def check(name: str, op: int) -> None:
            checker.check_merge_runtime(name, artifact, bytes([op]), "prague", source)

        check("MergeTreeL2Verifier", 0xFA)
        check("MergeTreeL2AirEval", 0)
        for opcode in (0x54, 0x55, 0x5C, 0x5D, 0xFA, 0xF1):
            with self.subTest(opcode=opcode), self.assertRaises(ValueError):
                check("MergeTreeL2AirEval", opcode)
        source.write_text("staticcall(gas(),5,0,0,0,0)")
        with self.assertRaisesRegex(ValueError, "unexpected call"):
            check("MergeTreeL2Verifier", 0xFA)

    def test_direct_calendar_shrincs_requires_both_imported_runtimes(self):
        example = self.examples / "direct-calendar-shrincs"
        (example / "test").mkdir(parents=True)
        (example / "test" / "DirectCalendarShrincsVerifier.t.sol").touch()
        adapter = "DirectCalendarShrincsQuorumErc8569Verifier"
        verifier = "DirectCalendarShrincsVerifier"
        self.both(f"{adapter}.sol", adapter, "00")
        with self.assertRaisesRegex(ValueError, f"{verifier}.sol"):
            self.check(example.name)
        self.both(f"{verifier}.sol", verifier, "00")
        self.assertEqual(self.check(example.name), 2)

    def test_main_reports_success_and_failure(self):
        self.both("Demo.sol", "Demo", "00", source_map(1))
        args = ["--target", str(self.target), "--examples-dir", str(self.examples), "demo"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(checker.main(args), 0)
        self.assertIn("demo: 1 identical runtimes", out.getvalue())
        self.both("Demo.sol", "Demo", "1e", source_map(1))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(checker.main(args), 1)
        self.assertIn("CLZ", err.getvalue())

    def test_default_examples_match_workflow(self):
        workflow = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "quorum.yml"
        text = workflow.read_text("utf-8")
        invocation = "python3 quorum/scripts/check_example_runtime.py " + " ".join(checker.EXAMPLES)
        before, command, _ = text.partition("run: " + invocation)
        self.assertTrue(command)
        for name in checker.EXAMPLES:
            with self.subTest(example=name):
                if name == "direct-calendar-shrincs":
                    project = workflow.parents[2] / "quorum" / "examples" / name
                    self.assertEqual(before.count(f"working-directory: quorum/examples/{name}"), 2)
                    for config, suffix in (("foundry.toml", ""), ("foundry.osaka.toml", "-osaka")):
                        self.assertIn(
                            f'out = "../../target/{name}-out{suffix}"', (project / config).read_text("utf-8")
                        )
                    continue
                self.assertIn(f"--out quorum/target/{name}-out ", before)
                self.assertIn(f"--out quorum/target/{name}-out-osaka ", before)


if __name__ == "__main__":
    unittest.main()
