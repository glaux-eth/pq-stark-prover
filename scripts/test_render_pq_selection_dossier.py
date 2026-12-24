"""Tests for render_pq_selection_dossier.py.

Every number below is synthetic and chosen for easy arithmetic. None is a measurement.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent / "render_pq_selection_dossier.py"
sys.path.insert(0, str(SCRIPT.parent))

import render_pq_selection_dossier as dossier

SCHEMES = (
    "slh-dsa-sha2-128s",
    "leansphincs-160",
    "falcon-512",
    "ml-dsa-65",
    "calendar-shrincs",
    "lean-xmss-poseidon2",
)
TX = "0x" + "ab12" * 16
DIRECT = "3. Direct verification"
STARK = "4. STARK-aggregated verification"
PROVER = "5. Off-chain prover, distinct keys"
CHAIN = "6. On-chain receipts"
MATRIX_DIRECT = "Direct on-chain (no STARK)"
MATRIX_STARK = "Fp4 Single-Statement L2"
MATRIX_MERGE = "MergeTreeL2Verifier"
MATRIX_PROVER = "Off-chain CPU prover"


def direct(**changes):
    receipt = {
        "fork": "osaka",
        "source": "synthetic test fixture",
        "exec_gas": 500_000,
        "tx_gas_eip7623": 1_000_000,
        "wire_bytes": 9_000,
        "runtime_bytes": 12_000,
    }
    receipt.update(changes)
    return receipt


def matrix_stark(n, verifier=dossier.SINGLE_L2, **changes):
    receipt = stark(
        n=n,
        verifier=verifier,
        profile="measured envelope",
        calldata_bytes=99_000,
        minimum_gas_limit=10_000_000,
    )
    receipt.update(changes)
    return receipt


def matrix_prover(n, **changes):
    receipt = prover(
        distinct_keys=n,
        command=["prover", "--slots", str(n)],
        pubkey_digests=[f"{key:064x}" for key in range(1, n + 1)],
        proof_bytes=72_000,
        soundness_model="johnson",
        soundness_bits=128,
        peak_rss_mb=1048.576,
    )
    receipt.update(changes)
    return receipt


def stark(**changes):
    receipt = direct(
        exec_gas=4_000_000,
        tx_gas_eip7623=10_000_000,
        proof_bytes=98_000,
        wire_bytes=100_000,
        soundness_bits=100,
        signature_verification="in_proof",
    )
    receipt.update(changes)
    return receipt


def prover(**changes):
    receipt = {
        "source": "synthetic test fixture",
        "soundness_bits": 100,
        "signature_verification": "in_proof",
        "distinct_keys": 16,
        "runs": 3,
        "hardware": "synthetic host",
        "prover_median_s": 32.0,
        "peak_rss_mb": 2048,
    }
    receipt.update(changes)
    return receipt


def chain(tx_hash=TX, gas=1_000_000, **changes):
    receipt = {
        "path": "direct_1sig",
        "capacity": None,
        "chain_id": 11155111,
        "tx_hash": tx_hash,
        "fork": "osaka",
        "tx_gas_eip7623": gas,
        "exec_gas": None,
        "wire_bytes": 9_000,
        "rpc_receipt": {"transactionHash": tx_hash, "gasUsed": hex(gas), "status": "0x1"},
        "source": "synthetic test fixture",
    }
    receipt.update(changes)
    return receipt


def with_cell(section, receipt, scheme="slh-dsa-sha2-128s"):
    """A template bundle holding one receipt."""
    bundle = dossier.template_bundle()
    entry = bundle["schemes"][scheme]
    if section in ("stark_l2", "offchain_prover_distinct_keys"):
        entry[section]["C16"] = receipt
    elif section == "testnet_receipts":
        entry[section] = [receipt]
    else:
        entry[section] = receipt
    return bundle


def table(text, heading):
    body = text.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    return [
        [cell.strip() for cell in line[1:-1].split("|")]
        for line in body.splitlines()
        if line.startswith("| `")
    ]


def row(text, heading, scheme, second):
    matches = [
        cells
        for cells in table(text, heading)
        if cells[0].startswith(f"`{scheme}`") and cells[1] == second
    ]
    assert len(matches) == 1, f"{heading}/{scheme}/{second}: {len(matches)} rows"
    return matches[0]


class ValidationTests(unittest.TestCase):
    def assert_invalid(self, bundle, fragment):
        errors = dossier.validate_bundle(bundle)
        self.assertTrue(any(fragment in error for error in errors), f"{fragment!r} not in {errors}")

    def assert_valid(self, bundle):
        self.assertEqual(dossier.validate_bundle(bundle), [])

    def test_template_is_valid_with_six_schemes_and_no_values(self):
        bundle = dossier.template_bundle()
        self.assert_valid(bundle)
        self.assertEqual(tuple(bundle["schemes"]), SCHEMES)
        for entry in bundle["schemes"].values():
            self.assertIsNone(entry["direct_1sig"])
            self.assertIsNone(entry["direct_2sig"])
            self.assertIsNone(entry["testnet_receipts"])
            for section in ("stark_l2", "offchain_prover_distinct_keys"):
                self.assertEqual(set(entry[section].values()), {None})

    def test_every_canonical_scheme_is_required(self):
        for scheme in SCHEMES:
            with self.subTest(scheme=scheme):
                bundle = dossier.template_bundle()
                del bundle["schemes"][scheme]
                self.assert_invalid(bundle, f"required scheme '{scheme}' is missing")

    def test_unknown_scheme_field_and_capacity_are_rejected(self):
        bundle = dossier.template_bundle()
        bundle["schemes"]["rsa-2048"] = {}
        self.assert_invalid(bundle, "unknown scheme 'rsa-2048'")
        bundle = dossier.template_bundle()
        bundle["schemes"]["falcon-512"]["direct_3sig"] = None
        self.assert_invalid(bundle, "unknown field 'direct_3sig'")
        bundle = dossier.template_bundle()
        bundle["schemes"]["falcon-512"]["stark_l2"]["C32"] = None
        self.assert_invalid(bundle, "unknown capacity 'C32'")

    def test_every_missing_boundary_field_is_rejected(self):
        for section, factory in (
            ("direct_1sig", direct),
            ("direct_2sig", direct),
            ("stark_l2", stark),
            ("offchain_prover_distinct_keys", prover),
            ("testnet_receipts", chain),
        ):
            self.assert_valid(with_cell(section, factory()))
            for name in factory():
                with self.subTest(section=section, field=name):
                    receipt = factory()
                    del receipt[name]
                    self.assert_invalid(
                        with_cell(section, receipt), f"missing required boundary field '{name}'"
                    )

    def test_null_accounting_boundaries_are_rejected(self):
        for section, factory, name in (
            ("direct_1sig", direct, "fork"),
            ("direct_1sig", direct, "source"),
            ("stark_l2", stark, "soundness_bits"),
            ("offchain_prover_distinct_keys", prover, "distinct_keys"),
            ("testnet_receipts", chain, "chain_id"),
            ("testnet_receipts", chain, "tx_hash"),
            ("testnet_receipts", chain, "tx_gas_eip7623"),
        ):
            with self.subTest(section=section, field=name):
                receipt = factory()
                receipt[name] = None
                self.assert_invalid(with_cell(section, receipt), "must not be null")

    def test_only_prague_and_osaka_forks_are_accepted(self):
        self.assert_valid(with_cell("direct_1sig", direct(fork="prague")))
        self.assert_invalid(
            with_cell("direct_1sig", direct(fork="cancun")), "must be one of prague, osaka"
        )

    def test_negative_zero_and_wrongly_typed_numbers_are_rejected(self):
        for value in (-1, 0, 1.5, True, "100"):
            with self.subTest(value=value):
                self.assert_invalid(
                    with_cell("direct_1sig", direct(exec_gas=value)),
                    "exec_gas: must be a positive integer",
                )
        for value in (-1.0, 0, float("nan"), float("inf")):
            with self.subTest(value=value):
                self.assert_invalid(
                    with_cell("offchain_prover_distinct_keys", prover(prover_median_s=value)),
                    "prover_median_s: must be a positive number",
                )

    def test_impossible_gas_is_rejected(self):
        self.assert_invalid(
            with_cell("direct_1sig", direct(tx_gas_eip7623=20_999)), "intrinsic gas"
        )
        self.assert_invalid(
            with_cell("direct_1sig", direct(exec_gas=990_000)), "smaller than exec_gas"
        )

    def test_included_osaka_transaction_cannot_exceed_the_cap(self):
        self.assert_invalid(
            with_cell("testnet_receipts", chain(gas=16_777_217)), "EIP-7825 cap"
        )

    def test_supplied_derived_metrics_are_rejected(self):
        for name in (
            "osaka_headroom_gas",
            "break_even_signers_vs_1sig",
            "txpool_128kib_ok",
            "prover_throughput_sigs_per_hour",
        ):
            with self.subTest(field=name):
                self.assert_invalid(
                    with_cell("direct_1sig", direct(**{name: 1})), f"unknown field '{name}'"
                )

    def test_receipt_without_a_measurement_is_rejected(self):
        empty = direct(exec_gas=None, tx_gas_eip7623=None, wire_bytes=None, runtime_bytes=None)
        self.assert_invalid(with_cell("direct_1sig", empty), "no measured value")

    def test_experimental_flag_is_enforced(self):
        for value in (False, None, 1):
            with self.subTest(value=value):
                bundle = dossier.template_bundle()
                bundle["schemes"]["calendar-shrincs"]["experimental"] = value
                self.assert_invalid(bundle, "calendar-shrincs.experimental: must be true")
                with self.assertRaises(dossier.BundleError):
                    dossier.render_dossier(bundle)

    def test_stateful_flag_is_enforced(self):
        for scheme in ("calendar-shrincs", "lean-xmss-poseidon2"):
            with self.subTest(scheme=scheme):
                bundle = dossier.template_bundle()
                del bundle["schemes"][scheme]["stateful"]
                self.assert_invalid(bundle, f"{scheme}.stateful: must be true")

    def test_rpc_receipt_must_agree_with_the_claim(self):
        good = chain()["rpc_receipt"]
        for name, value, fragment in (
            ("gasUsed", hex(999_999), "gasUsed: does not match"),
            ("transactionHash", "0x" + "cd34" * 16, "transactionHash: does not match"),
            ("status", "0x0", "did not succeed"),
        ):
            with self.subTest(field=name):
                rpc = dict(good, **{name: value})
                self.assert_invalid(
                    with_cell("testnet_receipts", chain(rpc_receipt=rpc)), fragment
                )
        self.assert_invalid(
            with_cell("testnet_receipts", chain(rpc_receipt="trust me")),
            "eth_getTransactionReceipt",
        )

    def test_reused_placeholder_and_local_transactions_are_rejected(self):
        bundle = with_cell("testnet_receipts", chain())
        bundle["schemes"]["falcon-512"]["testnet_receipts"] = [chain()]
        self.assert_invalid(bundle, "already used by")
        self.assert_invalid(
            with_cell("testnet_receipts", chain(tx_hash="0x" + "0" * 64)), "placeholder hash"
        )
        self.assert_invalid(
            with_cell("testnet_receipts", chain(tx_hash="0x12")), "64 hex digits"
        )
        self.assert_invalid(
            with_cell("testnet_receipts", chain(chain_id=31337)), "local development"
        )

    def test_signing_path_is_required_for_calendar_shrincs_only(self):
        self.assert_invalid(
            with_cell("direct_1sig", direct(), "calendar-shrincs"),
            "missing required boundary field 'signing_path'",
        )
        self.assert_invalid(
            with_cell("direct_1sig", direct(signing_path="mixed"), "calendar-shrincs"),
            "must be one of fast, fallback",
        )
        self.assert_invalid(
            with_cell("direct_1sig", direct(signing_path="fast")), "unknown field 'signing_path'"
        )

    def test_distinct_keys_cannot_exceed_capacity(self):
        self.assert_invalid(
            with_cell("offchain_prover_distinct_keys", prover(distinct_keys=17)),
            "exceeds capacity C16",
        )

    def test_wire_bytes_must_exceed_proof_bytes(self):
        for proof_bytes in (100_000, 100_001):
            with self.subTest(proof_bytes=proof_bytes):
                self.assert_invalid(
                    with_cell("stark_l2", stark(proof_bytes=proof_bytes, wire_bytes=100_000)),
                    "wire_bytes must exceed proof_bytes",
                )
        self.assert_valid(with_cell("stark_l2", stark(proof_bytes=None, wire_bytes=100_000)))
        self.assert_valid(with_cell("stark_l2", stark(proof_bytes=98_000, wire_bytes=None)))

    def test_subnormal_prover_median_and_non_finite_rpc_receipt_are_rejected(self):
        self.assert_invalid(
            with_cell("offchain_prover_distinct_keys", prover(prover_median_s=1e-305)),
            "too small to compute a finite throughput",
        )
        bad_rpc = dict(chain()["rpc_receipt"], extra=float("nan"))
        self.assert_invalid(
            with_cell("testnet_receipts", chain(rpc_receipt=bad_rpc)),
            "non-finite number",
        )


class RenderingTests(unittest.TestCase):
    def test_empty_bundle_renders_every_value_unmeasured(self):
        text = dossier.render_dossier(dossier.template_bundle())
        for heading, count in ((DIRECT, 12), (STARK, 42), (PROVER, 42), (CHAIN, 6)):
            rows = table(text, heading)
            self.assertEqual(len(rows), count, heading)
            for cells in rows:
                self.assertEqual(set(cells[3:]), {"UNMEASURED"}, cells)
        self.assertIn("No receipts supplied.", text)

    def test_partial_bundle_never_copies_values(self):
        bundle = with_cell(
            "direct_1sig", direct(tx_gas_eip7623=1_234_567, runtime_bytes=None)
        )
        bundle["schemes"]["ml-dsa-65"]["testnet_receipts"] = [chain()]
        text = dossier.render_dossier(bundle)
        self.assertEqual(text.count("1,234,567"), 1)
        measured = row(text, DIRECT, "slh-dsa-sha2-128s", "1-sig")
        self.assertEqual(measured[5], "1,234,567")
        self.assertEqual(measured[7], "UNMEASURED")
        for scheme, path in (
            ("slh-dsa-sha2-128s", "2-sig"),
            ("leansphincs-160", "1-sig"),
            ("ml-dsa-65", "1-sig"),
        ):
            self.assertEqual(set(row(text, DIRECT, scheme, path)[3:]), {"UNMEASURED"})
        self.assertEqual(
            row(text, STARK, "slh-dsa-sha2-128s", "C16 (single L2)")[13], "UNMEASURED"
        )

    def test_derived_metrics(self):
        bundle = with_cell("direct_1sig", direct())
        entry = bundle["schemes"]["slh-dsa-sha2-128s"]
        entry["stark_l2"]["C16"] = stark()
        entry["offchain_prover_distinct_keys"]["C16"] = prover()
        text = dossier.render_dossier(bundle)
        self.assertEqual(row(text, DIRECT, "slh-dsa-sha2-128s", "1-sig")[8], "15,777,216")
        aggregate = row(text, STARK, "slh-dsa-sha2-128s", "C16 (single L2)")
        self.assertEqual(aggregate[7], "98,000")
        self.assertEqual(aggregate[8], "100,000")
        self.assertEqual(aggregate[11], "6,777,216")
        # Ten separate transactions only equal the proof; eleven exceed it.
        self.assertEqual(aggregate[13], "11")
        self.assertEqual(row(text, PROVER, "slh-dsa-sha2-128s", "C16 (single L2)")[9], "1,800.00")

        entry["direct_1sig"] = direct(tx_gas_eip7623=600_000)
        text = dossier.render_dossier(bundle)
        self.assertEqual(
            row(text, STARK, "slh-dsa-sha2-128s", "C16 (single L2)")[13], "17 (above capacity)"
        )

    def test_prague_receipts_never_project_osaka_headroom(self):
        bundle = with_cell("direct_1sig", direct(fork="prague"))
        entry = bundle["schemes"]["slh-dsa-sha2-128s"]
        entry["stark_l2"]["C16"] = stark(fork="prague")
        entry["testnet_receipts"] = [chain(fork="prague")]
        text = dossier.render_dossier(bundle)
        self.assertEqual(
            row(text, DIRECT, "slh-dsa-sha2-128s", "1-sig")[8],
            "NOT_COMPARABLE: fork is prague",
        )
        self.assertEqual(
            row(text, STARK, "slh-dsa-sha2-128s", "C16 (single L2)")[11],
            "NOT_COMPARABLE: fork is prague",
        )
        self.assertEqual(
            row(text, CHAIN, "slh-dsa-sha2-128s", "1-sig")[9],
            "NOT_COMPARABLE: fork is prague",
        )

    def test_txpool_limit_is_inclusive_and_over_cap_gas_is_flagged(self):
        for wire, expected in ((131_072, "yes"), (131_073, "**NO**")):
            text = dossier.render_dossier(with_cell("direct_1sig", direct(wire_bytes=wire)))
            self.assertEqual(row(text, DIRECT, "slh-dsa-sha2-128s", "1-sig")[9], expected)
        text = dossier.render_dossier(
            with_cell("direct_1sig", direct(tx_gas_eip7623=16_777_217))
        )
        self.assertEqual(
            row(text, DIRECT, "slh-dsa-sha2-128s", "1-sig")[8], "**-1 (OVER CAP)**"
        )

    def test_mismatched_boundaries_are_not_compared(self):
        for changes, reason in (
            ({"fork": "prague"}, "fork differs"),
            ({"signature_verification": "external"}, "outside the proof"),
            ({"soundness_bits": 95.9}, "below 96 bits"),
        ):
            with self.subTest(reason=reason):
                bundle = with_cell("direct_1sig", direct())
                bundle["schemes"]["slh-dsa-sha2-128s"]["stark_l2"]["C16"] = stark(**changes)
                text = dossier.render_dossier(bundle)
                result = row(text, STARK, "slh-dsa-sha2-128s", "C16 (single L2)")[13]
                self.assertTrue(result.startswith("NOT_COMPARABLE"), result)
                self.assertIn(reason, result)

        # Multiple blockers are all reported rather than hiding security blockers behind fork.
        bundle = with_cell("direct_1sig", direct())
        bundle["schemes"]["slh-dsa-sha2-128s"]["stark_l2"]["C16"] = stark(
            fork="prague", signature_verification="external", soundness_bits=64
        )
        text = dossier.render_dossier(bundle)
        combined = row(text, STARK, "slh-dsa-sha2-128s", "C16 (single L2)")[13]
        self.assertIn("fork differs", combined)
        self.assertIn("outside the proof", combined)
        self.assertIn("below 96 bits", combined)

        bundle = with_cell("direct_1sig", direct(signing_path="fast"), "calendar-shrincs")
        bundle["schemes"]["calendar-shrincs"]["stark_l2"]["C16"] = stark(signing_path="mixed")
        text = dossier.render_dossier(bundle)
        self.assertIn(
            "signing path differs", row(text, STARK, "calendar-shrincs", "C16 (single L2)")[13]
        )

        external = prover(signature_verification="external", soundness_bits=64)
        text = dossier.render_dossier(with_cell("offchain_prover_distinct_keys", external))
        rate = row(text, PROVER, "slh-dsa-sha2-128s", "C16 (single L2)")[9]
        self.assertTrue(rate.startswith("NOT_COMPARABLE"), rate)
        self.assertIn("outside the proof", rate)
        self.assertIn("below 96 bits", rate)

    def test_experimental_and_stateful_badges_follow_every_row(self):
        text = dossier.render_dossier(dossier.template_bundle())
        self.assertIn("`experimental: true`", text)
        for heading in (DIRECT, STARK, PROVER, CHAIN):
            for cells in table(text, heading):
                name = cells[0]
                self.assertEqual("calendar-shrincs" in name, "**EXPERIMENTAL**" in name)
                stateful = "calendar-shrincs" in name or "lean-xmss-poseidon2" in name
                self.assertEqual(stateful, "**STATEFUL**" in name)
        for scheme in SCHEMES:
            stateful = scheme in ("calendar-shrincs", "lean-xmss-poseidon2")
            self.assertEqual(f"- **STATEFUL** `{scheme}`" in text, stateful)

    def test_output_does_not_depend_on_key_order(self):
        bundle = with_cell("direct_1sig", direct())
        reordered = json.loads(json.dumps(bundle, sort_keys=True))
        self.assertEqual(dossier.render_dossier(bundle), dossier.render_dossier(reordered))

    def test_source_text_cannot_break_tables(self):
        text = dossier.render_dossier(
            with_cell("direct_1sig", direct(source="log | `x` <b> [a](b) ~~strike~~"))
        )
        self.assertIn(
            "log &#124; &#96;x&#96; &#60;b&#62; &#91;a&#93;(b) &#126;&#126;strike&#126;&#126;",
            text,
        )
        multiline = with_cell("direct_1sig", direct(source="one\n## two"))
        self.assertTrue(dossier.validate_bundle(multiline))


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.bundle = self.root / "bundle.json"
        self.output = self.root / "dossier.md"

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, arguments)],
            capture_output=True,
            text=True,
            check=False,
        )

    def write(self, bundle):
        self.bundle.write_text(json.dumps(bundle), encoding="utf-8")

    def test_exit_codes(self):
        self.assertEqual(self.run_cli("template", "--out", self.bundle).returncode, 0)
        self.assertEqual(self.run_cli("validate", self.bundle).returncode, 0)
        self.assertEqual(self.run_cli("validate", self.root / "absent.json").returncode, 2)
        self.assertEqual(self.run_cli().returncode, 2)
        self.assertEqual(self.run_cli("render", self.bundle).returncode, 2)

        self.write(with_cell("direct_1sig", direct(tx_gas_eip7623=-5)))
        result = self.run_cli("validate", self.bundle)
        self.assertEqual(result.returncode, 1)
        self.assertIn("tx_gas_eip7623", result.stderr)

    def test_template_never_overwrites(self):
        self.bundle.write_text("receipts", encoding="utf-8")
        self.assertEqual(self.run_cli("template", "--out", self.bundle).returncode, 2)
        self.assertEqual(self.bundle.read_text(encoding="utf-8"), "receipts")

    def test_malformed_duplicate_and_non_finite_json_fail(self):
        for content, fragment in (
            ("{", "malformed bundle"),
            ('{"schema": 1, "schema": 2}', "duplicate JSON key"),
            ('{"schema": NaN}', "non-finite number"),
        ):
            with self.subTest(content=content):
                self.bundle.write_text(content, encoding="utf-8")
                result = self.run_cli("validate", self.bundle)
                self.assertEqual(result.returncode, 1)
                self.assertIn(fragment, result.stderr)

    def test_invalid_bundle_writes_nothing(self):
        bundle = dossier.template_bundle()
        del bundle["schemes"]["falcon-512"]
        self.write(bundle)
        self.assertEqual(self.run_cli("render", self.bundle, "--out", self.output).returncode, 1)
        self.assertFalse(self.output.exists())

    def test_check_mode_is_byte_exact(self):
        self.write(dossier.template_bundle())
        self.assertEqual(self.run_cli("render", self.bundle, "--check", self.output).returncode, 2)
        self.assertEqual(self.run_cli("render", self.bundle, "--out", self.output).returncode, 0)
        rendered = self.output.read_bytes()
        self.assertEqual(self.run_cli("render", self.bundle, "--check", self.output).returncode, 0)
        for stale in (rendered + b" ", rendered[:-1], rendered.replace(b"\n", b"\r\n")):
            self.output.write_bytes(stale)
            self.assertEqual(
                self.run_cli("render", self.bundle, "--check", self.output).returncode, 1
            )
            self.assertEqual(self.output.read_bytes(), stale)

        self.output.write_bytes(rendered)
        self.write(with_cell("direct_1sig", direct()))
        self.assertEqual(self.run_cli("render", self.bundle, "--check", self.output).returncode, 1)

    def test_render_out_is_atomic_and_cleans_up_on_failure(self):
        self.write(dossier.template_bundle())
        self.output.write_text("existing dossier", encoding="utf-8")
        stderr = io.StringIO()
        with (
            mock.patch.object(dossier.os, "replace", side_effect=OSError("disk full")),
            contextlib.redirect_stderr(stderr),
        ):
            rc = dossier.main(["render", str(self.bundle), "--out", str(self.output)])
        self.assertEqual(rc, 2)
        self.assertIn("disk full", stderr.getvalue())
        self.assertEqual(self.output.read_text(encoding="utf-8"), "existing dossier")
        self.assertEqual(
            sorted(p.name for p in self.root.iterdir()),
            ["bundle.json", "dossier.md"],
        )

        self.assertEqual(self.run_cli("render", self.bundle, "--out", self.output).returncode, 0)
        self.assertEqual(
            sorted(p.name for p in self.root.iterdir()),
            ["bundle.json", "dossier.md"],
        )
        # --out pointing to the input bundle must fail with exit code 2 without modifying it.
        before = self.bundle.read_bytes()
        self.assertEqual(self.run_cli("render", self.bundle, "--out", self.bundle).returncode, 2)
        self.assertEqual(self.bundle.read_bytes(), before)

    def test_non_matrix_render_and_template_reject_unsafe_output_paths(self):
        self.write(dossier.template_bundle())
        target = self.root / "real.md"
        target.write_text("unchanged", encoding="utf-8")
        link = self.root / "link.md"
        link.symlink_to(target)
        dangling = self.root / "dangling.md"
        dangling.symlink_to(self.root / "missing.md")
        directory_link = self.root / "linked-dir"
        directory_link.symlink_to(self.root, target_is_directory=True)
        for unsafe in (
            link,
            dangling,
            directory_link / "out.md",
            self.root / "other" / ".." / "out.md",
            self.root / ".env.dossier.md",
            self.root / ".ENV-cache" / "out.md",
        ):
            with self.subTest(cmd="render", unsafe=unsafe.name):
                res = self.run_cli("render", self.bundle, "--out", unsafe)
                self.assertEqual(res.returncode, 2, res.stderr)
            with self.subTest(cmd="template", unsafe=unsafe.name):
                res = self.run_cli("template", "--out", unsafe)
                self.assertEqual(res.returncode, 2, res.stderr)
        self.assertEqual(target.read_text(encoding="utf-8"), "unchanged")


class ExecutiveMatrixTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.bundle_path = self.root / "bundle.json"
        self.markdown = self.root / "matrix.md"
        self.csv = self.root / "matrix.csv"
        self.bundle = dossier.template_bundle()
        self.entry = self.bundle["schemes"][SCHEMES[0]]

    def render(self, *args, default_outputs=True):
        self.bundle_path.write_text(json.dumps(self.bundle), encoding="utf-8")
        command = [sys.executable, "-B", str(SCRIPT), "render", str(self.bundle_path)]
        if default_outputs:
            command += [
                "--executive-matrix-md",
                str(self.markdown),
                "--executive-matrix-csv",
                str(self.csv),
            ]
        return subprocess.run(
            [*command, *map(str, args)],
            capture_output=True,
            text=True,
            check=False,
        )

    def read_matrix(self):
        with self.csv.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            self.assertEqual(
                reader.fieldnames, ["Axis", "Workload", "Metric", *SCHEMES]
            )
            return {(r["Axis"], r["Workload"], r["Metric"]): r for r in reader}

    def test_empty_matrix_has_all_axes_and_explicit_pending_in_both_formats(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        cells = self.read_matrix()
        for axis, workloads, metric in (
            (MATRIX_DIRECT, ("1-sig", "2-sig"), "Execution gas"),
            (
                MATRIX_STARK,
                ("N = 1", "N = 2", "N = 16", "N = 64", "N = 128"),
                "EIP-7623 transaction gas",
            ),
            (
                MATRIX_MERGE,
                ("N = 256", "N = 1024", "N = 4096", "N = 16384"),
                "EIP-7623 transaction gas",
            ),
            (
                MATRIX_PROVER,
                tuple(f"N = {n}" for n in dossier.MATRIX_COUNTS),
                "Johnson at least 128 bits",
            ),
        ):
            for workload in workloads:
                row = cells[axis, workload, metric]
                self.assertEqual(
                    [row[key] for key in SCHEMES], ["PENDING"] * len(SCHEMES)
                )
        custody = cells["2029+ custody", "Encoding and deployment", "Custody state"]
        for key in ("calendar-shrincs", "lean-xmss-poseidon2"):
            self.assertTrue(custody[key].startswith("STATEFUL"))
        pk = cells["2029+ custody", "Encoding and deployment", "Public key bytes"]
        self.assertEqual(
            [pk[key] for key in SCHEMES], ["32", "40", "897", "1952", "40", "56"]
        )
        md = self.markdown.read_text(encoding="utf-8")
        self.assertIn("| " + " | ".join(SCHEMES) + " |", md)
        self.assertIn(
            f"| {MATRIX_STARK} | N = 1 | EIP-7623 transaction gas | "
            + " | ".join(["PENDING"] * 6)
            + " |",
            md.splitlines(),
        )
        self.assertIn("Floating-point Gaussian sampling", md)
        self.assertIn("Hegotá / EIP-8141 alignment", md)
        self.assertIn("EIP-8563 alignment", md)
        self.assertNotIn("UNMEASURED", md)

    def test_measured_metrics_prices_and_break_even_keep_their_accounting_boundaries(
        self,
    ):
        self.entry["direct_1sig"] = direct(
            calldata_bytes=8_000, sign_ms=4.5, verify_ms=1.5
        )
        self.entry["direct_2sig"] = direct(
            calldata_bytes=None, tx_gas_eip7623=1_800_000
        )
        self.entry["stark_l2"]["C16"] = matrix_stark(16)
        self.entry["offchain_prover_distinct_keys"]["C16"] = matrix_prover(16)
        result = self.render("--eth-usd", "2000", "--l1-gwei", "30", "--l2-gwei", "0.1")
        self.assertEqual(result.returncode, 0, result.stderr)
        cells = self.read_matrix()
        for axis, work, metric, expected in (
            (MATRIX_DIRECT, "1-sig", "Calldata bytes", "8000"),
            (MATRIX_DIRECT, "1-sig", "Signed RLP bytes", "9000"),
            (MATRIX_DIRECT, "1-sig", "Signing time (ms, all signatures)", "4.5"),
            (MATRIX_DIRECT, "1-sig", "Verification time (ms, all signatures)", "1.5"),
            (MATRIX_DIRECT, "2-sig", "Calldata bytes", "PENDING"),
            (MATRIX_DIRECT, "2-sig", "L1 USD per submitted transaction", "108"),
            (
                MATRIX_STARK,
                "N = 16",
                "Gas per represented transaction / signature",
                "625000.0",
            ),
            (
                MATRIX_STARK,
                "N = 16",
                "L1 USD per represented transaction / signature",
                "37.5",
            ),
            (
                MATRIX_STARK,
                "N = 16",
                "L2 USD per represented transaction / signature",
                "0.125",
            ),
            (MATRIX_STARK, "N = 16", "t*_gas (direct 1-sig transactions)", "11"),
            (MATRIX_STARK, "N = 16", "t*_cd (direct 1-sig transactions)", "13"),
            (MATRIX_PROVER, "N = 16", "CPU prove time (median wall-clock s)", "32.0"),
            (MATRIX_PROVER, "N = 16", "Peak RSS (MiB)", "1000.0"),
            (MATRIX_PROVER, "N = 16", "Serialized proof wire bytes", "72000"),
            (MATRIX_PROVER, "N = 16", "Johnson at least 128 bits", "YES"),
        ):
            with self.subTest(metric=metric):
                row = cells[axis, work, metric]
                self.assertEqual(row[SCHEMES[0]], expected)
                self.assertEqual(row[SCHEMES[1]], "PENDING")

    def test_capacity_needs_evidence_for_every_greater_count_and_both_limits(self):
        self.entry["stark_l2"].update(
            {
                "C128": matrix_stark(
                    128, minimum_gas_limit=16_777_216, wire_bytes=131_072
                ),
                "C1024": matrix_stark(1024, dossier.MERGE_L2),
                "C4096": matrix_stark(
                    4096, dossier.MERGE_L2, minimum_gas_limit=16_777_217
                ),
            }
        )
        count = "Transactions / signatures in one proof transaction"
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        cells = self.read_matrix()
        self.assertEqual(
            cells[MATRIX_STARK, "Exact Osaka maximum", count][SCHEMES[0]], "128"
        )
        self.assertEqual(
            cells[MATRIX_MERGE, "Exact Osaka maximum", count][SCHEMES[0]], "PENDING"
        )
        self.entry["stark_l2"]["C16384"] = matrix_stark(
            16384, dossier.MERGE_L2, wire_bytes=131_073
        )
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        cells = self.read_matrix()
        self.assertEqual(
            cells[MATRIX_MERGE, "Exact Osaka maximum", count][SCHEMES[0]], "1024"
        )
        self.assertEqual(
            cells["Capacity", "Exact Osaka maximum", count][SCHEMES[0]], "1024"
        )
        self.entry["stark_l2"]["C4096"]["profile"] = "different envelope"
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.read_matrix()[MATRIX_MERGE, "Exact Osaka maximum", count][SCHEMES[0]],
            "PENDING",
        )

    def test_partial_and_non_comparable_evidence_stays_pending(self):
        self.entry["direct_1sig"] = direct(calldata_bytes=8_000, fork="prague")
        self.entry["stark_l2"].update(
            {
                "C1": matrix_stark(1),
                "C2": matrix_stark(2, signature_verification="external"),
                "C16": stark(),
                "C128": matrix_stark(128, minimum_gas_limit=None),
            }
        )
        self.entry["offchain_prover_distinct_keys"].update(
            {
                "C1": matrix_prover(1, soundness_bits=127.5),
                "C2": matrix_prover(2, soundness_model=None),
                "C16": matrix_prover(16, soundness_bits=None),
            }
        )
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        cells = self.read_matrix()
        key = SCHEMES[0]
        self.assertEqual(
            cells[MATRIX_STARK, "N = 1", "t*_cd (direct 1-sig transactions)"][key],
            "PENDING",
        )
        self.assertEqual(
            cells[MATRIX_STARK, "N = 2", "Signature verification scope"][key],
            "external",
        )
        self.assertEqual(
            cells[MATRIX_STARK, "N = 2", "Gas per represented transaction / signature"][
                key
            ],
            "PENDING",
        )
        self.assertEqual(
            cells[MATRIX_STARK, "N = 16", "EIP-7623 transaction gas"][key], "PENDING"
        )
        self.assertEqual(
            cells[MATRIX_STARK, "N = 128", "Fits Osaka gas and signed RLP limits"][key],
            "PENDING",
        )
        self.assertEqual(
            cells[MATRIX_PROVER, "N = 1", "Johnson at least 128 bits"][key], "NO"
        )
        self.assertEqual(
            cells[MATRIX_PROVER, "N = 2", "Johnson soundness bits"][key], "PENDING"
        )
        self.assertEqual(
            cells[MATRIX_PROVER, "N = 16", "Johnson soundness bits"][key], "PENDING"
        )

    def test_repeat_missing_or_duplicate_key_digests_and_non_finite_bits_rejected(self):
        for receipt, reason in (
            (prover(distinct_keys=2), "pubkey_digests"),
            (matrix_prover(2, distinct_keys=1), "pubkey_digests"),
            (matrix_prover(2, pubkey_digests=["a" * 64] * 2), "pubkey_digests"),
            (matrix_prover(2, command=None), "command"),
            (matrix_prover(2, command=[""]), "command"),
            (matrix_prover(2, command=["   "]), "command"),
            (matrix_prover(2, command=["prover --repeat=2"]), "--repeat"),
            (matrix_prover(2, command=["prover", "--repeat-witness"]), "--repeat"),
            (matrix_prover(2, command=["(--repeat)"]), "--repeat"),
            (matrix_prover(2, command=["true;--repeat"]), "--repeat"),
            (matrix_prover(2, command=["true|--repeat"]), "--repeat"),
            (matrix_prover(2, command=["true&&--repeat"]), "--repeat"),
            (matrix_prover(2, command=["quorum-prover", "bench", "--skip-l2"]), "--skip-l2"),
            (matrix_prover(2, command=["(--skip-l2)"]), "--skip-l2"),
            (matrix_prover(2, command=["prover", "--skip_l2"]), "--skip-l2"),
            (matrix_prover(2, command=["prover", "--synthetic"]), "--synthetic"),
            (matrix_prover(2, fixture_mode="repeated_witness"), "--repeat"),
            (matrix_prover(2, repeat=True), "--repeat"),
            (matrix_prover(2, soundness_bits=float("inf")), "non-finite"),
        ):
            with self.subTest(reason=reason):
                self.entry["offchain_prover_distinct_keys"]["C2"] = receipt
                result = self.render()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(reason, result.stderr)
                self.assertFalse(self.markdown.exists())
                self.assertFalse(self.csv.exists())

    def test_strict_complete_can_pass_with_all_six_schemes_and_fails_for_one_missing_cell(
        self,
    ):
        for key, entry in self.bundle["schemes"].items():
            path = {"signing_path": "fast"} if key == "calendar-shrincs" else {}
            for field in dossier.DIRECT_PATHS:
                entry[field] = direct(
                    calldata_bytes=8000, sign_ms=1, verify_ms=1, **path
                )
            for n in dossier.MATRIX_COUNTS:
                verifier = dossier.SINGLE_L2 if n <= 128 else dossier.MERGE_L2
                entry["stark_l2"][f"C{n}"] = matrix_stark(n, verifier, **path)
                entry["offchain_prover_distinct_keys"][f"C{n}"] = matrix_prover(
                    n, **path
                )

        args = (
            "--strict-complete",
            "--eth-usd",
            "2000",
            "--l1-gwei",
            "30",
            "--l2-gwei",
            "0.1",
        )
        result = self.render(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.csv.read_bytes()
        self.assertNotIn(b"PENDING", output)
        self.bundle["schemes"][SCHEMES[-1]]["direct_2sig"]["verify_ms"] = None
        result = self.render(*args)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("1 PENDING cells", result.stderr)
        self.assertIn(SCHEMES[-1], result.stderr)
        self.assertEqual(self.csv.read_bytes(), output)

    def test_output_rejects_traversal_env_symlinks_and_conflicting_targets(self):
        target = self.root / "real.csv"
        target.write_text("unchanged", encoding="utf-8")
        link = self.root / "link.csv"
        link.symlink_to(target)
        dangling = self.root / "dangling.csv"
        dangling.symlink_to(self.root / "missing.csv")
        directory_link = self.root / "linked-directory"
        directory_link.symlink_to(self.root, target_is_directory=True)
        for unsafe in (
            link,
            dangling,
            directory_link / "out.csv",
            self.root / "other" / ".." / "out.csv",
            self.root / ".env.matrix.csv",
            self.root / ".ENV-cache" / "out.csv",
            self.bundle_path,
            self.markdown,
        ):
            with self.subTest(unsafe=unsafe.name):
                result = self.render("--executive-matrix-csv", unsafe)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.markdown.exists())
        self.assertEqual(target.read_text(encoding="utf-8"), "unchanged")

    def test_empty_pubkey_digests_cannot_bypass_null_soundness_bits(self):
        bundle = with_cell(
            "offchain_prover_distinct_keys",
            prover(soundness_bits=None, pubkey_digests=[]),
        )
        errors = dossier.validate_bundle(bundle)
        self.assertTrue(any("soundness_bits" in e for e in errors), errors)

    def test_csv_and_markdown_escape_untrusted_cells(self):
        for key, value in zip(SCHEMES, ("=1", "+1", "-1", "@test", "  =1", "<b>|x")):
            path = {"signing_path": "fast"} if key == "calendar-shrincs" else {}
            self.bundle["schemes"][key]["direct_1sig"] = direct(source=value, **path)
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        source = self.read_matrix()[MATRIX_DIRECT, "1-sig", "Source"]
        self.assertEqual(
            [source[key] for key in SCHEMES],
            ["'=1", "'+1", "'-1", "'@test", "'  =1", "<b>|x"],
        )
        self.assertIn("&#60;b&#62;&#124;x", self.markdown.read_text(encoding="utf-8"))
        for dangerous in ("\t1", "\r1", "\t=cmd", "  \tcmd", "  \rcmd", "\n=1"):
            with self.subTest(dangerous=dangerous):
                self.assertEqual(dossier._csv_cell(dangerous), "'" + dangerous)
        self.assertEqual(dossier._csv_cell("  normal"), "  normal")


if __name__ == "__main__":
    unittest.main()
