"""Offline tests for the pq-selection-dossier/1 schema adapter. No network access."""

import dataclasses
import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

import v1_schema_adapter as adapter
import v1_testnet_matrix as matrix
from test_v1_testnet_matrix import evidence, manifest, prover

SEPOLIA, BASE = 11_155_111, 84_532
SLH, LEAN, FALCON, MLDSA, CALENDAR, XMSS = (
    "slh-dsa-sha2-128s",
    "leansphincs-160",
    "falcon-512",
    "ml-dsa-65",
    "calendar-shrincs",
    "lean-xmss-poseidon2",
)
SCHEMES = (SLH, LEAN, FALCON, MLDSA, CALENDAR, XMSS)
CAPACITIES = ("C16", "C64", "C128", "C256", "C1024", "C4096", "C16384")
RENDERER_DEFAULT = Path(__file__).resolve().parents[2] / "scripts" / "render_pq_selection_dossier.py"
OFFCHAIN_REQUIRED = (
    "l0_s",
    "l1_s",
    "l2_s",
    "total_s",
    "peak_rss_mb",
    "proof_bytes",
    "soundness_bits",
    "artifact",
)


def annotated(regime="direct_1sig", chain=SEPOLIA, n=1, *, gas=1_004_029, size=7_888, rlp=None, **changes):
    """One evidence manifest row annotated for dossier conversion."""
    row = evidence(regime, chain, n, gas=gas, size=size, rlp=rlp)
    row.update(fork="osaka", exec_gas=500_000, source="testnet receipt")
    if regime.startswith("stark_"):
        row["proof_bytes"] = 7_856
    if regime == "stark_n2":
        row["capacity"] = "C16"
    row.update(changes)
    if row["scheme"] == CALENDAR:
        row.setdefault("signing_path", "fast")
    return row


def stats(median=100.0, runs=3):
    return {"min": median, "median": median, "p95": median, "max": median, "runs": runs}


def sample(total_s=100.0, l0_s=60.0, l1_s=25.0, l2_s=10.0, peak_rss_mb=2_147.483648,
           proof_bytes=103_993, *, evidence_dir="receipt.json.evidence/run-1"):
    digest = "a" * 64
    return {
        "l0_s": l0_s,
        "l1_s": l1_s,
        "l2_s": l2_s,
        "total_s": total_s,
        "peak_rss_mb": peak_rss_mb,
        "proof_bytes": proof_bytes,
        "l0_proof_bytes": 45_000 if proof_bytes is not None else None,
        "load_avg_1m": 0.5,
        "exit_code": 0,
        "stdout_sha256": digest,
        "stderr_sha256": digest,
        "artifact": {"sha256": digest, "files": [{"name": "manifest.bin", "bytes": 64, "sha256": digest}]}
        if proof_bytes is not None
        else None,
        "evidence_dir": evidence_dir,
    }


def unmeasured_entry(scheme):
    exp, st = adapter.SCHEME_META[scheme]
    return {
        "status": "UNMEASURED",
        "reason": "No measurement has been recorded.",
        "standard": "test",
        "stateful": st,
        "experimental": exp,
        "command": None,
        "command_source": None,
        "slot_count": None,
        "distinct_keys_count": None,
        "distinct_key_evidence": None,
        "pubkey_digests": None,
        "l0_s": None,
        "l1_s": None,
        "l2_s": None,
        "total_s": None,
        "peak_rss_mb": None,
        "proof_bytes": None,
        "l0_proof_bytes": None,
        "soundness_bits": None,
        "soundness_source": None,
        "missing": list(OFFCHAIN_REQUIRED),
        "samples": [],
    }


def measured_entry(scheme=SLH, slots=16, *, status="MEASURED", soundness_bits=101.578338,
                   peak_rss_mb=2_147.483648, proof_bytes=103_993, runs=3, total_median=3_000.0,
                   l1_s=600.0, l2_s=300.0, pubkey_digests=None, **changes):
    spec = adapter._builtin_bench_schemes().get(scheme)
    use_builtin = spec is not None and bool(spec.command) and slots == spec.slots
    default_command = (
        list(spec.command) if use_builtin else ["external-prover", "--slots", str(slots)]
    )
    default_source = "builtin" if use_builtin else "override"
    if (
        not use_builtin
        and pubkey_digests is None
        and "command_source" not in changes
        and "distinct_key_evidence" not in changes
        and slots > 1
    ):
        pubkey_digests = [f"{index:064x}" for index in range(slots)]
    if pubkey_digests is not None:
        ev_kind = "pubkey-digests"
    elif slots == 1 and default_source == "builtin":
        ev_kind = "single-slot"
    else:
        ev_kind = "prover-check"
    samples = [
        sample(
            total_s=total_median,
            l0_s=total_median * 0.6,
            l1_s=l1_s,
            l2_s=l2_s,
            peak_rss_mb=peak_rss_mb,
            proof_bytes=proof_bytes,
            evidence_dir=f"receipt.json.evidence/{scheme}/run-{index}",
        )
        for index in range(1, runs + 1)
    ]
    entry = {
        **unmeasured_entry(scheme),
        "status": status,
        "reason": None,
        "command": default_command,
        "command_source": default_source,
        "slot_count": slots,
        "distinct_keys_count": slots,
        "distinct_key_evidence": ev_kind,
        "pubkey_digests": pubkey_digests,
        "l0_s": stats(total_median * 0.6, runs),
        "l1_s": None if l1_s is None else stats(l1_s, runs),
        "l2_s": None if l2_s is None else stats(l2_s, runs),
        "total_s": stats(total_median, runs),
        "peak_rss_mb": peak_rss_mb,
        "proof_bytes": proof_bytes,
        "l0_proof_bytes": 45_000,
        "soundness_bits": soundness_bits,
        "soundness_source": "quorum/README.md, C16 composed classical Johnson estimate"
        if soundness_bits is not None
        else None,
        "missing": [] if status == "MEASURED" else ["l1_s", "l2_s", "proof_bytes", "soundness_bits", "artifact"],
        "samples": samples,
    }
    if status == "PARTIAL":
        entry["missing"] = [
            field for field in OFFCHAIN_REQUIRED
            if field != "artifact" and entry[field] is None
        ]
        if proof_bytes is None:
            entry["missing"].append("artifact")
    entry.update(changes)
    return entry


def offchain_receipt(**scheme_overrides):
    schemes = {name: unmeasured_entry(name) for name in SCHEMES}
    schemes.update(scheme_overrides)
    return {
        "schema_version": "pq-stark-prover.offchain-bench.v1",
        "recorded_utc": "2026-12-24T09:00:00Z",
        "host": {
            "cpu_model": "Apple M3 Max",
            "logical_cores": 14,
            "os": "Darwin",
            "os_release": "24.0.0",
            "arch": "arm64",
            "ram_gib": 36.0,
        },
        "git_sha": "0" * 39 + "1",
        "git_dirty": False,
        "schemes": schemes,
    }


def adapt(*rows, bench=None, release="v1.0.0", **kwargs):
    ev = manifest(*rows) if rows else None
    return adapter.adapt(ev, release, bench, **kwargs)


def load_renderer():
    path = Path(os.environ["PQ_DOSSIER_RENDERER"]) if "PQ_DOSSIER_RENDERER" in os.environ else RENDERER_DEFAULT
    if not path.is_file():
        return None
    import sys

    spec = importlib.util.spec_from_file_location("render_pq_selection_dossier", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class AdapterCase(unittest.TestCase):
    def reject(self, pattern, *rows, bench=None, **kwargs):
        with self.assertRaisesRegex(ValueError, pattern):
            adapt(*rows, bench=bench, **kwargs)


class OnChainEvidenceTests(AdapterCase):
    def test_all_six_schemes_emit_canonical_dossier_shape(self):
        self.assertEqual(tuple(matrix.SCHEMES), SCHEMES)
        rows = [annotated(n=i + 1, scheme=scheme) for i, scheme in enumerate(SCHEMES)]
        bench = offchain_receipt(
            **{
                SLH: measured_entry(SLH, slots=16),
                LEAN: measured_entry(
                    LEAN, slots=1, status="PARTIAL", soundness_bits=None, proof_bytes=None, l1_s=None, l2_s=None
                ),
            }
        )
        dossier, notes = adapter.adapt_with_notes(manifest(*rows), "v1.0.0", bench)
        self.assertEqual(set(dossier), {"schema", "release", "schemes"})
        self.assertEqual(dossier["schema"], "pq-selection-dossier/1")
        self.assertEqual(dossier["release"], "v1.0.0")
        self.assertEqual(tuple(dossier["schemes"]), SCHEMES)
        for scheme in SCHEMES:
            entry = dossier["schemes"][scheme]
            self.assertEqual(
                set(entry),
                {
                    "experimental",
                    "stateful",
                    "direct_1sig",
                    "direct_2sig",
                    "stark_l2",
                    "offchain_prover_distinct_keys",
                    "testnet_receipts",
                },
            )
            self.assertIsNone(entry["direct_1sig"])
            self.assertIsNone(entry["direct_2sig"])
            self.assertEqual(set(entry["stark_l2"]), set(CAPACITIES))
            self.assertEqual(set(entry["stark_l2"].values()), {None})
            self.assertEqual(len(entry["testnet_receipts"]), 1)
        self.assertTrue(dossier["schemes"][CALENDAR]["experimental"])
        self.assertTrue(dossier["schemes"][CALENDAR]["stateful"])
        self.assertFalse(dossier["schemes"][XMSS]["experimental"])
        self.assertTrue(dossier["schemes"][XMSS]["stateful"])
        self.assertIsNotNone(dossier["schemes"][SLH]["offchain_prover_distinct_keys"]["C16"])
        self.assertEqual(set(dossier["schemes"][LEAN]["offchain_prover_distinct_keys"].values()), {None})
        self.assertTrue(any("leansphincs-160" in note and "slot_count 1" in note for note in notes))

    def test_receipt_shape_and_minimal_rpc_receipt(self):
        row = annotated(chain=BASE, l1FeeWei=7)
        receipt = adapt(row)["schemes"][SLH]["testnet_receipts"][0]
        self.assertEqual(
            receipt,
            {
                "path": "direct_1sig",
                "capacity": None,
                "chain_id": BASE,
                "tx_hash": row["txHash"],
                "fork": "osaka",
                "tx_gas_eip7623": 1_004_029,
                "exec_gas": 500_000,
                "wire_bytes": 8_004,
                "rpc_receipt": {
                    "transactionHash": row["txHash"],
                    "gasUsed": hex(1_004_029),
                    "status": "0x1",
                    "blockNumber": hex(101),
                    "to": row["to"],
                },
                "source": "testnet receipt",
            },
        )

    def test_embedded_rpc_receipt_is_validated_and_preserved(self):
        raw_rpc = {
            "transactionHash": f"0x{1:064x}",
            "gasUsed": hex(1_004_029),
            "status": "0x1",
            "blockHash": "0x" + "ef" * 32,
            "blockNumber": "0x65",
            "to": annotated()["to"].upper().replace("0X", "0x"),
        }
        receipt = adapt(annotated(rpc_receipt=raw_rpc))["schemes"][SLH]["testnet_receipts"][0]
        self.assertEqual(receipt["rpc_receipt"], raw_rpc)
        self.reject("status must be 0x1", annotated(rpc_receipt={**raw_rpc, "status": "0x0"}))
        self.reject("does not match txHash", annotated(rpc_receipt={**raw_rpc, "transactionHash": f"0x{2:064x}"}))
        self.reject("does not match gasUsed", annotated(rpc_receipt={**raw_rpc, "gasUsed": "0x1"}))
        self.reject("does not match blockNumber", annotated(rpc_receipt={**raw_rpc, "blockNumber": "0x66"}))
        self.reject("does not match to", annotated(rpc_receipt={**raw_rpc, "to": "0x" + "12" * 20}))
        self.reject("non-finite", annotated(rpc_receipt={**raw_rpc, "extra": float("nan")}))

    def test_exec_gas_null_allowed_and_intrinsic_floor_checked(self):
        receipt = adapt(annotated(exec_gas=None))["schemes"][SLH]["testnet_receipts"][0]
        self.assertIsNone(receipt["exec_gas"])
        row = annotated()
        del row["exec_gas"]
        self.reject("missing exec_gas", row)
        self.reject("intrinsic gas", annotated(exec_gas=1_004_029 - 20_999))
        self.reject("EIP-7825 cap", annotated(gas=16_777_217, fork="osaka"))
        included = adapt(annotated(gas=16_777_216))["schemes"][SLH]["testnet_receipts"][0]
        self.assertEqual(included["tx_gas_eip7623"], 16_777_216)
        self.assertEqual(
            adapt(annotated(gas=16_777_217, fork="prague"))["schemes"][SLH]["testnet_receipts"][0]["fork"],
            "prague",
        )

    def test_wire_bytes_and_proof_bytes_rules(self):
        self.reject("must exceed proof_bytes", annotated("stark_n16", proof_bytes=8_004))
        self.reject("must exceed proof_bytes", annotated(proof_bytes=8_005))
        self.reject("proof_bytes", annotated("stark_n16", proof_bytes=None))
        self.reject("wire_bytes must equal rlpBytes", annotated(wire_bytes=7_856))
        receipt = adapt(annotated("stark_n16", proof_bytes=7_856))["schemes"][SLH]["testnet_receipts"][0]
        self.assertNotIn("proof_bytes", receipt)
        self.assertEqual(receipt["wire_bytes"], 8_004)
        self.assertEqual(receipt["capacity"], "C16")

    def test_stark_n2_and_merge_capacities(self):
        row_n2 = annotated("stark_n2", n=1)
        del row_n2["capacity"]
        self.reject("capacity", row_n2)
        receipt_n2 = adapt(annotated("stark_n2", n=1, capacity="C16"))["schemes"][SLH]["testnet_receipts"][0]
        self.assertEqual((receipt_n2["path"], receipt_n2["capacity"]), ("stark_l2", "C16"))
        both = adapt(
            annotated("stark_n2", n=1, capacity="C16"),
            annotated("stark_n16", n=2, gas=10_000_000, size=103_800, proof_bytes=103_000),
        )["schemes"][SLH]["testnet_receipts"]
        self.assertEqual(len(both), 2)
        self.assertEqual([(r["path"], r["capacity"]) for r in both], [("stark_l2", "C16"), ("stark_l2", "C16")])
        for signers, tier in (
            (256, "C256"),
            (257, "C1024"),
            (1_024, "C1024"),
            (1_025, "C4096"),
            (4_096, "C4096"),
            (4_097, "C16384"),
            (16_384, "C16384"),
        ):
            with self.subTest(signers=signers):
                r = adapt(annotated("stark_merge_256plus", signers=signers))["schemes"][SLH]["testnet_receipts"][0]
                self.assertEqual((r["path"], r["capacity"]), ("stark_l2", tier))
        self.reject("largest merge capacity", annotated("stark_merge_256plus", signers=16_385))

    def test_calendar_signing_path_and_legacy_alias(self):
        row = annotated(scheme=CALENDAR)
        del row["signing_path"]
        self.reject("signing_path", row)
        self.reject("signing_path", annotated(scheme=CALENDAR, signing_path="mixed"))
        self.assertEqual(
            adapt(annotated("stark_n16", scheme=CALENDAR, signing_path="mixed"))["schemes"][CALENDAR][
                "testnet_receipts"
            ][0]["signing_path"],
            "mixed",
        )
        self.reject("only valid for calendar-shrincs", annotated(signing_path="fast"))
        self.reject("only valid for calendar-shrincs", annotated(signing_path=None))
        self.reject("use lean-xmss-poseidon2", annotated(scheme="lean-xmss-poseidon"))
        with self.assertRaisesRegex(ValueError, "scheme must be one of"):
            matrix.validate_manifest(manifest(evidence(scheme="lean-xmss-poseidon")))

    def test_repeated_witness_rejected_by_default_or_dropped_with_flag(self):
        repeated = evidence("stark_n16", n=2, fixture_mode="repeated_witness", distinctKeys=False)
        self.reject("repeated_witness", annotated(n=1), repeated)
        dossier, notes = adapter.adapt_with_notes(
            manifest(annotated(n=1), repeated), "v1.0.0", drop_repeated_witness=True
        )
        self.assertEqual(len(dossier["schemes"][SLH]["testnet_receipts"]), 1)
        self.assertTrue(any("omitted 1 repeated_witness" in note for note in notes))
        self.reject(
            "used twice",
            {**repeated, "txHash": annotated(n=1)["txHash"]},
            annotated(n=1),
            drop_repeated_witness=True,
        )

    def test_placeholder_hash_fork_and_duplicates_rejected(self):
        self.reject("placeholder txHash", annotated(txHash="0x" + "a" * 64))
        self.reject("fork", annotated(fork="cancun"))
        self.reject("used twice", annotated(n=1), annotated("direct_2sig", n=1))
        self.reject(
            "used twice",
            annotated(txHash="0x" + "a1" * 32),
            annotated("direct_2sig", chain=BASE, txHash="0x" + "A1" * 32),
        )
        self.reject("duplicate measurement slot", annotated(n=1), annotated(n=2))
        self.reject("release must be v1.0.0", annotated(), release="v2.0.0")

    def test_unknown_evidence_fields_and_non_integer_measurements_are_rejected(self):
        self.reject("unknown fields.*execGas", annotated(execGas=500_000))
        with self.assertRaisesRegex(ValueError, "evidence:.*unknown fields"):
            adapter.adapt({**manifest(annotated()), "extra": True})
        for field in ("gasUsed", "wire_bytes", "exec_gas", "proof_bytes", "status", "txType"):
            with self.subTest(field=field):
                self.reject(field, annotated(**{field: True}))
        for value in (0, -1, 21_000.0, float("nan"), float("inf")):
            with self.subTest(value=value):
                self.reject("exec_gas", annotated(exec_gas=value))

    def test_public_provenance_rejects_private_identifiers(self):
        row = annotated()
        raw_rpc = adapt(row)["schemes"][SLH]["testnet_receipts"][0]["rpc_receipt"]
        private_values = ("/" + "Users" + "/operator/project", "D" + "-42", "F" + "-19", "GPT" + "-5")
        for value in private_values:
            with self.subTest(value=value):
                self.reject("local path or internal identifier", annotated(source=value))
                rpc = {**raw_rpc, "metadata": [{"annotation": value}]}
                self.reject("local path or internal identifier", annotated(rpc_receipt=rpc))
                bench = offchain_receipt(**{SLH: measured_entry(SLH, soundness_source=value)})
                self.reject("local path or internal identifier", bench=bench)
        run = {
            "scheme": SLH, "fixture_mode": "distinct_keys", "approvals": 16, "distinct_keys": 16,
            "hardware": "arm64 " + " ".join(private_values),
        }
        report = matrix.render(manifest(), prover(run))
        self.assertIn("arm64 redacted redacted redacted redacted", report)


class OffChainReceiptTests(AdapterCase):
    def test_decimal_peak_rss_mb_is_preserved_without_rescaling(self):
        bench = offchain_receipt(**{SLH: measured_entry(SLH, peak_rss_mb=2_147.483648, total_median=3_000.0)})
        cell = adapt(bench=bench)["schemes"][SLH]["offchain_prover_distinct_keys"]["C16"]
        self.assertEqual(
            cell,
            {
                "source": "offchain-bench 000000000000 2026-12-24T09:00:00Z; "
                "quorum/README.md, C16 composed classical Johnson estimate",
                "soundness_bits": 101.578338,
                "signature_verification": "in_proof",
                "distinct_keys": 16,
                "runs": 3,
                "hardware": "Apple M3 Max, 14 cores, 36.0 GiB RAM, Darwin/arm64",
                "prover_median_s": 3_000.0,
                "peak_rss_mb": 2_147.483648,
            },
        )

    def test_rejects_mismatched_keys_unit_overflow_and_legacy_shape(self):
        self.reject(
            "missing",
            bench={"schema_version": "pq-stark-prover.offchain-bench.v1", "results": []},
        )
        self.reject(
            "distinct_keys_count",
            bench=offchain_receipt(**{SLH: measured_entry(SLH, distinct_keys_count=15)}),
        )
        self.reject(
            "duplicate pubkey digest",
            bench=offchain_receipt(
                **{SLH: measured_entry(SLH, pubkey_digests=["b" * 64] * 16)}
            ),
        )
        self.reject(
            "exceeds host RAM",
            bench=offchain_receipt(**{SLH: measured_entry(SLH, peak_rss_mb=1_000_000.0)}),
        )
        entry = measured_entry(SLH)
        entry["samples"][0]["peak_rss_mb"] = 2_500.0
        self.reject("does not match max sample", bench=offchain_receipt(**{SLH: entry}))

    def test_offchain_rejects_noncanonical_schemes_unknown_fields_and_bad_numbers(self):
        bench = offchain_receipt()
        bench["schemes"]["lean-xmss-poseidon"] = bench["schemes"].pop(XMSS)
        self.reject("use lean-xmss-poseidon2", bench=bench)
        self.reject("unknown fields.*extra", bench=offchain_receipt(**{SLH: measured_entry(extra=1)}))
        entry = measured_entry()
        entry["samples"][0]["extra"] = 1
        self.reject("sample 1:.*unknown fields.*extra", bench=offchain_receipt(**{SLH: entry}))
        for field in ("peak_rss_mb", "soundness_bits"):
            for value in (True, 0, -0.5, float("nan"), float("inf"), float("-inf")):
                with self.subTest(field=field, value=value):
                    bad_entry = measured_entry(**{field: value})
                    self.reject(field, bench=offchain_receipt(**{SLH: bad_entry}))

    def test_offchain_summaries_match_successful_samples(self):
        entry = measured_entry()
        entry["total_s"] = stats(median=1_000.0)
        self.reject("total_s does not match the samples", bench=offchain_receipt(**{SLH: entry}))
        entry = measured_entry()
        entry["samples"][0]["evidence_dir"] = entry["samples"][1]["evidence_dir"]
        self.reject("samples share an evidence_dir", bench=offchain_receipt(**{SLH: entry}))
        for exit_code in (1, False):
            with self.subTest(exit_code=exit_code):
                entry = measured_entry()
                entry["samples"][0]["exit_code"] = exit_code
                self.reject("exit_code must be 0", bench=offchain_receipt(**{SLH: entry}))
        for value in (True, 0, -0.5, float("nan"), float("inf")):
            with self.subTest(total_s=value):
                entry = measured_entry()
                entry["samples"][0]["total_s"] = value
                self.reject("sample 1: total_s", bench=offchain_receipt(**{SLH: entry}))

    def test_repeat_flags_in_the_recorded_command_are_rejected(self):
        # The dossier keeps the key count but drops the command, so a repeated
        # witness has to be refused here.
        digests = [f"{index:064x}" for index in range(16)]
        for command in (
            ["prover", "--repeat"],
            ["prover", "--repeat=16"],
            ["prover", "--repeat", "16"],
            ["prover", "--repeat-witness"],
            ["prover", "--repeat_witness", "16"],
            ["sh", "-c", "prover --slots 16 --repeat-witness"],
            ["sh", "-c", "prover --repeat|tee out"],
            ["sh", "-c", "prover --repeat;true"],
            ["sh", "-c", "(prover --repeat)"],
        ):
            for source in ("builtin", "override"):
                with self.subTest(command=command, source=source):
                    entry = measured_entry(
                        SLH, pubkey_digests=digests, command=command, command_source=source
                    )
                    self.reject("--repeat flag", bench=offchain_receipt(**{SLH: entry}))
        harmless = measured_entry(
            SLH,
            pubkey_digests=digests,
            command=["prover", "--repeatable", "--no-repeat"],
            command_source="override",
        )
        self.assertIn("C16", adapt(bench=offchain_receipt(**{SLH: harmless}))["schemes"][SLH][
            "offchain_prover_distinct_keys"
        ])

    def test_builtin_command_and_slots_must_match_registry(self):
        # An external command cannot skip pubkey_digests by labelling itself builtin.
        spoofed = measured_entry(
            SLH, command=["external-prover", "--slots", "16"], command_source="builtin"
        )
        self.reject(
            "builtin command differs from the registry",
            bench=offchain_receipt(**{SLH: spoofed}),
        )
        # Slot count must also match the registry for builtin entries.
        wrong_slots = measured_entry(
            SLH,
            slots=64,
            command=list(adapter._builtin_bench_schemes()[SLH].command),
            command_source="builtin",
            pubkey_digests=None,
            distinct_key_evidence="prover-check",
        )
        self.reject(
            "builtin slot_count 64 differs from registry",
            bench=offchain_receipt(**{SLH: wrong_slots}),
        )
        # CALENDAR now has a builtin command; a spoofed one must be rejected.
        no_builtin = measured_entry(
            CALENDAR,
            slots=16,
            command=["calendar-prover", "--slots", "16"],
            command_source="builtin",
            pubkey_digests=None,
            distinct_key_evidence="prover-check",
        )
        self.reject(
            "builtin command differs from the registry",
            bench=offchain_receipt(**{CALENDAR: no_builtin}),
        )
        # Schemes without a builtin command cannot claim command_source == "builtin".
        schemes = dict(adapter._builtin_bench_schemes())
        schemes[CALENDAR] = dataclasses.replace(schemes[CALENDAR], command=(), blocker="mock")
        with patch.object(adapter, "_builtin_bench_schemes", return_value=schemes):
            self.reject(
                "scheme has no builtin prover command in the registry",
                bench=offchain_receipt(**{CALENDAR: no_builtin}),
            )

    def test_multi_slot_override_needs_key_digests(self):
        override = {"command": ["external-prover", "--slots", "16"], "command_source": "override"}
        # An external prover's own count is not evidence of sixteen distinct keys.
        counted = measured_entry(SLH, **override)
        self.assertEqual(counted["distinct_key_evidence"], "prover-check")
        self.reject(
            "a multi-slot override must list pubkey_digests",
            bench=offchain_receipt(**{SLH: counted}),
        )
        digests = [f"{index:064x}" for index in range(16)]
        listed = measured_entry(SLH, pubkey_digests=digests, **override)
        cell = adapt(bench=offchain_receipt(**{SLH: listed}))["schemes"][SLH][
            "offchain_prover_distinct_keys"
        ]["C16"]
        self.assertEqual(cell["distinct_keys"], 16)
        single = measured_entry(
            LEAN, slots=1, status="PARTIAL", soundness_bits=None, proof_bytes=None,
            l1_s=None, l2_s=None, **override,
        )
        self.assertEqual(single["distinct_key_evidence"], "single-slot")
        self.reject("an override must report its key count", bench=offchain_receipt(**{LEAN: single}))

    def test_command_metadata_is_required_on_measured_entries(self):
        for changes, pattern in (
            ({"command": None}, "command must be a non-empty list of strings"),
            ({"command": []}, "command must be a non-empty list of strings"),
            ({"command": "quorum-prover bench"}, "command must be a non-empty list of strings"),
            ({"command": ["quorum-prover", 16]}, "command must be a non-empty list of strings"),
            ({"command_source": None}, "command_source must be one of builtin, override"),
            ({"command_source": "manual"}, "command_source must be one of builtin, override"),
            ({"command_source": ["override"]}, "command_source must be one of builtin, override"),
        ):
            with self.subTest(changes=changes):
                entry = measured_entry(SLH, **changes)
                self.reject(pattern, bench=offchain_receipt(**{SLH: entry}))

    def test_even_sample_median_accepts_legacy_rounding(self):
        entry = measured_entry(runs=2)
        entry["samples"][0]["total_s"] = 3_000.0000012
        entry["samples"][1]["total_s"] = 3_000.0000026
        entry["total_s"] = {
            "runs": 2, "min": 3_000.0000012, "median": 3_000.000002,
            "p95": 3_000.0000026, "max": 3_000.0000026,
        }
        cell = adapt(bench=offchain_receipt(**{SLH: entry}))["schemes"][SLH]["offchain_prover_distinct_keys"]["C16"]
        self.assertEqual(cell["prover_median_s"], 3_000.000002)

    def test_partial_runs_cannot_be_promoted_by_status_or_verification_override(self):
        entry = measured_entry(status="PARTIAL", l2_s=None, proof_bytes=None)
        bench = offchain_receipt(**{SLH: entry})
        self.reject("status is PARTIAL", bench=bench, signature_verification={SLH: "external"})
        entry["status"] = "MEASURED"
        self.reject("status must be PARTIAL", bench=bench)

    def test_calendar_offchain_requires_scoped_signing_path_in_mixed_receipt(self):
        bench = offchain_receipt(**{SLH: measured_entry(SLH), CALENDAR: measured_entry(CALENDAR)})
        self.reject("signing_path", bench=bench)
        schemes = adapt(bench=bench, calendar_signing_path="mixed")["schemes"]
        self.assertEqual(schemes[CALENDAR]["offchain_prover_distinct_keys"]["C16"]["signing_path"], "mixed")
        self.assertNotIn("signing_path", schemes[SLH]["offchain_prover_distinct_keys"]["C16"])

    def test_only_partial_l0_offchain_without_evidence_fails_closed(self):
        bench = offchain_receipt(
            **{
                LEAN: measured_entry(
                    LEAN, slots=1, status="PARTIAL", soundness_bits=None, proof_bytes=None, l1_s=None, l2_s=None
                )
            }
        )
        self.reject("no measurements to convert", bench=bench)

    def test_renderer_round_trip_if_available(self):
        renderer = load_renderer()
        if renderer is None:
            self.skipTest("render_pq_selection_dossier.py not present on this branch")
        rows = [
            annotated("direct_1sig", SEPOLIA, n=1, scheme=SLH),
            annotated("direct_2sig", BASE, n=2, scheme=SLH, l1FeeWei=7),
            annotated("stark_n16", SEPOLIA, n=3, scheme=SLH, gas=10_000_000, size=103_800, proof_bytes=103_000),
            annotated("direct_1sig", SEPOLIA, n=4, scheme=CALENDAR, signing_path="fast"),
            annotated("stark_merge_256plus", SEPOLIA, n=5, scheme=XMSS, signers=256, gas=6_000_000, size=100_000, proof_bytes=99_000),
        ]
        bench = offchain_receipt(**{SLH: measured_entry(SLH), CALENDAR: measured_entry(CALENDAR)})
        dossier = adapt(*rows, bench=bench, calendar_signing_path="mixed")
        errors = renderer.validate_bundle(dossier)
        self.assertEqual(errors, [])
        rendered = renderer.render_dossier(dossier)
        self.assertIn("Post-quantum signature selection dossier (`v1.0.0`)", rendered)
        self.assertIn("2147.483648", rendered)
        self.assertIn("101.578338", rendered)


class CommandTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.out = self.root / "dossier.json"

    def save(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def fails(self, arguments, pattern):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            adapter.main(arguments)
        self.assertEqual(caught.exception.code, 2)
        self.assertRegex(err.getvalue(), pattern)
        self.assertNotIn("Traceback", err.getvalue())

    def test_writes_dossier_and_preserves_inputs_on_error(self):
        ev = self.save("m.json", manifest(annotated()))
        off = self.save("bench.json", offchain_receipt(**{SLH: measured_entry(SLH)}))
        self.assertEqual(
            adapter.main(["--evidence", ev, "--offchain", off, "--release", "v1.0.0", "--out", str(self.out)]),
            0,
        )
        dossier = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(dossier["schema"], "pq-selection-dossier/1")
        self.assertEqual(dossier["schemes"][SLH]["testnet_receipts"][0]["wire_bytes"], 8_004)
        self.assertEqual(
            dossier["schemes"][SLH]["offchain_prover_distinct_keys"]["C16"]["peak_rss_mb"],
            2_147.483648,
        )

        bad_ev = self.save("bad.json", manifest(annotated(gas=16_777_217, fork="osaka")))
        self.fails(["--evidence", bad_ev, "--out", str(self.root / "bad-out.json")], "EIP-7825")
        self.assertFalse((self.root / "bad-out.json").exists())
        original = Path(ev).read_bytes()
        self.fails(["--evidence", ev, "--out", ev], "output must differ")
        self.assertEqual(Path(ev).read_bytes(), original)

    def test_rejects_null_inputs_and_invalid_json_with_exit_two(self):
        ev = self.save("evidence.json", manifest(annotated()))
        off = self.save("null.json", None)
        self.fails(["--evidence", ev, "--offchain", off, "--out", str(self.out)], "offchain receipt must be an object")
        for raw, diagnostic in (
            ('{"rows":[],"rows":[]}', "duplicate JSON field"),
            ('{"x":NaN}', "non-finite number"),
            ('{"x":1e999}', "non-finite number"),
        ):
            with self.subTest(raw=raw):
                Path(ev).write_text(raw, encoding="utf-8")
                self.fails(["--evidence", ev, "--out", str(self.out)], diagnostic)
        self.assertFalse(self.out.exists())

    def test_enforces_renderer_byte_limit_before_replacing_output(self):
        row = annotated(source="Données de test")
        ev = self.save("evidence.json", manifest(row))
        args = ["--evidence", ev, "--out", str(self.out)]
        encoded = adapter.dossier_json(adapt(row)).encode("utf-8")
        with patch.object(adapter, "MAX_DOSSIER_BYTES", len(encoded)):
            self.assertEqual(adapter.main(args), 0)
        self.assertEqual(self.out.read_bytes(), encoded)
        with patch.object(adapter, "MAX_DOSSIER_BYTES", len(encoded) - 1):
            self.fails(args, "dossier exceeds renderer limit")
        self.assertEqual(self.out.read_bytes(), encoded)


if __name__ == "__main__":
    unittest.main()
