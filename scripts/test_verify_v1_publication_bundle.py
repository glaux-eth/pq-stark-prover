"""Network-free tests for the v1 publication gate and its producer schemas."""

import copy
import hashlib
import importlib
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from scripts import verify_v1_publication_bundle as gate

runner = importlib.import_module("run_v1_testnet_campaign")

SINGLE = gate.capacity.SINGLE_L2
MERGE = gate.capacity.MERGE_L2
SEPOLIA = gate.matrix.SEPOLIA
PRICES = {"eth_usd": None, "l1_gwei": [1.0], "l2_gwei": [0.1]}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (gate.encode(document) + "\n").encode()
    path.write_bytes(raw)
    return digest(raw), len(raw)


def rows(items, **fields):
    return {"schema_version": 1, "rows": items, **fields}


def policy(n):
    return ((1 << 248) | (7 << 232) | (16 << 224) | (n << 160) | (1 << 96)).to_bytes(32, "big")


def deployments(chain, *, optional_roles=()):
    contracts = []
    for index, (role, contract) in enumerate(gate.ROLES.items(), 1):
        code = bytes((0x60, index, 0x00))
        contracts.append({
            "role": role, "address": gate.deploy.checksum_address(f"0x{index:040x}"),
            "codehash": "0x" + gate.deploy.keccak256(code).hex(),
            "runtime_size_bytes": len(code), "depends_on": list(contract.dependencies),
        })
    for index, role in enumerate(optional_roles, len(contracts) + 1):
        contracts.append({
            "role": role, "address": gate.deploy.checksum_address(f"0x{index:040x}"),
            "codehash": "0x" + gate.deploy.keccak256(bytes((0x60, index, 0x00))).hex(),
            "runtime_size_bytes": 3, "depends_on": [],
        })
    return {"schema_version": 1, "chain_id": chain, "contracts": contracts, "block_number": 10}


def model(scheme, verifier, size, zeros):
    maximum = 16 if verifier == SINGLE else 1024
    return {
        "scheme": scheme, "id": verifier, "verifier": verifier, "payload_mode": "root_commitment",
        "min_n": 16 if verifier == SINGLE else 256, "max_n": maximum,
        "fixed_proof_bytes": size, "fixed_calldata_overhead_bytes": 0, "fixed_zero_bytes": zeros,
        "per_tx_header_bytes": 0, "per_tx_zero_bytes": 0, "fixed_exec_gas": 10_000,
        "per_tx_exec_gas": 0 if verifier == SINGLE else 50_000,
    }


def refresh_campaign(root, *, capacity_report=True):
    names = ("direct", "stark", "offchain")
    if (root / "receipts.json").exists():
        names += ("receipts",)
    if capacity_report:
        source = {key: json.loads((root / f"{key}.json").read_bytes()) for key in names}
        digests = {key: digest((root / f"{key}.json").read_bytes()) for key in names}
        write(root / "capacity.json", gate.capacity.build_report(source, digests, PRICES))
    path = root / "campaign_manifest.json"
    manifest = json.loads(path.read_bytes())
    manifest["artifacts"] = {
        file.relative_to(root).as_posix(): digest(file.read_bytes())
        for file in sorted(root.rglob("*.json")) if file != path
    }
    write(path, manifest)


def add_prover_sample(directory, document, scheme, n, verifier):
    location = f"prover_n{n}.json.evidence/{scheme}/run-1"
    profile = {"verifier": verifier, "model_id": verifier,
               "signature_verification": "external" if verifier == MERGE else "in_proof"}
    if scheme == "calendar-shrincs":
        profile["signing_path"] = "fast"
    metric = {"cpu_s": 1.5, "verify_ms": 2, "johnson_bits": 100, "conjectured_bits": 120,
              **profile}
    hash_value, size = write(directory / location / "artifacts/metrics.json", metric)
    files = [{"name": "metrics.json", "bytes": size, "sha256": hash_value}]
    sample = {
        "l0_s": 0.1, "l1_s": 0.2, "l2_s": 0.3, "total_s": 2,
        "peak_rss_mb": 80, "proof_bytes": 128, "l0_proof_bytes": 100,
        "load_avg_1m": 0.5, "exit_code": 0, "stdout_sha256": digest(b"stdout"),
        "stderr_sha256": digest(b"stderr"), "evidence_dir": location,
        "artifact": {"files": files, "sha256": gate.offchain.manifest_sha256(files)},
    }
    pubkeys = [digest(f"{scheme}-{key}".encode()) for key in range(n)]
    report = gate.offchain.Report(
        slot_count=n, distinct_keys_count=n, evidence="pubkey-digests",
        l0_s=0.1, l1_s=0.2, l2_s=0.3, proof_bytes=128, l0_proof_bytes=100,
        soundness_bits=100, soundness_source="reported by the prover", pubkey_digests=pubkeys,
    )
    document["schemes"][scheme] = gate.offchain.build_entry(
        scheme, ["./quorum/benchmarks/v1/bench", "prove", "--scheme", scheme, "--n", str(n)],
        "override", [report], [sample],
    )
    return profile


def make_fixture(root, *, preflight=False):
    directory = root / "campaign"
    optional_roles = ("fp4-compact128", "fp3-quorum") if preflight else ()
    manifest = deployments(SEPOLIA, optional_roles=optional_roles)
    write(root / "manifest.json", manifest)
    write(root / "build.json", manifest)
    deployed = {row["role"]: row for row in manifest["contracts"]}
    direct, stark, models, timings, cpu, raw = [], [], [], [], [], []
    host = {"cpu_model": "Fixture CPU", "logical_cores": 4, "os": "Darwin",
            "os_release": "fixture", "arch": "arm64", "ram_gib": 16}
    prover = {n: gate.offchain.new_receipt(host, ("1" * 40, False)) for n in (16, 256)}
    for scheme in gate.SCHEMES:
        for regime, n in (("direct_1sig", 1), ("direct_2sig", 2),
                          ("stark_n16", 16), ("stark_merge_256plus", 256)):
            if n == 256:
                calldata = gate.matrix.MERGE_PROOF_SELECTOR + (bytes(31) + b"\x01").hex() + "ab" * 64
                role = gate.deploy.MERGE_VERIFIER
            else:
                calldata = gate.matrix.QUORUM_SELECTOR + "ab" * 64 + policy(n).hex() + "cd" * 32
                component = gate.deploy.DIRECT_ADAPTER if n <= 2 else gate.deploy.L2_ADAPTER
                role = gate.deploy.role(scheme, component)
            if preflight and n == 16 and scheme == "slh-dsa-sha2-128s":
                calldata = gate.matrix.QUORUM_PROOF_SELECTOR + "ab" * 32 + policy(n).hex() + "cd" * 32
                role = "fp4-compact128"
            if preflight and n == 16 and scheme == "falcon-512":
                calldata += "cd" * gate.matrix.GOSSIP_LIMIT
            template = {"scheme": scheme, "regime": regime, "contract_name": role,
                        "calldata_hex": calldata, "fixture_mode": "distinct_keys", "distinctKeys": True,
                        "successCheck": "returns_true", "signers": n,
                        "exec_gas": 10_000 if n < 256 else 10_000 + 50_000 * n}
            if preflight:
                # Exercise the optional role's Solidity-name alias as a campaign target.
                if role in optional_roles:
                    template["contract_name"] = gate.ROLE_NAMES[role]
                write(root / "fixtures" / f"{scheme}-{regime}.json", template)
            parsed, _ = runner.parse_fixture(template)
            deployment = deployed[role]
            call = {
                "scheme": scheme, "n": n, "calldata_bytes": parsed["calldataBytes"],
                "zero_bytes": parsed["zeroBytes"], "code_hash": deployment["codehash"],
                "exec_gas": template["exec_gas"],
            }
            call["tx_gas"] = gate.capacity.eip7623(
                call["exec_gas"], call["calldata_bytes"], call["zero_bytes"],
            )["tx_gas"]
            target = runner.Deployment(deployment["address"].lower(), deployment["codehash"], 3, "latest")
            item = runner.make_item(parsed, call["exec_gas"], target, SEPOLIA, 100, 1,
                                    allow_over_128kib_builder=preflight)
            raw.append(runner.receipt_row(item, f"0x{len(raw) + 1:064x}", call["tx_gas"], 20,
                                          bytes(call["calldata_bytes"] + 100), codeBytes=3))
            if n <= 2:
                direct.append(call)
                timings.append({"scheme": scheme, "regime": "direct", "n": n, "distinct_keys": n,
                                "sign_ms": 2, "verify_ms": 1})
                continue
            verifier = SINGLE if n == 16 else MERGE
            call.update(verifier=verifier, model_id=verifier)
            stark.append(call)
            models.append(model(scheme, verifier, call["calldata_bytes"], call["zero_bytes"]))
            profile = add_prover_sample(directory, prover[n], scheme, n, verifier)
            timings.append({"scheme": scheme, "regime": "stark", "n": n, "distinct_keys": n,
                            "verify_ms": 2, "johnson_bits": 100, "conjectured_bits": 120,
                            "peak_rss_mb": 80, "prover_wall_s": 2, "model_id": verifier,
                            "verifier": verifier})
            cpu.append({"scheme": scheme, "n": n, "runs": 1, "median_cpu_s": 1.5,
                        "peak_rss_mb": 80, **profile})
    if preflight:
        for n in set(gate.suite.SWEEP) - prover.keys():
            prover[n] = gate.offchain.new_receipt(host, ("1" * 40, False))
            for scheme in gate.SCHEMES:
                add_prover_sample(directory, prover[n], scheme, n, SINGLE if n <= 128 else MERGE)
    for n, document in sorted(prover.items()):
        document["recorded_utc"] = "2026-01-01T00:00:00Z"
        receipt_hash, _ = write(directory / f"prover_n{n}.json", document)
        for timing in timings:
            if timing["regime"] == "stark" and timing["n"] == n:
                timing["source_sha256"] = receipt_hash
    write(root / "receipts.json", runner.receipt_bundle(raw))
    write(directory / "direct.json", rows(direct))
    write(directory / "stark.json", rows(stark, models=models))
    write(directory / "offchain.json", rows(timings))
    write(directory / "prover_cpu.json", rows(cpu))
    write(directory / "campaign_manifest.json", {
        "schema_version": 1, "release": "v1.0.0", "mode": "offline-only",
        "schemes": list(gate.SCHEMES), "direct_counts": [1, 2], "stark_counts": list(gate.suite.SWEEP),
        "limits": gate.suite.LIMITS, "allow_synthetic": False, "synthetic": False,
        "require_complete": False, "runs_per_slot": 1, "eth_usd": None, "input_sha256": {},
    })
    refresh_campaign(directory)


class PublicationGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template = tempfile.TemporaryDirectory(dir=Path.cwd())
        cls.addClassCleanup(cls.template.cleanup)
        make_fixture(Path(cls.template.name))

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        shutil.copytree(self.template.name, self.root, dirs_exist_ok=True)
        self.directory = self.root / "campaign"
        previous = Path.cwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(self.root)

    def invoke(self, *, mode="publish", live=True, out="verdict", extra=()):
        args = ["--mode", mode, "--campaign-dir", "campaign", "--out-json", f"{out}.json",
                "--out-md", f"{out}.md"]
        if live:
            args += ["--receipts", "receipts.json", "--manifest", "manifest.json",
                     "--local-build-manifest", "build.json"]
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = gate.main(args + list(extra))
        path = self.root / f"{out}.json"
        document = json.loads(path.read_bytes()) if status != 2 else None
        return status, document, stdout.getvalue() + stderr.getvalue()

    def expect_fail(self, reason):
        status, verdict, _ = self.invoke()
        self.assertEqual(status, 1)
        self.assertEqual(verdict["verdict"], "FAIL")
        self.assertFalse(verdict["publication_ready"])
        self.assertIn(reason, gate.encode(verdict))

    def change(self, name, mutate, *, refresh=None):
        path = self.root / name
        document = json.loads(path.read_bytes())
        mutate(document)
        write(path, document)
        if refresh is not None:
            refresh_campaign(self.directory, capacity_report=refresh)

    def receipt_change(self, mutate):
        self.change("receipts.json", lambda doc: mutate(doc["receipts"][0]))

    def set_marker(self, key, value):
        write(self.directory / "fixture-metadata.json", {key: value})
        refresh_campaign(self.directory, capacity_report=False)

    def sync_prover_receipt(self, filename, mutate):
        self.change(f"campaign/{filename}", mutate)
        new_hash = digest((self.directory / filename).read_bytes())
        n = int(filename.removeprefix("prover_n").removesuffix(".json"))
        self.change(
            "campaign/offchain.json",
            lambda doc: [
                row.update(source_sha256=new_hash)
                for row in doc["rows"]
                if row["regime"] == "stark" and row["n"] == n
            ],
            refresh=True,
        )

    def test_clean_six_scheme_publish(self):
        status, verdict, output = self.invoke()
        self.assertEqual(status, 0, verdict)
        self.assertEqual(output, "PASS\n")
        self.assertTrue(verdict["publication_ready"])
        self.assertEqual(verdict["osaka_tx_gas_cap"], 16_777_216)
        self.assertEqual([scheme["scheme_id"] for scheme in verdict["schemes"].values()],
                         [f"0x{i:02x}" for i in range(1, 7)])
        # Scheme keys are the canonical IDs the sibling tools emit, never an input alias.
        self.assertEqual(list(verdict["schemes"]), list(gate.SCHEMES))
        self.assertEqual(verdict["schemes"]["leansphincs-160"]["scheme_id"], "0x02")
        report = Path("verdict.md").read_text()
        self.assertIn("| leansphincs-160 | 0x02 |", report)
        self.assertNotIn("lean-sphincs-160", gate.encode(verdict) + report)
        for scheme in verdict["schemes"].values():
            self.assertEqual(len(scheme["measurements"]), 4)
            self.assertEqual(scheme["measurements"]["merge_tree_max"]["signers"], 256)
            self.assertEqual(scheme["measurements"]["stark_l2"]["median_cpu_s"], 1.5)

    def test_scheme_ids_match_sibling_tools(self):
        for sibling in (gate.deploy.SCHEMES, gate.suite.SCHEMES, gate.capacity.SCHEMES,
                        gate.matrix.SCHEMES, gate.offchain.SCHEMES):
            self.assertEqual(list(gate.SCHEMES), list(sibling))

    def test_report_is_deterministic(self):
        self.assertEqual(self.invoke()[0], 0)
        self.assertEqual(self.invoke(out="again")[0], 0)
        for extension in ("md", "json"):
            self.assertEqual(Path(f"verdict.{extension}").read_bytes(), Path(f"again.{extension}").read_bytes())

    def test_local_preview_without_live_inputs(self):
        status, verdict, output = self.invoke(mode="local-preview", live=False)
        self.assertEqual(status, 0, verdict)
        self.assertFalse(verdict["publication_ready"])
        self.assertEqual(verdict["watermark"], gate.WATERMARK)
        self.assertIn(gate.WATERMARK, output)
        self.assertIn(gate.WATERMARK, Path("verdict.md").read_text())

    def test_publish_requires_live_inputs(self):
        status, verdict, _ = self.invoke(live=False)
        self.assertEqual(status, 1)
        self.assertEqual(verdict["checks"]["live_receipts"]["status"], "FAIL")

    def test_preview_watermarks_synthetic_evidence(self):
        self.set_marker("synthetic", True)
        status, verdict, _ = self.invoke(mode="local-preview")
        self.assertEqual(status, 0, verdict)
        self.assertEqual(verdict["checks"]["evidence_mode"]["status"], "WARN")
        self.assertIn(gate.WATERMARK, Path("verdict.md").read_text())
        self.assertIn("fixture markers detected", Path("verdict.md").read_text())

    def test_reject_synthetic_true(self):
        self.change("campaign/campaign_manifest.json", lambda doc: doc.update(synthetic=True))
        self.expect_fail("synthetic, repeated or dry-run evidence")

    def test_reject_repeat(self):
        self.set_marker("command", ["bench", "--repeat=2"])
        self.expect_fail("--repeat")

    def test_reject_repeat_witness_spelling(self):
        self.set_marker("command", "bench --repeat-witness")
        self.expect_fail("--repeat")

    def test_reject_skip_l2(self):
        self.set_marker("command", "bench --skip-l2")
        self.expect_fail("--skip-l2")

    def test_reject_skip_l2_underscore_spelling(self):
        self.set_marker("command", "bench --skip_l2")
        self.expect_fail("--skip_l2")

    def test_reject_checkpoint_dir(self):
        self.set_marker("command", ["bench", "--checkpoint-dir=resume"])
        self.expect_fail("--checkpoint-dir")

    def test_reject_checkpoint_dir_underscore_spelling(self):
        self.set_marker("command", ["bench", "--checkpoint_dir=resume"])
        self.expect_fail("--checkpoint_dir")

    def test_reject_checkpoint_dir_override_with_artifact_placeholder(self):
        self.set_marker("command", ["bench", "--checkpoint-dir", gate.offchain.ARTIFACT_ARG])
        self.expect_fail("--checkpoint-dir")

    def test_builtin_slh_command_with_artifact_checkpoint_placeholder_passes(self):
        # The registered builtin slh-dsa-sha2-128s command uses --checkpoint-dir {artifacts}
        # to emit fresh per-run proof artifacts; publish mode must accept it when distinct
        # pubkey digests are present.
        def mutate(doc):
            doc["schemes"]["slh-dsa-sha2-128s"].update(
                command=list(gate.offchain.SCHEMES["slh-dsa-sha2-128s"].command),
                command_source="builtin",
            )

        self.sync_prover_receipt("prover_n16.json", mutate)
        gate.offchain.validate_receipt(json.loads(Path("campaign/prover_n16.json").read_bytes()))
        status, verdict, _ = self.invoke()
        self.assertEqual(status, 0, verdict)
        self.assertTrue(verdict["publication_ready"])
        self.assertEqual(verdict["checks"]["evidence_mode"]["status"], "PASS")

    def test_reject_synthetic_option(self):
        self.set_marker("command", ["bench", "--synthetic"])
        self.expect_fail("--synthetic")

    def test_reject_snake_case_distinct_keys_false(self):
        self.set_marker("distinct_keys", False)
        self.expect_fail("synthetic, repeated or dry-run evidence")

    def test_reject_dry_run_fixture(self):
        self.receipt_change(lambda row: row.update(fixture_mode="repeated_witness", distinctKeys=False))
        self.expect_fail("synthetic, repeated or dry-run evidence")

    def test_receipt_codehash_mismatch(self):
        self.receipt_change(lambda row: row.update(codeHash="0x" + "ac" * 32))
        self.expect_fail("receipt runtime codehash differs")

    def test_receipt_requires_codehash(self):
        self.receipt_change(lambda row: row.pop("codeHash"))
        self.expect_fail("receipt has no runtime codeHash")

    def test_unused_verifier_role_still_checked(self):
        def mutate(doc):
            entry = next(row for row in doc["contracts"] if row["role"] == "slh-dsa-sha2-128s.direct-verifier")
            entry["codehash"] = "0x" + "bc" * 32

        self.change("build.json", mutate)
        self.expect_fail("runtime codehash differs from the local build pin")

    def test_missing_adapter(self):
        self.change("manifest.json", lambda doc: doc["contracts"].pop(
            next(i for i, row in enumerate(doc["contracts"]) if row["role"].endswith(gate.deploy.L2_ADAPTER)),
        ))
        self.expect_fail("missing deployment role")

    def test_missing_merge_role(self):
        self.change("build.json", lambda doc: doc["contracts"].pop(
            next(i for i, row in enumerate(doc["contracts"]) if row["role"] == gate.deploy.MERGE_VERIFIER),
        ))
        self.expect_fail("missing deployment role")

    def test_receipt_targets_wrong_role(self):
        other = next(row for row in deployments(SEPOLIA)["contracts"]
                     if row["role"] == "falcon-512.direct-erc8569-adapter")
        self.receipt_change(lambda row: row.update(contract_name=other["role"],
                                                   to=other["address"], codeHash=other["codehash"]))
        self.expect_fail("wrong verifier or adapter role")

    def test_receipt_gas_drift(self):
        self.receipt_change(lambda row: row.update(gasUsed=row["gasUsed"] + 1))
        self.expect_fail("gas drift exceeds")

    def test_gas_tolerance_is_inclusive(self):
        self.receipt_change(lambda row: row.update(gasUsed=row["gasUsed"] + 7))
        self.assertEqual(self.invoke(extra=("--gas-tolerance", "7"))[0], 0)

    def test_reverted_receipt(self):
        self.receipt_change(lambda row: row.update(status=0))
        self.expect_fail("receipt reverted")

    def test_boolean_status_rejected(self):
        self.receipt_change(lambda row: row.update(status=True))
        self.expect_fail("invalid status")

    def test_receipt_floor_recomputed_from_bytes(self):
        self.receipt_change(lambda row: row.update(eip7623FloorGas=row["eip7623FloorGas"] - 1))
        self.expect_fail("floor or gas cap checks")

    def test_receipt_below_floor(self):
        self.receipt_change(lambda row: row.update(gasUsed=row["eip7623FloorGas"] - 1))
        self.expect_fail("floor or gas cap checks")

    def test_receipt_over_osaka_cap(self):
        self.receipt_change(lambda row: row.update(gasUsed=gate.CAP + 1))
        self.expect_fail("floor or gas cap checks")

    def test_local_tx_gas_must_match_formula(self):
        self.change("campaign/direct.json", lambda doc: doc["rows"][0].update(tx_gas=21_000), refresh=False)
        self.expect_fail("invalid Forge gas formula")

    def test_receipt_calldata_parity(self):
        def mutate(row):
            row["calldata_hex"] += "01"
            row.update(gate.matrix.calldata_metrics(bytes.fromhex(row["calldata_hex"][2:])))

        self.receipt_change(mutate)
        self.expect_fail("receipt calldata bytes or zero-byte count disagree")

    def test_floor_dominates_when_execution_is_small(self):
        first = json.loads(Path("receipts.json").read_bytes())["receipts"][0]
        floor = first["eip7623FloorGas"]
        self.change("campaign/direct.json",
                    lambda doc: doc["rows"][0].update(exec_gas=1, tx_gas=floor), refresh=True)
        self.receipt_change(lambda row: row.update(gasUsed=floor))
        self.assertEqual(self.invoke()[0], 0)

    def test_duplicate_receipt(self):
        self.change("receipts.json", lambda doc: doc["receipts"].append(copy.deepcopy(doc["receipts"][0])))
        self.expect_fail("duplicate transaction receipt")

    def test_missing_live_scheme(self):
        self.change("receipts.json", lambda doc: doc["receipts"].__setitem__(
            slice(None), [row for row in doc["receipts"] if row["scheme"] != "ml-dsa-65"],
        ))
        self.expect_fail("missing matching live receipt")

    def test_missing_local_direct_two(self):
        self.change("campaign/direct.json", lambda doc: doc["rows"].pop(1), refresh=True)
        self.expect_fail("missing required local Forge measurement")

    def test_missing_offchain_scheme(self):
        self.change("campaign/prover_n16.json", lambda doc: doc["schemes"].pop("falcon-512"), refresh=False)
        self.expect_fail("invalid or missing six-scheme distinct-key prover receipt")

    def test_distinct_pubkey_digest_duplicates(self):
        def mutate(doc):
            keys = doc["schemes"]["falcon-512"]["pubkey_digests"]
            keys[1] = keys[0]

        self.change("campaign/prover_n16.json", mutate, refresh=False)
        self.expect_fail("invalid or missing six-scheme distinct-key prover receipt")

    def test_multi_slot_prover_requires_pubkey_digests(self):
        # A registry command with a prover-side key check passes the receipt schema
        # without digests. The gate still needs one digest per key.
        def mutate(doc):
            doc["schemes"]["slh-dsa-sha2-128s"].update(
                command=list(gate.offchain.SCHEMES["slh-dsa-sha2-128s"].command),
                command_source="builtin", distinct_key_evidence="prover-check", pubkey_digests=None,
            )

        self.sync_prover_receipt("prover_n16.json", mutate)
        gate.offchain.validate_receipt(json.loads(Path("campaign/prover_n16.json").read_bytes()))
        status, verdict, _ = self.invoke()
        self.assertEqual(status, 1)
        self.assertEqual(verdict["verdict"], "FAIL")
        self.assertFalse(verdict["publication_ready"])
        self.assertEqual(verdict["checks"]["evidence_mode"]["status"], "PASS")
        self.assertEqual(
            verdict["schemes"]["slh-dsa-sha2-128s"]["checks"]["prover_16"]["status"],
            "FAIL",
        )
        self.assertIn(
            "lacks one public-key digest per distinct key",
            verdict["schemes"]["slh-dsa-sha2-128s"]["checks"]["prover_16"]["reason"],
        )

    def test_cpu_aggregate_requires_sample_evidence(self):
        self.change("campaign/prover_cpu.json", lambda doc: doc["rows"][0].update(median_cpu_s=20),
                    refresh=False)
        self.expect_fail("CPU or verification median disagrees")

    def test_metrics_digest_is_independently_pinned(self):
        path = "campaign/prover_n16.json.evidence/slh-dsa-sha2-128s/run-1/artifacts/metrics.json"
        self.change(path, lambda doc: doc.update(cpu_s=20), refresh=False)
        self.expect_fail("prover metrics disagree with the sample artifact digest")

    def test_tampered_capacity_maximum(self):
        self.change("campaign/capacity.json",
                    lambda doc: doc["schemes"]["falcon-512"]["capacity_models"][0].update(max_txs_per_stark=64),
                    refresh=False)
        self.expect_fail("capacity report disagrees")

    def test_artifact_digest_mismatch(self):
        self.change("campaign/prover_cpu.json", lambda doc: doc["rows"][0].update(peak_rss_mb=2))
        self.expect_fail("campaign artifact digest mismatch")

    def test_secret_key_in_indexed_ancillary_document_is_redacted(self):
        value = "example-sensitive-" + "material"
        self.set_marker("privateKey", value)
        self.expect_fail("secret or credential field")
        self.assertNotIn(value, Path("verdict.json").read_text() + Path("verdict.md").read_text())

    def test_rpc_token_in_url_is_redacted(self):
        value = "example-" + "credential-segment"
        self.change("manifest.json", lambda doc: doc.update(rpc_urls=[f"https://rpc.example.org/v2/{value}"]))
        self.expect_fail("credential-bearing URL")
        self.assertNotIn(value, Path("verdict.json").read_text() + Path("verdict.md").read_text())

    def test_percent_encoded_credentials_in_url(self):
        self.set_marker("endpoint", "https://rpc.example.org/%2576%2532/demo")
        self.expect_fail("credential-bearing URL")

    def test_raw_private_key_shape_is_rejected(self):
        self.set_marker("comment", "0x" + "af" * 32)
        self.expect_fail("unclassified key material")

    def test_markdown_excludes_untrusted_spreadsheet_formula(self):
        attack = '=HYPERLINK("https://example.org","click")|spoof'
        self.set_marker("cpu_model_note", attack)
        status, verdict, _ = self.invoke()
        self.assertEqual(status, 0, verdict)
        self.assertNotIn(attack, Path("verdict.md").read_text())

    def test_duplicate_json_key(self):
        Path("receipts.json").write_text('{"schema_version":1,"schema_version":1,"receipts":[]}')
        self.expect_fail("invalid, missing or unsafe live evidence")

    def test_non_finite_json(self):
        Path("receipts.json").write_text('{"schema_version":1,"receipts":[1e999]}')
        self.expect_fail("invalid, missing or unsafe live evidence")

    def test_path_traversal_in_campaign_index(self):
        self.change("campaign/campaign_manifest.json",
                    lambda doc: doc["artifacts"].update({"../receipts.json": digest(b"dummy")}))
        self.expect_fail("unsafe workspace path")

    def test_output_path_traversal(self):
        self.assertEqual(self.invoke(extra=("--out-md", "campaign/../escape.md"))[0], 2)
        self.assertFalse(Path("escape.md").exists())

    def test_input_file_symlink(self):
        Path("receipts.json").unlink()
        Path("receipts.json").symlink_to("build.json")
        self.expect_fail("unsafe JSON input file")

    def test_input_directory_symlink(self):
        self.directory.rename("actual")
        self.directory.symlink_to("actual", target_is_directory=True)
        self.expect_fail("unable to read campaign evidence safely")

    def test_input_hardlink(self):
        os.link("receipts.json", "other.json")
        self.expect_fail("unsafe JSON input file")

    def test_output_symlink(self):
        Path("verdict.md").symlink_to("receipts.json")
        before = Path("receipts.json").read_bytes()
        self.assertEqual(self.invoke()[0], 2)
        self.assertEqual(Path("receipts.json").read_bytes(), before)
        self.assertFalse(Path("verdict.json").exists())

    def test_output_collision_rolls_back_markdown(self):
        before = Path("receipts.json").read_bytes()
        self.assertEqual(self.invoke(extra=("--out-json", "receipts.json"))[0], 2)
        self.assertFalse(Path("verdict.md").exists())
        self.assertEqual(Path("receipts.json").read_bytes(), before)

    def test_output_directory_symlink(self):
        Path("redirect").symlink_to(self.directory, target_is_directory=True)
        self.assertEqual(self.invoke(extra=("--out-md", "redirect/report.md"))[0], 2)
        self.assertFalse((self.directory / "report.md").exists())

    def test_same_file_cannot_attest_local_build_provenance(self):
        self.assertEqual(self.invoke(live=False, extra=(
            "--receipts", "receipts.json", "--manifest", "manifest.json",
            "--local-build-manifest", "manifest.json",
        ))[0], 1)

    def test_existing_live_campaign_summary_round_trip(self):
        bundle = json.loads(Path("receipts.json").read_bytes())
        manifest = json.loads(Path("manifest.json").read_bytes())
        summary = gate.receipts.verify(bundle, gate.receipts.load_deployments(manifest), strict=True)
        write(self.directory / "receipt_verification.json", summary)
        write(self.directory / "receipts.json", rows([r for r, _ in gate.suite.verified_rows(bundle, summary)]))
        self.change("campaign/campaign_manifest.json", lambda doc: doc.update(
            mode="live-testnet", input_sha256={
                "manifest": digest(Path("manifest.json").read_bytes()),
                "receipts": digest(Path("receipts.json").read_bytes()),
            },
        ), refresh=True)
        status, verdict, _ = self.invoke()
        self.assertEqual(status, 0, verdict)
        manifest_digest = digest(Path("manifest.json").read_bytes())
        self.change("campaign/campaign_manifest.json", lambda doc: doc["input_sha256"].update(
            manifests={str(SEPOLIA): manifest_digest},
        ))
        status, verdict, _ = self.invoke(out="both-manifest-hash-fields")
        self.assertEqual(status, 0, verdict)
        self.change("campaign/campaign_manifest.json", lambda doc: doc["input_sha256"].update(
            manifests={str(SEPOLIA): "1" * 64},
        ))
        status, verdict, _ = self.invoke(out="conflicting-manifest-hash-fields")
        self.assertEqual(status, 1, verdict)
        self.assertIn("live benchmark campaign inputs disagree", verdict["checks"]["live_evidence"]["reason"])

    def test_conflicting_deployment_and_build_pin_manifests_fail_closed(self):
        conflict = deployments(SEPOLIA)
        conflict["contracts"][0]["address"] = gate.deploy.checksum_address(f"0x{100:040x}")
        write(self.root / "conflict.json", conflict)
        for option, check in (("--manifest", "deployments"), ("--local-build-manifest", "local_build_pins")):
            with self.subTest(option=option):
                status, verdict, _ = self.invoke(out=check, extra=(option, "conflict.json"))
                self.assertEqual(status, 1, verdict)
                self.assertEqual(verdict["checks"][check], {
                    "status": "FAIL", "reason": "duplicate deployment chain",
                })

    def test_direct_only_scope_requires_each_direct_slot_on_each_chain(self):
        bundle = json.loads((self.root / "receipts.json").read_bytes())
        bundle["scope"] = "direct-only"
        bundle["receipts"] = [row for row in bundle["receipts"] if row["regime"] in gate.matrix.DIRECT]
        base = gate.receipts.BASE_SEPOLIA
        bundle["receipts"].extend({**row, "chainId": base} for row in bundle["receipts"][:])
        for name in ("base.json", "base-build.json"):
            write(self.root / name, deployments(base))
        flags = ("--scope", "direct-only", "--manifest", "base.json", "--local-build-manifest", "base-build.json")
        write(self.root / "receipts.json", bundle)
        status, verdict, _ = self.invoke(extra=flags)
        self.assertEqual(status, 0, verdict)
        self.assertFalse(verdict["publication_ready"])
        bundle["receipts"].pop()
        write(self.root / "receipts.json", bundle)
        status, verdict, _ = self.invoke(out="missing-slot", extra=flags)
        self.assertEqual(status, 1, verdict)
        self.assertIn("both Direct regimes for every scheme and chain", verdict["checks"]["live_evidence"]["reason"])

    def test_builder_classifies_oversized_stark_and_merge_but_rejects_direct(self):
        def oversize_stark_rows(document):
            for row in document["receipts"]:
                if row["regime"] in ("stark_n16", "stark_merge_256plus"):
                    row.update(rlpBytes=gate.matrix.GOSSIP_LIMIT + 1, exceeds128KiB=True)

        self.change("receipts.json", oversize_stark_rows)
        self.expect_fail("receipt exceeds the signed RLP ceiling")
        flag = ("--allow-over-128kib-builder",)
        status, verdict, _ = self.invoke(out="builder", extra=flag)
        self.assertEqual(status, 0, verdict)
        self.assertEqual(len(verdict["oversized_receipts"]), len(gate.SCHEMES) * 2)
        for row in verdict["oversized_receipts"]:
            self.assertIs(row["over_128kib_mempool_cap"], True)
            self.assertEqual(row["submission_channel"], gate.receipts.BUILDER_CHANNEL)
        self.receipt_change(lambda row: row.update(rlpBytes=gate.matrix.GOSSIP_LIMIT + 1, exceeds128KiB=True))
        status, verdict, _ = self.invoke(out="oversized-direct", extra=flag)
        self.assertEqual(status, 1, verdict)
        self.assertIn("receipt exceeds the signed RLP ceiling", gate.encode(verdict))

    def test_arbitrum_uses_net_execution_and_standard_intrinsic(self):
        arb = gate.receipts.ARBITRUM_SEPOLIA
        manifest = deployments(arb)
        write(Path("manifest.json"), manifest)
        write(Path("build.json"), manifest)
        bundle = json.loads(Path("receipts.json").read_bytes())
        calls = { (row["scheme"], row["n"]): row for source in ("direct", "stark")
                 for row in json.loads((self.directory / f"{source}.json").read_bytes())["rows"]}
        for row in bundle["receipts"]:
            call = calls[row["scheme"], row["signers"]]
            row.update(chainId=arb, gasUsedForL1=700,
                       gasUsed=21_000 + 4 * row["calldataTokens"] + call["exec_gas"] + 700)
        write(Path("receipts.json"), bundle)
        status, verdict, _ = self.invoke()
        self.assertEqual(status, 0, verdict)


if __name__ == "__main__":
    unittest.main()
