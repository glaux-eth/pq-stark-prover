"""Exercise the campaign with real, lightweight subprocesses."""

import contextlib
import hashlib
import io
import json
import os
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run_v1_full_benchmark_suite as suite

SCHEMES = (
    "slh-dsa-sha2-128s", "leansphincs-160", "falcon-512", "ml-dsa-65",
    "calendar-shrincs", "lean-xmss-poseidon2",
)
SWEEP = (1, 2, 16, 64, 128, 256, 1024, 4096, 16384)

STUB_COMMON = f"""\
import json
import os
import sys
from pathlib import Path

SCHEMES = {SCHEMES!r}
SWEEP = {SWEEP!r}

def event(stage):
    with Path("events").open("a") as log:
        log.write(stage + "\\n")
    if Path("fail-stage").exists() and Path("fail-stage").read_text() == stage:
        raise SystemExit(7)

def write(path, value):
    Path(path).write_text(json.dumps(value), encoding="utf-8")

def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))

def arg(args, flag):
    return args[args.index(flag) + 1]
"""

FORGE = """#!/bin/sh
set -eu
[ "$1 $2 $3" = "test --offline --isolate" ]
[ "$FOUNDRY_PROFILE" = osaka ]
[ "$FOUNDRY_CONFIG" = quorum/foundry.toml ]
case "$*" in
    *DirectGas.t.sol*) stage=forge-direct ;;
    *StarkGas.t.sol*) stage=forge-stark ;;
    *) exit 9 ;;
esac
printf '%s\\n' "$stage" >> events
if [ -f fail-stage ]; then
    IFS= read -r failed < fail-stage || :
    if [ "$failed" = "$stage" ]; then exit 7; fi
fi
if [ ! -f no-probe-rows ]; then
    while IFS= read -r line; do printf '%s\\n' "$line"; done < "$stage.log"
fi
"""

NATIVE = """#!/bin/sh
set -eu
[ "$*" = direct ]
printf '%s\\n' native-sign-verify >> events
while IFS= read -r line || [ -n "$line" ]; do printf '%s\\n' "$line"; done < native.json
"""

OFFCHAIN = """\
def main(args):
    if args[0] == "--validate":
        event("validate-" + Path(args[1]).stem)
        assert len(load(args[1])["schemes"]) == 6
        return 0
    assert args[0] == "--run"
    out = Path(arg(args, "--out"))
    scheme = arg(args, "--scheme")
    n = int(arg(args, "--n"))
    assert args[args.index("--") + 1:][:2] == ["./quorum/benchmarks/v1/bench", "prove"]
    event(f"prove-{scheme}-{n}")
    verifier = "merge-tree-l2" if n >= 256 else "fp4-single-statement-l2"
    document = load(out) if out.exists() else dict(
        schema_version="pq-stark-prover.offchain-bench.v1", schemes={}
    )
    samples = []
    for index in range(int(arg(args, "--runs"))):
        run = Path(out.name + ".evidence") / scheme / str(index)
        folder = out.parent / run / "artifacts"
        folder.mkdir(parents=True)
        (folder / "proof.bin").write_bytes(b"stub proof")
        write(folder / "metrics.json", dict(
            cpu_s=1, verify_ms=1, johnson_bits=100, conjectured_bits=110,
            verifier=verifier, model_id=verifier, signature_verification="in_proof",
            signing_path="fast",
        ))
        samples.append(dict(evidence_dir=run.as_posix()))
    total_median = 2
    peak_rss_mb = 42
    if Path("bad-prover-timing.json").exists():
        bad = load("bad-prover-timing.json")
        total_median = bad.get("median", total_median)
        peak_rss_mb = bad.get("peak_rss_mb", peak_rss_mb)
    document["schemes"][scheme] = dict(
        status="MEASURED", slot_count=n, distinct_keys_count=n, samples=samples,
        total_s=dict(median=total_median), peak_rss_mb=peak_rss_mb
    )
    write(out, document)
    return 0
"""

VERIFY = """\
args = sys.argv[1:]
event("verify-receipts")
assert "--strict" in args
assert load(arg(args, "--manifest"))["kind"] == "glaux-v1-testnet-deployments"
if Path("omit-verification").exists():
    raise SystemExit(0)
records = load(arg(args, "--input"))["receipts"]
groups = [
    dict(chain_id=r["chainId"], regime=r["regime"], signers=1,
         verified_tx_hashes=[r["txHash"]])
    for r in records
]
if Path("omit-verified-hash").exists():
    groups.pop()
write(arg(args, "--out"), dict(
    schema_version=1, kind="glaux-v1-testnet-receipt-summary",
    manifest_checked=True, strict=True, warnings=[], receipt_count=len(records),
    schemes={SCHEMES[0]: dict(direct_1sig=dict(groups=groups))}, repeated_witness={}
))
"""

CAPACITY = """\
import hashlib

args = sys.argv[1:]
event("capacity")
offchain = load(arg(args, "--offchain-json"))["rows"]
assert len(offchain) == len(SCHEMES) * (2 + len(SWEEP))
assert all(row["distinct_keys"] == row["n"] for row in offchain)
receipts = []
if "--testnet-receipts-json" in args:
    receipts = load(arg(args, "--testnet-receipts-json"))["rows"]
    assert {r["chain_id"] for r in receipts} == {11155111, 84532}
    assert all(r["zero_bytes"] == 2 and r["rlp_bytes"] == 120 for r in receipts)
report = dict(schema_version=1, kind="glaux-full-6schemes-capacity", stark_sweep=SWEEP,
              schemes={scheme: dict(max_txs_per_stark=16384) for scheme in SCHEMES})
inputs = {name: arg(args, "--" + name + "-json") for name in ("direct", "stark", "offchain")}
if receipts:
    inputs["receipts"] = arg(args, "--testnet-receipts-json")
report["input_sha256"] = {
    name: hashlib.sha256(Path(path).read_bytes()).hexdigest() for name, path in inputs.items()
}
for kind in ("direct", "stark"):
    data = load(arg(args, "--" + kind + "-json"))
    if kind == "stark":
        assert len(data["models"]) == 6
    for scheme in SCHEMES:
        report["schemes"][scheme][kind] = [
            dict(n=row["n"], onchain=dict(
                exec_gas=row["exec_gas"], tx_gas=22000, rlp_bytes=None,
                synthetic=row.get("synthetic", False)
            ), pending=[] if receipts else ["matching Sepolia receipt"])
            for row in data["rows"] if row["scheme"] == scheme
        ]
if Path("synthetic-capacity").exists():
    report["synthetic_evidence"] = True
write(arg(args, "--json-out"), report)
Path(arg(args, "--markdown-out")).write_text("# Capacity\\n")
"""

ADAPTER = """\
def adapt(*, offchain, calendar_signing_path, signature_verification):
    event("adapt-dossier")
    assert calendar_signing_path == "fast"
    assert signature_verification == dict.fromkeys(SCHEMES, "in_proof")
    entries = {}
    for scheme, entry in offchain["schemes"].items():
        cap = "C" + str(entry["slot_count"])
        entries[scheme] = dict(
            offchain_prover_distinct_keys={cap: dict(prover_median_s=entry["total_s"]["median"])},
            stark_l2={},
        )
    return dict(schema="pq-selection-dossier/1", release="v1.0.0", schemes=entries)
"""

RENDER = """#!/bin/sh
set -eu
[ "$1" = render ]
[ -s "$2" ]
[ "$3" = --out ]
printf '%s\\n' render-dossier >> events
printf '%s\\n' '# Selection dossier' > "$4"
"""


class CampaignTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=suite.ROOT)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.out = self.root / "campaign"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.shell("bin/python3", """#!/bin/sh
if [ "$2" = scripts/render_pq_selection_dossier.py ]; then
    shift 2
    exec ./bin/python3-render "$@"
fi
exec """ + shlex.quote(sys.executable) + ' -S "$@"\n')
        for tool in ("cargo", "openssl", "git"):
            (self.bin / tool).symlink_to(self.bin / "python3")
        # Use a shell fixture for the renderer while exercising the same real
        # subprocess entry point and checking its bundle in the tests.
        self.shell("bin/python3-render", RENDER)
        self.shell("bin/forge", FORGE)
        self.shell("quorum/benchmarks/v1/bench", NATIVE)
        for probe in ("DirectGas.t.sol", "StarkGas.t.sol"):
            (self.root / "quorum/benchmarks/v1" / probe).touch()
        (self.root / "quorum/foundry.toml").touch()
        self.stub("scripts/bench_offchain_distinct_keys.py", OFFCHAIN)
        (self.root / "scripts/render_pq_selection_dossier.py").touch()
        self.stub("quorum/scripts/v1_schema_adapter.py", ADAPTER)
        self.stub("quorum/scripts/bench_full_6schemes_capacity.py", CAPACITY)
        self.stub("quorum/scripts/verify_v1_testnet_receipts.py", VERIFY)

    def shell(self, name, source):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source)
        target.chmod(0o755)

    def stub(self, name, source):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"#!{sys.executable} -S\n" + STUB_COMMON + source, encoding="utf-8")

    def probe_data(self, *, synthetic=False):
        for kind, counts in (("direct", (1, 2)), ("stark", SWEEP)):
            records = []
            for scheme in SCHEMES:
                for n in counts:
                    row = {"scheme": scheme, "n": n, "exec_gas": 100,
                           "calldata_bytes": 8, "zero_bytes": 3}
                    dossier = {"runtime_bytes": 180}
                    if scheme == "calendar-shrincs":
                        dossier["signing_path"] = "fast"
                    if kind == "stark":
                        verifier = "merge-tree-l2" if n >= 256 else "fp4-single-statement-l2"
                        row.update(verifier=verifier, model_id=verifier)
                        dossier.update(proof_bytes=2, soundness_bits=100, signature_verification="in_proof")
                    if synthetic:
                        row.update(command="measure --repeat", repeat=True, synthetic=True)
                    records.append({"row": row, "dossier": dossier})
                if kind == "stark":
                    records.append({"model": {"scheme": scheme, "id": "merge-tree-l2"}})
            (self.root / f"forge-{kind}.log").write_text("".join(
                "  V1_BENCHMARK " + json.dumps(record) + "\n" for record in records
            ))
        (self.root / "native.json").write_text(json.dumps({
            "schema_version": 1, "rows": [
                {"scheme": scheme, "regime": "direct", "n": n, "distinct_keys": n,
                 "sign_ms": 2, "verify_ms": 1}
                for scheme in SCHEMES for n in (1, 2)
            ],
        }))

    def invoke(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.dict(os.environ, {"PATH": str(self.bin)}),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            status = suite.main(list(args), root=self.root)
        return status, stdout.getvalue(), stderr.getvalue()

    def run_offline(self, *args):
        return self.invoke("--offline-only", "--out-dir", "campaign", *args)

    def events(self):
        log = self.root / "events"
        return log.read_text().splitlines() if log.exists() else []

    def load(self, name):
        return json.loads((self.out / name).read_text())

    def receipts(self, **extra):
        rows = [
            {
                "scheme": SCHEMES[0], "regime": "direct_1sig", "chainId": chain,
                "txHash": "0x" + f"{chain:064x}", "to": "0x" + "12" * 20,
                "blockNumber": 1, "gasUsed": 22000, "status": 1, "calldata_hex": "0x01000002",
                "distinctKeys": True, "fixture_mode": "distinct_keys", "successCheck": "returns_true",
                "rlpBytes": 120, "codeHash": "0x" + "34" * 32,
            }
            for chain in (11_155_111, 84_532)
        ]
        (self.root / "saved.json").write_text(json.dumps({
            "schema_version": 1, "kind": "glaux-v1-testnet-receipts", "receipts": rows, **extra,
        }))
        (self.root / "deployments.json").write_text(json.dumps({
            "schema_version": 1, "kind": "glaux-v1-testnet-deployments", "deployments": [],
        }))
        return ("--live-testnet", "--receipts", "saved.json", "--manifest", "deployments.json")

    def assert_manifest(self, mode, *, synthetic=False):
        manifest = self.load("campaign_manifest.json")
        self.assertEqual(manifest["mode"], mode)
        self.assertEqual(manifest["synthetic"], synthetic)
        self.assertEqual(manifest["schemes"], list(SCHEMES))
        self.assertEqual(manifest["stark_counts"], list(SWEEP))
        artifacts = {
            path.relative_to(self.out).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in self.out.rglob("*")
            if path.is_file() and path.name != "campaign_manifest.json"
        }
        self.assertEqual(manifest["artifacts"], artifacts)
        self.assertTrue(any(name.endswith("/proof.bin") for name in artifacts))
        self.assertFalse(any("__pycache__" in name for name in artifacts))
        text = (self.out / "campaign_manifest.json").read_text()
        self.assertEqual(text, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        return manifest

    def test_plan_json_lists_exact_order_and_full_sweep(self):
        status, stdout, stderr = self.invoke("--plan")
        self.assertEqual((status, stderr), (0, ""))
        plan = json.loads(stdout)
        self.assertEqual(plan["schemes"], list(SCHEMES))
        self.assertEqual(plan["stark_counts"], list(SWEEP))
        self.assertEqual(plan["direct_counts"], [1, 2])
        self.assertEqual([step["name"] for step in plan["steps"]], [
            "forge-direct", "forge-stark", "native-sign-verify", "offchain-distinct-keys",
            "capacity", "adapt-dossier", "render-dossier", "hash-artifacts",
        ])
        calls = plan["steps"][3]["calls"]
        self.assertEqual(len([call for call in calls if "--run" in call]), 54)
        self.assertEqual(calls[0][:3], ["python3", "-B", "scripts/bench_offchain_distinct_keys.py"])
        self.assertEqual(
            plan["steps"][4]["command"][:3],
            ["python3", "-B", "quorum/scripts/bench_full_6schemes_capacity.py"],
        )
        self.assertEqual(
            plan["steps"][5]["command"][4],
            "quorum/scripts/v1_schema_adapter.py",
        )
        self.assertEqual(
            plan["steps"][6]["command"][:4],
            ["python3", "-B", "scripts/render_pq_selection_dossier.py", "render"],
        )
        self.assertTrue(all(step["profile"]["network"] == "none" for step in plan["steps"]))
        self.assertEqual(self.events(), [])
        self.assertFalse(self.out.exists())

    def test_plan_markdown_includes_live_prerequisites(self):
        status, stdout, stderr = self.invoke("--plan", "--live-testnet", "--format", "markdown")
        self.assertEqual((status, stderr), (0, ""))
        for scheme in SCHEMES:
            self.assertIn(f"`{scheme}`", stdout)
        self.assertIn("### 1. verify-receipts", stdout)
        self.assertIn("### 2. forge-direct", stdout)
        self.assertIn("verify_v1_testnet_receipts.py", stdout)
        self.assertIn("- --receipts", stdout)
        self.assertEqual(self.events(), [])

    def test_offline_pipeline_and_manifest(self):
        self.probe_data()
        code, stdout, stderr = self.run_offline("--require-complete", "--eth-usd", "1200")
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["manifest"], "campaign_manifest.json")
        manifest = self.assert_manifest("offline-only")
        self.assertEqual(manifest["input_sha256"], {})
        self.assertEqual(manifest["eth_usd"], 1200)
        self.assertEqual(len(self.load("prover_cpu.json")["rows"]), 54)
        self.assertTrue(all(
            len(entry["offchain_prover_distinct_keys"]) == 7
            for entry in self.load("dossier.json")["schemes"].values()
        ))
        events = self.events()
        self.assertEqual(events[:3], ["forge-direct", "forge-stark", "native-sign-verify"])
        self.assertEqual(events[3], f"prove-{SCHEMES[0]}-1")
        self.assertLess(events.index("validate-prover_n16384"), events.index("capacity"))
        self.assertEqual(events[-1], "render-dossier")

    def test_live_pipeline_and_manifest(self):
        self.probe_data()
        code, _, stderr = self.invoke(*self.receipts(), "--out-dir", "campaign",
                                      "--repeat", "--allow-synthetic")
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(self.events()[0], "verify-receipts")
        manifest = self.assert_manifest("live-testnet", synthetic=True)
        self.assertIn("Campaign contains synthetic evidence", (self.out / "dossier.md").read_text())
        self.assertTrue(all(row["synthetic"] for row in self.load("direct.json")["rows"]))
        for key, name in (("receipts", "saved.json"), ("manifest", "deployments.json")):
            self.assertEqual(manifest["input_sha256"][key], hashlib.sha256(
                (self.root / name).read_bytes()
            ).hexdigest())
        self.assertEqual(len(self.load("receipts.json")["rows"]), 2)
        receipts = self.load("dossier.json")["schemes"][SCHEMES[0]]["testnet_receipts"]
        self.assertEqual({row["chain_id"] for row in receipts}, {11_155_111, 84_532})
        self.assertTrue(all(row["rpc_receipt"]["gasUsed"] == hex(row["tx_gas_eip7623"])
                            for row in receipts))

    def test_stage_failure_stops_pipeline(self):
        self.probe_data()
        (self.root / "fail-stage").write_text("forge-stark")
        status, _, stderr = self.run_offline()
        self.assertEqual(status, 1)
        self.assertIn("forge-stark exited with status 7", stderr)
        self.assertEqual(self.events(), ["forge-direct", "forge-stark"])
        self.assertFalse((self.out / "campaign_manifest.json").exists())

    def test_missing_stage_artifact_stops_before_dossier(self):
        (self.root / "omit-verification").touch()
        status, _, stderr = self.invoke(*self.receipts(), "--out-dir", "campaign")
        self.assertEqual(status, 1)
        self.assertIn("missing or unsafe receipt verification summary", stderr)
        self.assertEqual(self.events(), ["verify-receipts"])
        self.assertFalse((self.out / "campaign_manifest.json").exists())

    def test_forge_success_without_measurements_fails_closed(self):
        (self.root / "no-probe-rows").touch()
        status, _, stderr = self.run_offline()
        self.assertEqual(status, 1)
        self.assertIn("no measurement rows", stderr)
        self.assertEqual(self.events(), ["forge-direct"])

    def test_failed_live_verification_never_starts_offline_probes(self):
        (self.root / "fail-stage").write_text("verify-receipts")
        status, _, stderr = self.invoke(*self.receipts(), "--out-dir", "campaign")
        self.assertEqual(status, 1)
        self.assertIn("verify-receipts exited with status 7", stderr)
        self.assertEqual(self.events(), ["verify-receipts"])

    def test_incomplete_receipt_verification_stops_pipeline(self):
        (self.root / "omit-verified-hash").touch()
        status, _, stderr = self.invoke(*self.receipts(), "--out-dir", "campaign")
        self.assertEqual(status, 1)
        self.assertIn("absent from the verification summary", stderr)
        self.assertEqual(self.events(), ["verify-receipts"])

    def test_require_complete_rejects_allow_synthetic(self):
        status, _, stderr = self.run_offline("--require-complete", "--allow-synthetic")
        self.assertEqual(status, 1)
        self.assertIn("--require-complete rejects --allow-synthetic", stderr)
        self.assertEqual(self.events(), [])

    def test_synthetic_flags_require_opt_in(self):
        for flag in ("--repeat", "--synthetic"):
            with self.subTest(flag=flag):
                status, _, stderr = self.run_offline(flag)
                self.assertEqual(status, 1)
                self.assertIn("require --allow-synthetic", stderr)
        self.assertEqual(self.events(), [])

    def test_synthetic_probe_rows_rejected_even_without_flags(self):
        self.probe_data(synthetic=True)
        status, _, stderr = self.run_offline()
        self.assertEqual(status, 1)
        self.assertIn("synthetic evidence requires --allow-synthetic", stderr)
        self.assertEqual(self.events(), ["forge-direct"])

    def test_synthetic_capacity_report_requires_opt_in(self):
        self.probe_data()
        (self.root / "synthetic-capacity").touch()
        status, _, stderr = self.run_offline()
        self.assertEqual(status, 1)
        self.assertIn("synthetic evidence requires --allow-synthetic", stderr)
        self.assertEqual(self.events()[-1], "capacity")
        self.assertFalse((self.out / "campaign_manifest.json").exists())

        self.out = self.root / "opted-in"
        status, _, stderr = self.invoke(
            "--offline-only", "--out-dir", "opted-in", "--allow-synthetic",
        )
        self.assertEqual((status, stderr), (0, ""))
        self.assert_manifest("offline-only", synthetic=True)

    def test_symlinked_output_and_parent_rejected(self):
        target = self.root / "target"
        target.mkdir()
        self.out.symlink_to(target, target_is_directory=True)
        for name in ("campaign", "campaign/subdir"):
            with self.subTest(name=name):
                status, _, stderr = self.invoke("--offline-only", "--out-dir", name)
                self.assertEqual(status, 1)
                self.assertIn("symlinked", stderr)
        self.assertEqual(list(target.iterdir()), [])
        self.assertEqual(self.events(), [])

    def test_environment_path_rejected(self):
        args = (
            ("--offline-only", "--out-dir", ".env/campaign"),
            ("--offline-only", "--out-dir", ".envrc/campaign"),
            ("--live-testnet", "--out-dir", "campaign", "--receipts", ".env",
             "--manifest", "deployments.json"),
            ("--live-testnet", "--out-dir", "campaign", "--receipts", ".envrc",
             "--manifest", "deployments.json"),
            ("--live-testnet", "--out-dir", "campaign", "--receipts", "saved.json",
             "--manifest", "config/.env.local"),
            ("--live-testnet", "--out-dir", "campaign", "--receipts", "saved.json",
             "--manifest", "config/.envrc"),
        )
        for invocation in args:
            with self.subTest(invocation=invocation):
                status, _, stderr = self.invoke(*invocation)
                self.assertEqual(status, 1)
                self.assertIn("environment file", stderr)
        self.assertEqual(self.events(), [])

    def test_envrc_in_working_directory_fails_prereqs(self):
        (self.root / ".envrc").touch()
        status, stdout, stderr = self.invoke("--check-prereqs")
        self.assertEqual((status, stderr), (1, ""))
        result = json.loads(stdout)
        self.assertFalse(result["ok"])
        self.assertIn("Forge working directory without dotenv", result["missing"])

    def test_rpc_credentials_rejected_without_echo(self):
        tx_hash = "0x" + "ab" * 32
        for url in (
            "https://name:placeholder@localhost",
            "https://rpc.example/?token=placeholder",
            "https://rpc.example/?apikey=placeholder",
            "https://rpc.example/v2/placeholder",
            "https://rpc.example/v3/placeholder",
            f"https://user:placeholder@sepolia.etherscan.io/tx/{tx_hash}",
            f"https://sepolia.etherscan.io/tx/{tx_hash}?apikey=placeholder",
            f"wss://sepolia.etherscan.io/tx/{tx_hash}",
            f"https://rpc.example/v2/tx/{tx_hash}",
            f"https://rpc.example/{tx_hash}",
        ):
            with self.subTest(url=url):
                args = self.receipts(rpc_urls=[url])
                status, stdout, stderr = self.invoke(*args, "--out-dir", "campaign")
                self.assertEqual(status, 1)
                self.assertIn("credential-bearing RPC URL", stderr)
                self.assertNotIn("placeholder", stdout + stderr)
                # Only the empty output directory may have been created.
                self.assertFalse(any(self.out.iterdir()))
        self.assertEqual(self.events(), [])

    def test_explorer_urls_allowed_in_evidence(self):
        tx_hash = "0x" + "ab" * 32
        addr = "0x" + "12" * 20
        for url in (
            f"https://sepolia.etherscan.io/tx/{tx_hash}",
            f"https://sepolia.etherscan.io/address/{addr}",
            f"https://sepolia.arbiscan.io/tx/{tx_hash}",
            f"https://sepolia.basescan.org/address/{addr}",
            f"https://sepolia-optimism.etherscan.io/tx/{tx_hash}/",
        ):
            with self.subTest(url=url):
                self.assertTrue(suite.rpc_url_is_safe(url))
        self.probe_data()
        args = self.receipts(
            explorer_links=[
                f"https://sepolia.etherscan.io/tx/{tx_hash}",
                f"https://sepolia.basescan.org/address/{addr}",
                f"[tx](https://sepolia.arbiscan.io/tx/{tx_hash})",
            ]
        )
        status, _, stderr = self.invoke(*args, "--out-dir", "campaign")
        self.assertEqual((status, stderr), (0, ""))
        self.assert_manifest("live-testnet")

    def test_invalid_prover_wall_time_or_rss_rejected(self):
        self.probe_data()
        for case in (
            {"median": 0},
            {"median": -1.5},
            {"median": True},
            {"peak_rss_mb": 0},
            {"peak_rss_mb": -42},
            {"peak_rss_mb": None},
        ):
            with self.subTest(case=case):
                (self.root / "bad-prover-timing.json").write_text(json.dumps(case))
                out_name = f"bad-{abs(hash(json.dumps(case, sort_keys=True)))}"
                status, _, stderr = self.invoke("--offline-only", "--out-dir", out_name)
                self.assertEqual(status, 1)
                self.assertIn("missing or invalid prover wall-time or peak RSS", stderr)
                self.assertFalse((self.root / out_name / "campaign_manifest.json").exists())

    def test_calldata_hex_without_0x_prefix_rejected(self):
        for bad_calldata in ("01000002", "0x123", "0x", "0xzzzz", 1234):
            with self.subTest(calldata=bad_calldata):
                args = self.receipts()
                saved = json.loads((self.root / "saved.json").read_text())
                saved["receipts"][0]["calldata_hex"] = bad_calldata
                (self.root / "saved.json").write_text(json.dumps(saved))
                out_name = f"bad-cd-{abs(hash(repr(bad_calldata)))}"
                status, _, stderr = self.invoke(*args, "--out-dir", out_name)
                self.assertEqual(status, 1)
                self.assertIn("calldata_hex must be 0x followed by whole bytes", stderr)
                self.assertFalse((self.root / out_name / "campaign_manifest.json").exists())

    def test_prereq_checks_include_tools_and_missing_script(self):
        status, stdout, stderr = self.invoke("--check-prereqs")
        self.assertEqual((status, stderr), (0, ""))
        self.assertTrue(json.loads(stdout)["ok"])
        (self.root / "quorum/scripts/v1_schema_adapter.py").unlink()
        (self.bin / "cargo").unlink()
        status, stdout, _ = self.invoke("--check-prereqs")
        self.assertEqual(status, 1)
        self.assertEqual(
            json.loads(stdout)["missing"], ["cargo", "quorum/scripts/v1_schema_adapter.py"]
        )
        status, _, stderr = self.run_offline()
        self.assertEqual(status, 1)
        self.assertIn("quorum/scripts/v1_schema_adapter.py", stderr)
        self.assertEqual(self.events(), [])
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
