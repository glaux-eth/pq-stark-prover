#!/usr/bin/env python3
"""Run the v1.0.0 six-scheme benchmark campaign from the repository root.

Start with --plan. The full campaign needs measurement producers from the
verifier/prover builds under test. By default quorum/benchmarks/v1 provides:

* DirectGas.t.sol and StarkGas.t.sol, run by Forge on Osaka. Each successful
  probe logs one 'V1_BENCHMARK <JSON>' per measurement as {"row": {...}}.
  Use the capacity aggregator's direct/stark row schemas. The STARK probe
  also logs {"model": {...}} declarations in the aggregator's model schema.
  Optional "dossier" metadata on a row supplies runtime_bytes, proof_bytes,
  soundness_bits, signature_verification, and Calendar signing_path.
* An executable bench launcher. 'bench direct' writes the capacity
  aggregator's off-chain rows for direct signing and verification to stdout.
  'bench prove --scheme ID --n N' emits the OFFCHAIN_BENCH protocol and
  writes its proof evidence and metrics.json under OFFCHAIN_BENCH_ARTIFACT_DIR.
  The metrics file supplies measured cpu_s and verify_ms and the separately
  sourced johnson_bits and conjectured_bits used by the capacity report. It
  identifies verifier, model_id, and signature_verification (in_proof or
  external). Calendar runs also give their signing_path. Build provers
  before timing them. Use a single profile per scheme/count.

Use --probe-dir to select a producer directory in this checkout. Pin the
USD price with --eth-usd. Capacity is exact within the supplied model
domains, which must describe the verifier and the transaction payload.
Live mode consumes an already collected receipt bundle and deployment
manifest. Receipt verification is offline consistency checking.
Every run writes pq-selection-dossier.md and pq-executive-matrix.md/.csv.
--require-complete requires all offline measurements and capacity models.
Live receipts can cover a subset of the matrix in either completeness mode.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import stat
import statistics
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

import verify_v1_testnet_receipts as receipt_verifier

ROOT = Path(__file__).resolve().parents[2]
RELEASE = "v1.0.0"
SCHEMES = (
    "slh-dsa-sha2-128s",
    "leansphincs-160",
    "falcon-512",
    "ml-dsa-65",
    "calendar-shrincs",
    "lean-xmss-poseidon2",
)
DIRECT = (1, 2)
SWEEP = (1, 2, 16, 64, 128, 256, 1024, 4096, 16384)
CAPACITIES = SWEEP[2:]
DOSSIER_MD = "pq-selection-dossier.md"
MATRIX_MD = "pq-executive-matrix.md"
MATRIX_CSV = "pq-executive-matrix.csv"
LIMITS = {"osaka_tx_gas": 16_777_216, "signed_rlp_bytes": 128 * 1024}
SEPOLIA = 11_155_111
ARBITRUM = 421_614
L2 = (ARBITRUM, 84_532, 11_155_420)
TOOLS = ("cargo", "forge", "python3", "openssl", "git")
SCRIPTS = {
    "offchain": "scripts/bench_offchain_distinct_keys.py",
    "adapter": "quorum/scripts/v1_schema_adapter.py",
    "receipts": "quorum/scripts/verify_v1_testnet_receipts.py",
    "capacity": "quorum/scripts/bench_full_6schemes_capacity.py",
    "dossier": "scripts/render_pq_selection_dossier.py",
}
RPC_URL = re.compile(r"(?:https?|wss?)://[^\s`'\"<>]+", re.IGNORECASE)
SECRET_PATH_PREFIXES = frozenset({"v1", "v2", "v3", "key", "apikey", "api-key", "token"})
EXPLORER_TX_PATH = re.compile(r"^/tx/0x[0-9a-fA-F]{64}/?$")
EXPLORER_ADDRESS_PATH = re.compile(r"^/address/0x[0-9a-fA-F]{40}/?$")
HEX_BYTES_0X = re.compile(r"0x(?:[0-9a-fA-F]{2})+")
REPEAT = re.compile(r"(?<![A-Za-z0-9_-])--(?:repeat|synthetic)(?![A-Za-z0-9])")
SKIP_L2 = re.compile(r"(?<![A-Za-z0-9_-])--skip[-_]l2(?![A-Za-z0-9])")
MAX_JSON = 64 * 1024 * 1024

# The sibling CLI handles one scheme per call. Keep calls serial in one
# interpreter so process startup is excluded between harness invocations.
PYTHON_BATCH = """\
import json
import runpy
import sys
from pathlib import Path

script, commands = sys.argv[1:]
sys.path.insert(0, str(Path(script).parent))
main = runpy.run_path(script)["main"]
for args in json.loads(commands):
    result = main(args)
    if result:
        raise SystemExit(result)
    if "--out" in args and not Path(args[args.index("--out") + 1]).is_file():
        raise SystemExit(1)
"""

# The adapter CLI has a single signing-path flag and defaults every prover to
# in-proof signature verification. Its API accepts observed coverage by scheme.
ADAPTER_BATCH = """\
import json
import runpy
import sys
from pathlib import Path

script, profiles, calls = sys.argv[1:]
sys.path.insert(0, str(Path(script).parent))
adapter = runpy.run_path(script)
rows = json.loads(Path(profiles).read_bytes())["rows"]
for n, source, out in json.loads(calls):
    profile = {row["scheme"]: row for row in rows if row["n"] == n}
    prover, _ = adapter["convert_offchain"](
        json.loads(Path(source).read_bytes()),
        calendar_signing_path=profile["calendar-shrincs"]["signing_path"],
        signature_verification={
            name: row["signature_verification"] for name, row in profile.items()
        },
        executive=True,
    )
    dossier = adapter["empty_dossier"]("v1.0.0")
    for scheme, cells in prover.items():
        dossier["schemes"][scheme]["offchain_prover_distinct_keys"].update(cells)
    with Path(out).open("x", encoding="utf-8") as target:
        json.dump(dossier, target, indent=2, sort_keys=True, allow_nan=False)
        target.write("\\n")
"""


class CampaignError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CampaignError(message)


def json_text(value):
    return json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def finite_number(token):
    value = float(token)
    require(math.isfinite(value), "non-finite JSON number")
    return value


def decode_json(data):
    return json.loads(
        data, object_pairs_hook=unique_object, parse_float=finite_number,
        parse_constant=finite_number,
    )


def check_path(path, root, label, *, output=False):
    raw_parts = Path(path).parts
    if output:
        require(".." not in raw_parts, f"{label} contains path traversal")
    path = root / path
    paths = (path, *path.parents)
    require(
        not any(map(env_file, path.parts)),
        f"{label} points to an environment file",
    )
    if output:
        require(".." not in path.parts, f"{label} contains path traversal")
        require(not any(p.is_symlink() for p in paths), f"{label} is symlinked")
    resolved = path.resolve()
    require(
        not any(map(env_file, resolved.parts)),
        f"{label} points to an environment file",
    )
    return resolved


def env_file(name):
    return name.lower().startswith(".env")


def regular_file(path, label):
    require(not path.is_symlink() and path.is_file(), f"missing or unsafe {label}")
    return path


def read_json(path, label):
    regular_file(path, label)
    require(0 < path.stat().st_size <= MAX_JSON, f"invalid size for {label}")
    data = decode_json(path.read_bytes())
    require(isinstance(data, dict), f"{label} must be a JSON object")
    return data


def write_json(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as out:
        out.write(json_text(data))


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rpc_url_is_safe(url):
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError:
        return False
    decoded = unquote(url)
    if not (bool(parsed.hostname) and url.isprintable()):
        return False
    if any(mark in decoded for mark in "@?#\\"):
        return False
    raw_path = parsed.path
    explorer_path = raw_path[:-1] if raw_path.endswith((")", ".", ",", ";", "]")) else raw_path
    if parsed.scheme.lower() in ("http", "https") and (
        EXPLORER_TX_PATH.fullmatch(explorer_path)
        or EXPLORER_ADDRESS_PATH.fullmatch(explorer_path)
    ):
        return True
    parts = [part for part in unquote(raw_path).split("/") if part]
    return (
        not any(len(part) >= 16 for part in parts)
        and not SECRET_PATH_PREFIXES.intersection(part.lower() for part in parts[:-1])
    )


def inspect_evidence(data, allow_synthetic):
    """Reject credentials, --skip-l2 flags, and repeated-witness declarations."""
    synthetic = False
    pending = [data]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            require(
                item.get("skip_l2") is not True,
                "evidence contains skip_l2 incomplete prover flag",
            )
            synthetic |= any(item.get(key) is True for key in ("synthetic", "repeat"))
            synthetic |= (
                item.get("distinctKeys") is False or item.get("distinct_keys") is False
            )
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, str):
            require(
                all(rpc_url_is_safe(url) for url in RPC_URL.findall(item)),
                "evidence contains a credential-bearing RPC URL",
            )
            require(
                not SKIP_L2.search(item),
                "evidence contains --skip-l2 incomplete prover flag",
            )
            synthetic |= item == "repeated_witness" or bool(REPEAT.search(item))
    require(allow_synthetic or not synthetic, "synthetic evidence requires --allow-synthetic")
    return synthetic


def relative(path, root):
    return Path(os.path.relpath(path, root)).as_posix()


def probe_rows(stdout, label):
    rows, models, metadata = [], [], {}
    prefix = b"V1_BENCHMARK "
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith(prefix):
            continue
        record = decode_json(line[len(prefix):])
        require(isinstance(record, dict), f"invalid {label} probe record")
        if record.keys() == {"model"} and label == "stark":
            require(isinstance(record["model"], dict), "invalid STARK capacity model")
            models.append(record["model"])
        else:
            require(
                record.keys() in ({"row"}, {"row", "dossier"})
                and isinstance(record["row"], dict)
                and isinstance(record.get("dossier", {}), dict),
                f"invalid {label} probe record",
            )
            row = record["row"]
            rows.append(row)
            metadata[(row.get("scheme"), row.get("n"))] = record.get("dossier", {})
    require(rows, f"{label} Forge probe emitted no measurement rows")
    return rows, models, metadata


def indexed_rows(rows, counts, label):
    require(isinstance(rows, list) and rows, f"{label} requires measurement rows")
    result = {}
    for row in rows:
        require(isinstance(row, dict), f"invalid {label} row")
        scheme, n = row.get("scheme"), row.get("n")
        require(scheme in SCHEMES and type(n) is int and n in counts, f"invalid {label} slot")
        require((scheme, n) not in result, f"duplicate {label} slot")
        result[scheme, n] = row
    return result


def stage(name, command, requires, produces, cpu, *, env=None, calls=None):
    return {
        "name": name, "command": command, "requires": requires, "produces": produces,
        "profile": {"cpu": cpu, "network": "none"},
        **({"environment": env} if env else {}),
        **({"calls": calls} if calls else {}),
    }


class Campaign:
    def __init__(self, args, root):
        self.args = args
        self.root = root
        self.live = args.live_testnet or args.receipts is not None or bool(args.manifest)
        require(not (args.offline_only and self.live), "offline mode cannot take receipts")
        self.out = check_path(args.out_dir or Path("quorum/target/v1-campaign"), root,
                              "--out-dir", output=True)
        self.probes = check_path(args.probe_dir, root, "--probe-dir", output=True)
        require(self.probes.is_relative_to(root), "--probe-dir must be in this checkout")
        self.receipts = check_path(args.receipts, root, "--receipts") if args.receipts else None
        raw_manifests = args.manifest
        if raw_manifests is None or raw_manifests == "":
            raw_manifests = ()
        elif isinstance(raw_manifests, (str, os.PathLike)):
            raw_manifests = (raw_manifests,)
        self.manifests = [check_path(path, root, "--manifest") for path in raw_manifests]
        self.scripts = {key: root / relpath for key, relpath in SCRIPTS.items()}
        self.synthetic = args.repeat or args.synthetic

    def path(self, name):
        return relative(self.out / name, self.root)

    def probe(self, name):
        return relative(self.probes / name, self.root)

    def prereqs(self):
        checks = {}
        for name in TOOLS:
            checks[name] = shutil.which(name) is not None
        checks["/usr/bin/time"] = os.access("/usr/bin/time", os.X_OK)
        checks["Forge working directory without dotenv"] = not any(
            os.path.lexists(path / name)
            for path in (self.root, *self.root.parents)
            for name in (".env", ".envrc")
        )
        files = {
            **{SCRIPTS[key]: path for key, path in self.scripts.items()
               if key != "receipts" or self.live or self.args.check_prereqs},
            "quorum/foundry.toml": self.root / "quorum/foundry.toml",
            **{name: self.probes / name for name in ("DirectGas.t.sol", "StarkGas.t.sol", "bench")},
        }
        for name, path in files.items():
            checks[name] = path.is_file() and not path.is_symlink()
        checks["bench executable"] = os.access(self.probes / "bench", os.X_OK)
        if self.live:
            checks["--receipts"] = self.receipts is not None and self.receipts.is_file()
            checks["--manifest"] = bool(self.manifests) and all(path.is_file() for path in self.manifests)
        if self.args.require_complete:
            checks["--eth-usd"] = self.args.eth_usd is not None
        return {"ok": all(checks.values()), "checks": checks,
                "missing": sorted(name for name, present in checks.items() if not present)}

    def python(self, key, *args):
        return ["python3", "-B", relative(self.scripts[key], self.root), *args]

    def batch(self, key, calls):
        command = self.python(key)
        return [*command[:2], "-c", PYTHON_BATCH, command[2], json.dumps(calls)]

    def plan(self, prerequisites):
        p = self.path
        steps = []
        if self.live:
            receipts = relative(self.receipts, self.root) if self.receipts else "<receipts>"
            manifests = [relative(path, self.root) for path in self.manifests] or ["<manifest>"]
            options = [arg for path in manifests for arg in ("--manifest", path)]
            scope = getattr(self.args, "scope", "all")
            if scope != "all":
                options += ["--scope", scope]
            if getattr(self.args, "allow_over_128kib_builder", False):
                options.append("--allow-over-128kib-builder")
            steps.append(stage(
                "verify-receipts",
                self.python("receipts", "--input", receipts, *options,
                            "--strict", "--out", p("receipt_verification.json")),
                [receipts, *manifests], [p("receipt_verification.json"), p("receipts.json")],
                "low (saved receipt and deployment evidence)",
            ))
        for kind in ("direct", "stark"):
            probe = self.probe(kind.title() + "Gas.t.sol")
            env = {"FOUNDRY_CONFIG": "quorum/foundry.toml", "FOUNDRY_PROFILE": "osaka",
                   "FOUNDRY_TEST": relative(self.probes, self.root)}
            if self.synthetic:
                env["V1_BENCHMARK_SYNTHETIC"] = "1"
            if self.args.repeat:
                env["V1_BENCHMARK_REPEAT"] = "1"
            steps.append(stage(
                f"forge-{kind}",
                ["forge", "test", "--offline", "--isolate", "--color", "never",
                 "--match-path", probe, "--out", p(f".forge/{kind}/out"),
                 "--cache-path", p(f".forge/{kind}/cache"), "-vv"],
                [probe, "quorum/foundry.toml"], [p(f"{kind}.json"), p(f"{kind}_dossier_metrics.json")],
                "local Solidity compilation and EVM execution", env=env,
            ))
        launcher = "./" + self.probe("bench")
        steps.append(stage(
            "native-sign-verify", [launcher, "direct"], [launcher], [p("direct_timings.json")],
            "local CPU, bench signing and native verification",
        ))
        calls = []
        for n in SWEEP:
            out = p(f"prover_n{n}.json")
            for scheme in SCHEMES:
                calls.append([
                    "--run", "--scheme", scheme, "--runs", str(self.args.runs), "--out", out,
                    "--", launcher, "prove", "--scheme", scheme, "--n", str(n),
                ])
            calls.append(["--validate", out])
        prover_outputs = [p(f"prover_n{n}.json") for n in SWEEP]
        steps.append(stage(
            "offchain-distinct-keys", self.batch("offchain", calls), [launcher],
            [*prover_outputs, p("offchain.json"), p("prover_cpu.json")],
            "high (54 serial prover slots; runtime and peak RSS depend on N)",
            calls=[self.python("offchain", *call) for call in calls],
        ))
        capacity = self.python(
            "capacity", "--direct-json", p("direct.json"), "--stark-json", p("stark.json"),
            "--offchain-json", p("offchain.json"), "--json-out", p("capacity.json"),
            "--markdown-out", p("capacity.md"),
        )
        if self.live:
            capacity += ["--testnet-receipts-json", p("receipts.json")]
        if self.args.eth_usd is not None:
            capacity += ["--eth-usd", str(self.args.eth_usd)]
        steps.append(stage(
            "capacity", capacity,
            [p("direct.json"), p("stark.json"), p("offchain.json")]
            + ([p("receipts.json")] if self.live else []),
            [p("capacity.json"), p("capacity.md")], "low (local aggregation)",
        ))
        calls = [[n, p(f"prover_n{n}.json"), p(f"dossier_prover_n{n}.json")] for n in SWEEP]
        adapter = self.python("adapter")
        steps.append(stage(
            "adapt-dossier",
            [*adapter[:2], "-c", ADAPTER_BATCH, adapter[2], p("prover_cpu.json"), json.dumps(calls)],
            [*prover_outputs, p("prover_cpu.json"), p("capacity.json"),
             p("direct_dossier_metrics.json"), p("stark_dossier_metrics.json")]
            + ([p("receipts.json")] if self.live else []),
            [p(f"dossier_prover_n{n}.json") for n in SWEEP] + [p("dossier.json")],
            "low (schema adaptation and evidence join)",
        ))
        reports = [p(name) for name in (DOSSIER_MD, MATRIX_MD, MATRIX_CSV)]
        render = self.python(
            "dossier", "render", p("dossier.json"), "--out", reports[0],
            "--executive-matrix-md", reports[1], "--executive-matrix-csv", reports[2],
        )
        if self.args.eth_usd is not None:
            render += ["--eth-usd", str(self.args.eth_usd)]
        steps.append(stage(
            "render-dossier", render, [p("dossier.json")], reports, "low (Markdown and CSV rendering)",
        ))
        steps.append(stage(
            "hash-artifacts", None, [p("capacity.md"), *reports],
            [p("campaign_manifest.json")], "local disk I/O (SHA-256)",
        ))
        return {
            "schema_version": 1, "release": RELEASE,
            "mode": "live-testnet" if self.live else "offline-only",
            "schemes": SCHEMES, "direct_counts": DIRECT, "stark_counts": SWEEP,
            "limits": LIMITS, "allow_synthetic": self.args.allow_synthetic,
            "synthetic_requested": self.synthetic, "require_complete": self.args.require_complete,
            "eth_usd": self.args.eth_usd,
            "receipt_verification": "offline consistency against the supplied deployment manifest"
            if self.live else None,
            "prerequisites": prerequisites, "steps": steps,
        }

    def run_step(self, step):
        for filename in step["requires"]:
            regular_file(self.root / filename, f'{step["name"]} input')
        # A controlled subprocess environment keeps RPC credentials and
        # Foundry overrides out of the offline execution.
        env = {key: os.environ[key] for key in (
            "PATH", "HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP", "CARGO_HOME",
            "RUSTUP_HOME", "SYSTEMROOT",
        ) if key in os.environ}
        env.update({"PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C", **step.get("environment", {})})
        process = subprocess.run(
            step["command"], cwd=self.root, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
        )
        require(process.returncode == 0, f'{step["name"]} exited with status {process.returncode}')
        return process.stdout

    def accept(self, data):
        self.synthetic |= inspect_evidence(data, self.args.allow_synthetic)
        return data

    def collect_probe(self, name, stdout):
        rows, models, metadata = probe_rows(stdout, name)
        indexed = indexed_rows(rows, SWEEP if name == "stark" else DIRECT, name)
        for item in rows + models:
            is_synthetic = inspect_evidence(item, self.args.allow_synthetic)
            if "n" in item:
                is_synthetic |= inspect_evidence(
                    metadata[(item["scheme"], item["n"])], self.args.allow_synthetic,
                )
            if is_synthetic or self.args.repeat or self.args.synthetic:
                item["synthetic"] = True
                self.synthetic = True
        write_json(self.out / f"{name}.json", {
            "schema_version": 1, "rows": rows, **({"models": models} if name == "stark" else {}),
        })
        write_json(self.out / f"{name}_dossier_metrics.json", {
            "schema_version": 1,
            "rows": [{"scheme": scheme, "n": n, "metrics": metrics}
                     for (scheme, n), metrics in sorted(metadata.items()) if metrics],
        })
        return indexed, metadata

    def collect_offchain(self, native, stark):
        rows, cpu_rows = list(native.values()), []
        for n in SWEEP:
            filename = f"prover_n{n}.json"
            path = self.out / filename
            receipt = self.accept(read_json(path, "distinct-key receipt"))
            require(
                receipt.get("schema_version") == "pq-stark-prover.offchain-bench.v1"
                and set(receipt["schemes"]) == set(SCHEMES),
                "invalid distinct-key receipt schema",
            )
            for scheme in SCHEMES:
                entry = receipt["schemes"][scheme]
                synthetic = inspect_evidence(entry, self.args.allow_synthetic)
                require(
                    entry.get("status") == "MEASURED"
                    and entry.get("slot_count") == entry.get("distinct_keys_count") == n
                    and isinstance(entry.get("samples"), list)
                    and len(entry["samples"]) == self.args.runs,
                    f"incomplete distinct-key measurement for {scheme} N={n}",
                )
                total_s = entry.get("total_s")
                prover_wall_s = total_s.get("median") if isinstance(total_s, dict) else None
                peak_rss_mb = entry.get("peak_rss_mb")
                require(
                    positive(prover_wall_s) and positive(peak_rss_mb),
                    f"missing or invalid prover wall-time or peak RSS for {scheme} N={n}",
                )
                metrics = []
                for sample in entry["samples"]:
                    evidence = Path(sample["evidence_dir"])
                    require(
                        not evidence.is_absolute() and ".." not in evidence.parts
                        and evidence.parts and evidence.parts[0] == filename + ".evidence",
                        "distinct-key evidence directory is outside its receipt",
                    )
                    path = check_path(self.out / evidence / "artifacts/metrics.json", self.root,
                                      "prover metrics", output=True)
                    metric = read_json(path, "prover metrics")
                    synthetic |= inspect_evidence(metric, self.args.allow_synthetic)
                    for field in ("cpu_s", "verify_ms", "johnson_bits", "conjectured_bits"):
                        require(positive(metric.get(field)), f"missing or invalid prover {field}")
                    metrics.append(metric)
                self.synthetic |= synthetic
                soundness = {key: metrics[0][key] for key in ("johnson_bits", "conjectured_bits")}
                profile_keys = ("verifier", "model_id", "signature_verification")
                if scheme == "calendar-shrincs":
                    profile_keys += ("signing_path",)
                profile = {key: metrics[0][key] for key in profile_keys}
                require(
                    profile["signature_verification"] in ("in_proof", "external")
                    and all(isinstance(value, str) and value for value in profile.values())
                    and (scheme != "calendar-shrincs"
                         or profile["signing_path"] in ("fast", "fallback", "mixed")),
                    f"invalid prover profile for {scheme} N={n}",
                )
                require(
                    all(all(run.get(key) == value for key, value in {**soundness, **profile}.items())
                        for run in metrics),
                    f"prover runs disagree on profile or soundness for {scheme} N={n}",
                )
                call = stark.get((scheme, n), {})
                require(
                    all(key not in call or call[key] == profile[key] for key in ("verifier", "model_id")),
                    f"prover profile disagrees with Forge for {scheme} N={n}",
                )
                rows.append({
                    "scheme": scheme, "regime": "stark", "n": n, "distinct_keys": n,
                    "prover_wall_s": prover_wall_s, "peak_rss_mb": peak_rss_mb,
                    "verify_ms": statistics.median(run["verify_ms"] for run in metrics),
                    "source_sha256": sha256(self.out / filename), **soundness,
                    **{key: profile[key] for key in ("verifier", "model_id")},
                    **({"synthetic": True} if synthetic else {}),
                })
                cpu_rows.append({
                    "scheme": scheme, "n": n, "runs": self.args.runs,
                    "median_cpu_s": statistics.median(run["cpu_s"] for run in metrics),
                    "peak_rss_mb": peak_rss_mb, **profile,
                })
        write_json(self.out / "offchain.json", {"schema_version": 1, "rows": rows})
        write_json(self.out / "prover_cpu.json", {"schema_version": 1, "rows": cpu_rows})

    def verify_receipts(self, step):
        files = [self.receipts, *self.manifests]
        digests = {path: sha256(regular_file(path, "receipt input")) for path in files}
        bundle = self.accept(read_json(self.receipts, "receipt bundle"))
        manifests = {}
        for path in self.manifests:
            document = self.accept(read_json(path, "deployment manifest"))
            chains = {chain for chain, _ in receipt_verifier.load_deployments(document)}
            require(not (chains & manifests.keys()), "duplicate chain in deployment manifests")
            manifests.update({chain: digests[path] for chain in chains})
        self.run_step(step)
        require(
            all(sha256(path) == digest for path, digest in digests.items()),
            "receipt inputs changed during verification",
        )
        report = read_json(self.out / "receipt_verification.json", "receipt verification summary")
        rows = verified_rows(bundle, report)
        write_json(self.out / "receipts.json", {"schema_version": 1, "rows": [r for r, _ in rows]})
        input_hashes = {
            "receipts": digests[self.receipts],
            "manifests": {str(chain): manifests[chain] for chain in sorted(manifests)},
        }
        if len(self.manifests) == 1:
            input_hashes["manifest"] = digests[self.manifests[0]]
        return rows, input_hashes

    def check_capacity(self):
        report = self.accept(read_json(self.out / "capacity.json", "capacity report"))
        self.check_report("capacity.md")
        require(
            report.get("kind") == "glaux-full-6schemes-capacity"
            and report.get("schema_version") == 1
            and report.get("stark_sweep") == list(SWEEP)
            and set(report.get("schemes", ())) == set(SCHEMES),
            "invalid capacity report",
        )
        keys = {"direct": "direct.json", "stark": "stark.json", "offchain": "offchain.json"}
        if self.live:
            keys["receipts"] = "receipts.json"
        require(
            report.get("input_sha256") == {key: sha256(self.out / filename) for key, filename in keys.items()},
            "capacity report input digests do not match campaign evidence",
        )
        synthetic = bool(report.get("synthetic_evidence"))
        require(self.args.allow_synthetic or not synthetic,
                "synthetic evidence requires --allow-synthetic")
        self.synthetic |= synthetic
        pending = []
        if self.args.require_complete:
            for scheme in SCHEMES:
                result = report["schemes"][scheme]
                require(result.get("max_txs_per_stark") is not None, f"{scheme} has no capacity maximum")
                for regime, counts in (("direct", DIRECT), ("stark", SWEEP)):
                    views = result[regime]
                    require(tuple(view["n"] for view in views) == counts, "capacity sweep is incomplete")
                    for view in views:
                        # The capacity sibling's strict CLI requires Sepolia
                        # for every slot, including counts the v1 receipt
                        # verifier cannot represent. Receipts are supplemental.
                        if set(view["pending"]) - {"matching Sepolia receipt"}:
                            pending.append(f'{scheme}/{regime}/{view["n"]}')
            require(not pending, "incomplete capacity measurement for " + ", ".join(pending[:6]))
            require(not self.synthetic, "--require-complete rejects synthetic evidence")
        return report

    def assemble_dossier(self, capacity, metadata, receipts):
        dossier = None
        for n in SWEEP:
            adapted = self.accept(read_json(self.out / f"dossier_prover_n{n}.json", "dossier adapter output"))
            require(
                adapted.get("schema") == "pq-selection-dossier/1" and adapted.get("release") == RELEASE
                and set(adapted["schemes"]) == set(SCHEMES),
                "invalid dossier adapter output",
            )
            if dossier is None:
                dossier = adapted
            for scheme, entry in adapted["schemes"].items():
                cell = entry["offchain_prover_distinct_keys"].get(f"C{n}")
                if self.args.require_complete:
                    require(
                        cell is not None,
                        f"incomplete executive prover evidence for {scheme} C{n}",
                    )
                dossier["schemes"][scheme]["offchain_prover_distinct_keys"][f"C{n}"] = cell
        for scheme, entry in dossier["schemes"].items():
            for regime in ("direct", "stark"):
                for view in capacity["schemes"][scheme][regime]:
                    n, call = view["n"], view["onchain"]
                    run = view.get("offchain")
                    if regime == "stark":
                        provers = entry["offchain_prover_distinct_keys"]
                        prover = provers[f"C{n}"]
                        if run and run["synthetic"]:
                            provers[f"C{n}"] = None
                        elif prover and run and prover["soundness_bits"] == run["johnson_bits"]:
                            prover["soundness_model"] = "johnson"
                    profile = metadata[regime].get((scheme, n), {})
                    if not call or call["synthetic"]:
                        continue
                    cell = {
                        "exec_gas": call["exec_gas"], "tx_gas_eip7623": call["tx_gas"],
                        "calldata_bytes": call["calldata_bytes"],
                        "wire_bytes": call["rlp_bytes"], "runtime_bytes": profile.get("runtime_bytes"),
                        "fork": "osaka", "source": "Osaka Forge probe",
                    }
                    if scheme == "calendar-shrincs":
                        cell["signing_path"] = profile.get("signing_path")
                        if cell["signing_path"] is None:
                            continue
                    if regime == "direct":
                        if run and not run["synthetic"]:
                            cell.update(sign_ms=run["sign_ms"], verify_ms=run["verify_ms"])
                        entry[f"direct_{n}sig"] = cell
                    elif "signature_verification" in profile:
                        cell.update({key: profile.get(key) for key in (
                            "proof_bytes", "soundness_bits", "signature_verification",
                        )})
                        cell.update(
                            n=n, verifier=call["verifier"], profile=call["model_id"],
                            minimum_gas_limit=call["minimum_gas_limit"],
                        )
                        entry["stark_l2"][f"C{n}"] = cell
            chain = []
            for row, raw in receipts:
                if row["scheme"] != scheme or row.get("synthetic") or row["chain_id"] == ARBITRUM:
                    continue
                cell = dossier_receipt(row, raw, self.args.receipt_fork)
                if cell is not None:
                    chain.append(cell)
            entry["testnet_receipts"] = chain or None
        write_json(self.out / "dossier.json", dossier)

    def execute(self, plan):
        require(not self.out.exists() or self.out.is_dir(), "--out-dir is not a directory")
        self.out.mkdir(parents=True, exist_ok=True)
        require(not any(self.out.iterdir()), "--out-dir must be empty")
        lock = self.out / ".campaign-running"
        lock.mkdir()
        scratch = self.out / ".forge"
        steps = {step["name"]: step for step in plan["steps"]}
        receipts, inputs, metadata = [], {}, {}
        try:
            if self.live:
                receipts, inputs = self.verify_receipts(steps["verify-receipts"])
            scratch.mkdir()
            _, metadata["direct"] = self.collect_probe(
                "direct", self.run_step(steps["forge-direct"]),
            )
            stark, metadata["stark"] = self.collect_probe(
                "stark", self.run_step(steps["forge-stark"]),
            )
            native = self.accept(decode_json(self.run_step(steps["native-sign-verify"])))
            require(isinstance(native, dict) and native.get("schema_version") == 1,
                    "invalid direct timing schema")
            timings = indexed_rows(native.get("rows"), DIRECT, "direct timing")
            require(all(row.get("regime") == "direct" for row in timings.values()),
                    "native timing rows must have the direct regime")
            write_json(self.out / "direct_timings.json", native)
            self.run_step(steps["offchain-distinct-keys"])
            self.collect_offchain(timings, stark)
            self.run_step(steps["capacity"])
            capacity = self.check_capacity()
            self.run_step(steps["adapt-dossier"])
            self.assemble_dossier(capacity, metadata, receipts)
            self.run_step(steps["render-dossier"])
            self.finish_reports(receipts)
        finally:
            if scratch.exists():
                shutil.rmtree(scratch)
            lock.rmdir()
        self.write_manifest(inputs)

    def check_report(self, filename):
        path = regular_file(self.out / filename, filename)
        require(path.stat().st_size > 0, f"empty {filename}")
        return path

    def finish_reports(self, receipts):
        self.check_report(MATRIX_CSV)
        for filename in ("capacity.md", DOSSIER_MD, MATRIX_MD):
            path = self.check_report(filename)
            with path.open("a", encoding="utf-8") as report:
                if self.synthetic:
                    report.write("\n**Campaign contains synthetic evidence.**\n")
                if filename == DOSSIER_MD:
                    report.write("\nFull signer-count sweep and break-even results: [capacity.md](capacity.md).\n")
                    report.write("\nDistinct-key CPU time and peak RSS: [prover_cpu.json](prover_cpu.json).\n")
                    if receipts:
                        report.write("\nAll verified receipt rows: [receipts.json](receipts.json).\n")

    def write_manifest(self, inputs):
        artifacts = {}
        for path in sorted(self.out.rglob("*")):
            name = path.relative_to(self.out).as_posix()
            mode = path.lstat().st_mode
            require(not env_file(path.name), "generated artifact points to an environment file")
            if stat.S_ISDIR(mode):
                continue
            require(stat.S_ISREG(mode), "non-regular generated artifact")
            require(name not in ("campaign_manifest.json", ".manifest.tmp"), "unexpected campaign manifest")
            artifacts[name] = sha256(path)
        manifest = {
            "schema_version": 1, "release": RELEASE,
            "mode": "live-testnet" if self.live else "offline-only",
            "schemes": SCHEMES, "direct_counts": DIRECT, "stark_counts": SWEEP, "limits": LIMITS,
            "allow_synthetic": self.args.allow_synthetic, "synthetic": self.synthetic,
            "require_complete": self.args.require_complete, "runs_per_slot": self.args.runs,
            "eth_usd": self.args.eth_usd, "input_sha256": inputs, "artifacts": artifacts,
        }
        write_json(self.out / ".manifest.tmp", manifest)
        (self.out / ".manifest.tmp").replace(self.out / "campaign_manifest.json")


def canonical_scheme(scheme):
    return {
        "lean-xmss-poseidon": "lean-xmss-poseidon2",
        "lean-sphincs-160": "leansphincs-160",
    }.get(scheme, scheme)


def receipt_field(row, name, alias):
    return row[name] if name in row else row[alias]


def verified_rows(bundle, summary):
    """Join verified hash/chain/scheme/count groups back to the original rows.

    The verifier's summary omits fields the downstream tools need, including
    the code hash, zero-byte count and signed size. Keep those from the same
    input bundle after the verifier has checked it.
    """
    records = bundle.get("receipts")
    require(
        isinstance(records, list) and records
        and summary.get("kind") == "glaux-v1-testnet-receipt-summary"
        and summary.get("schema_version") == 1
        and summary.get("strict") is True and summary.get("manifest_checked") is True
        and summary.get("warnings") == [] and summary.get("receipt_count") == len(records),
        "receipt verification did not cover the supplied bundle and manifest",
    )
    verified = {}
    for section in ("schemes", "repeated_witness"):
        for scheme, modes in summary[section].items():
            for mode in modes.values():
                if mode is None:
                    continue
                for group in mode["groups"]:
                    for tx in group["verified_tx_hashes"]:
                        key = (group["chain_id"], tx)
                        require(key not in verified, "duplicate verified receipt")
                        verified[key] = (canonical_scheme(scheme), group["regime"], group["signers"], section)
    rows = []
    slots = set()
    for raw in records:
        chain = receipt_field(raw, "chainId", "chain_id")
        tx = receipt_field(raw, "txHash", "tx_hash").lower()
        scheme = canonical_scheme(receipt_field(raw, "scheme", "scheme_id"))
        require((chain, tx) in verified, "receipt is absent from the verification summary")
        checked_scheme, regime, n, section = verified.pop((chain, tx))
        require(
            checked_scheme == scheme and scheme in SCHEMES and regime == raw["regime"],
            "verification summary disagrees with receipt identity",
        )
        synthetic = raw["fixture_mode"] == "repeated_witness"
        require(synthetic == (section == "repeated_witness"), "receipt fixture mode disagrees")
        kind = "direct" if regime in ("direct_1sig", "direct_2sig") else "stark"
        count = {"direct_1sig": 1, "direct_2sig": 2}.get(regime, raw.get("signers", n))
        require(
            type(n) is int and n == count and n in (DIRECT if kind == "direct" else SWEEP)
            and chain in (SEPOLIA, *L2),
            "receipt is outside the campaign matrix",
        )
        slot = (scheme, kind, n, chain)
        require(slot not in slots, "duplicate campaign receipt slot")
        slots.add(slot)
        raw_calldata = receipt_field(raw, "calldata_hex", "calldataHex")
        require(
            isinstance(raw_calldata, str) and HEX_BYTES_0X.fullmatch(raw_calldata) is not None,
            "receipt calldata_hex must be 0x followed by whole bytes",
        )
        calldata = bytes.fromhex(raw_calldata[2:])
        row = {
            "scheme": scheme, "regime": kind, "n": n, "chain_id": chain, "tx_hash": tx,
            "block_number": receipt_field(raw, "blockNumber", "block_number"), "status": raw["status"],
            "success_check": raw["successCheck"], "code_hash": raw["codeHash"],
            "gas_used": receipt_field(raw, "gasUsed", "gas_used"), "calldata_bytes": len(calldata),
            "zero_bytes": calldata.count(0), "rlp_bytes": receipt_field(raw, "rlpBytes", "rlp_bytes"),
            "distinct_keys": None if synthetic else n, "fixture_mode": raw["fixture_mode"],
        }
        require(
            type(raw["status"]) is int and raw["status"] == 1
            and type(row["rlp_bytes"]) is int and row["rlp_bytes"] > len(calldata),
            "invalid receipt status or signed size",
        )
        row.update(receipt_verifier.submission_metadata(
            row["rlp_bytes"], regime, summary.get("allow_over_128kib_builder") is True
        ))
        if synthetic:
            row["synthetic"] = True
        if "l1FeeWei" in raw or "l1_fee_wei" in raw:
            row["l1_fee_wei"] = receipt_field(raw, "l1FeeWei", "l1_fee_wei")
        rows.append((row, raw))
    require(not verified, "receipt verification summary contains unexpected transactions")
    return sorted(rows, key=lambda pair: (
        pair[0]["scheme"], pair[0]["regime"], pair[0]["n"], pair[0]["chain_id"],
    ))


def dossier_receipt(row, raw, fork):
    n = row["n"]
    direct = row["regime"] == "direct"
    if not direct and n not in CAPACITIES:
        return None  # The renderer has capacity labels, while the sweep is by signer count.
    if row["scheme"] == "calendar-shrincs":
        return None  # The receipt verifier's schema carries no signing-path attestation.
    return {
        "path": f"direct_{n}sig" if direct else "stark_l2",
        "capacity": None if direct else f"C{n}",
        "chain_id": row["chain_id"], "tx_hash": row["tx_hash"], "fork": fork,
        "tx_gas_eip7623": row["gas_used"], "exec_gas": None, "wire_bytes": row["rlp_bytes"],
        "source": "Collected testnet receipt with deployment manifest consistency check",
        "rpc_receipt": {
            "transactionHash": row["tx_hash"], "gasUsed": hex(row["gas_used"]),
            "status": hex(row["status"]), "blockNumber": hex(row["block_number"]), "to": raw["to"],
        },
    }


def positive(value):
    return type(value) in (float, int) and math.isfinite(value) and value > 0


def markdown_plan(plan):
    lines = [
        f'# {RELEASE} benchmark campaign ({plan["mode"]})',
        "", "Schemes", "", *(f"- `{scheme}`" for scheme in SCHEMES), "",
        "Direct counts " + ", ".join(map(str, DIRECT)),
        "STARK counts " + ", ".join(map(str, SWEEP)),
        f'Osaka limits {LIMITS["osaka_tx_gas"]:,} gas and {LIMITS["signed_rlp_bytes"]:,} signed RLP bytes',
        f'Synthetic evidence allowed {plan["allow_synthetic"]}', "",
        "## Missing prerequisites", "",
        *(f"- {name}" for name in plan["prerequisites"]["missing"] or ["None"]), "",
        "## Execution order", "",
    ]
    for index, step in enumerate(plan["steps"], 1):
        command = step["command"]
        lines += [
            f'### {index}. {step["name"]}', "",
            f'CPU {step["profile"]["cpu"]}. Network {step["profile"]["network"]}.', "",
            "Requires " + (", ".join(step["requires"]) or "campaign inputs"),
            "Produces " + ", ".join(step["produces"]), "",
        ]
        if command is not None:
            env = [f"{key}={shlex.quote(value)}" for key, value in step.get("environment", {}).items()]
            lines += ["```sh", " ".join([*env, shlex.join(command)]), "```", ""]
        if step.get("calls"):
            lines += ["Batch invocations", "", "```sh", *map(shlex.join, step["calls"]), "```", ""]
    return "\n".join(lines)


def main(argv=None, *, root=ROOT):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--offline-only", action="store_true")
    mode.add_argument("--live-testnet", action="store_true")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--plan", action="store_true")
    action.add_argument("--check-prereqs", action="store_true")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--probe-dir", type=Path, default=Path("quorum/benchmarks/v1"))
    parser.add_argument("--receipts", type=Path)
    parser.add_argument("--manifest", type=Path, action="append", default=[])
    receipt_verifier.add_submission_options(parser)
    parser.add_argument("--receipt-fork", choices=("osaka", "prague"), default="osaka")
    parser.add_argument("--runs", type=int, default=1, help="timed runs per prover slot (1-100)")
    parser.add_argument("--eth-usd", type=float)
    parser.add_argument("--allow-synthetic", action="store_true")
    parser.add_argument("--repeat", action="store_true", help="request repeated-witness Forge fixtures")
    parser.add_argument("--synthetic", action="store_true", help="label the Forge probes as synthetic")
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args(argv)
    try:
        require(args.plan or args.check_prereqs or args.offline_only or args.live_testnet,
                "choose --plan, --check-prereqs, --offline-only or --live-testnet")
        require(args.plan or args.check_prereqs or args.out_dir is not None,
                "campaign execution requires --out-dir")
        require(args.plan or args.check_prereqs or args.live_testnet
                or not (args.receipts or args.manifest), "receipt inputs require --live-testnet")
        require(not (args.require_complete and args.allow_synthetic),
                "--require-complete rejects --allow-synthetic")
        require(args.allow_synthetic or not (args.synthetic or args.repeat),
                "--repeat and --synthetic require --allow-synthetic")
        require(1 <= args.runs <= 100, "--runs must be between 1 and 100")
        require(args.eth_usd is None or positive(args.eth_usd), "--eth-usd must be finite and positive")
        campaign = Campaign(args, root.resolve())
        prereqs = campaign.prereqs()
        if args.check_prereqs:
            print(json_text(prereqs), end="")
            return int(not prereqs["ok"])
        plan = campaign.plan(prereqs)
        if args.plan:
            print(markdown_plan(plan) if args.format == "markdown" else json_text(plan), end="")
            return 0
        require(prereqs["ok"], "missing prerequisites: " + ", ".join(prereqs["missing"]))
        campaign.execute(plan)
        print(json_text({"manifest": "campaign_manifest.json", "synthetic": campaign.synthetic}), end="")
        return 0
    except CampaignError as exc:
        print(f"error: {exc}", file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError):
        print("error: unable to process campaign files or measurement data", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
