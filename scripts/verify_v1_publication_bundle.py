#!/usr/bin/env python3
"""Verify saved pq-stark-prover v1.0.0 evidence with the Python stdlib.

Run from the evidence workspace. Use the output directory from
run_v1_full_benchmark_suite.py and the raw run_v1_testnet_campaign.py receipts:

  python3 -B scripts/verify_v1_publication_bundle.py --mode publish \
    --campaign-dir campaign --receipts testnet/receipts.json \
    --manifest testnet/deployments.json --local-build-manifest local/runtime-pins.json \
    --out-json verdict.json --out-md verdict.md

Supply one deployment manifest and one independent local build manifest per
receipt chain. Both use the deployer's contracts schema. The local codehash
pins must come from the locally built runtime with constructor immutables
instantiated for the intended deployment. The gate checks saved evidence
offline and relies on its provenance and the independent pins.

Tolerance is absolute gas units, inclusive, and defaults to zero. On
Arbitrum parity excludes recorded poster gas and uses standard intrinsic
gas. Local previews are always watermarked and may omit the live inputs.
Outputs must be new files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import statistics
import sys
import unicodedata
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path
from urllib.parse import unquote

if __package__:
    from . import bench_offchain_distinct_keys as offchain
    from . import deploy_v1_testnet_verifiers as deploy
else:
    import bench_offchain_distinct_keys as offchain
    import deploy_v1_testnet_verifiers as deploy

sys.path.append(str(Path(__file__).resolve().parents[1] / "quorum" / "scripts"))
import bench_full_6schemes_capacity as capacity
import run_v1_full_benchmark_suite as suite
import verify_v1_testnet_receipts as receipts

matrix = receipts.matrix
# ERC-8569 scheme byte order, starting at 0x01. Reports use these canonical IDs
# unchanged, as the sibling tools do; "lean-sphincs-160" is only an input alias.
SCHEMES = deploy.SCHEMES
BUILTIN_COMMANDS = tuple(
    list(spec.command) for spec in offchain.SCHEMES.values() if spec.command
)
ROLES = {contract.role: contract for contract in deploy.canonical_dag(SCHEMES)}
ROLE_NAMES = deploy.manifest_role_names()
CAP = 16_777_216
MAX_JSON = 64 * 1024 * 1024
SAFE_PART = re.compile(r"[A-Za-z0-9._-]+")
# Either spelling of a repeated, skipped, synthetic or checkpoint-resumed run.
FLAG = re.compile(
    r"(?<![\w-])--(repeat|skip[-_]l2|synthetic|checkpoint[-_]dir)(?![A-Za-z0-9])", re.IGNORECASE,
)
SECRET = re.compile(
    r"(?:private[-_ ]?key|(?:signing|deploy(?:er)?)[-_ ]?key|"
    r"(?:rpc[-_ ]?api|api|rpc|auth|access|refresh)[-_ ]?(?:key|token)|"
    r"mnemonic|seed[-_ ]?phrase|wallet[-_ ]?seed|password|authorization|client[-_ ]?secret)",
    re.IGNORECASE,
)
ASSIGNMENT = re.compile(rf"(?:\b{SECRET.pattern}\s*[:=]|--{SECRET.pattern}\b)", re.IGNORECASE)
PROVIDER_TOKEN = re.compile(
    r"(?:\b(?:sk-(?:proj-)?[\w-]{16,}|(?:ghp_|github_pat_|xox[baprs]-)[\w-]{12,})"
    r"|\bBearer\s+[\w./+\-=]{8,}|-----BEGIN [^-\r\n]*PRIVATE KEY-----)", re.IGNORECASE,
)
SECRET_WORD = re.compile(r"(?<![\w])(?:0x)?[a-f0-9]{64}(?![\w])", re.IGNORECASE)
HASH_FIELDS = {
    "sha256", "git_sha", "codehash", "code_hash", "codeHash", "txHash", "tx_hash", "transactionHash",
    "stdout_sha256", "stderr_sha256", "source_sha256", "environment_sha256",
    "plan_sha256", "pubkey_digests", "verified_tx_hashes",
}
MARKER_FIELDS = {
    "repeat", "skipl2", "synthetic", "syntheticrequested", "dryrun",
    "v1benchmarkrepeat", "v1benchmarksynthetic",
}
WATERMARK = "LOCAL PREVIEW — NOT FOR PUBLICATION"
BAD_INPUT = (
    OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError,
    RecursionError, offchain.BenchError, suite.CampaignError,
)


class GateError(ValueError):
    """A fixed diagnostic safe for public output."""


def require(condition, reason):
    if not condition:
        raise GateError(reason)


def encode(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def components(value):
    parts = value.split("/")
    require(all(SAFE_PART.fullmatch(part) and part not in {".", ".."}
                and not suite.env_file(part.lower()) and part.lower() != ".git"
                for part in parts), "unsafe workspace path")
    return parts


def relative_path(name, root):
    if os.path.isabs(name):
        prefix = os.fspath(root) + "/"
        require(name.startswith(prefix), "path is outside the evidence workspace")
        name = name[len(prefix):]
    components(name)
    return name


@contextmanager
def file_parent(root_fd, name):
    *parents, leaf = components(name)
    fd = os.dup(root_fd)
    try:
        for part in parents:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd, leaf
    finally:
        os.close(fd)


def read_json(root_fd, name):
    with file_parent(root_fd, name) as (parent, leaf):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        before = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "unsafe JSON input file")
        with os.fdopen(os.open(leaf, flags, dir_fd=parent), "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and (info.st_dev, info.st_ino) == (before.st_dev, before.st_ino),
                    "unsafe JSON input file")
            require(info.st_size <= MAX_JSON, "JSON input exceeds the size limit")
            raw = stream.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON, "JSON input exceeds the size limit")
    return suite.decode_json(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest(), len(raw)


def scan(document):
    """Find sensitive fields, credential-shaped strings and fixture markers."""
    markers = set()

    def visit(value, field="", *, is_key=False, mapped_hash=False, allow_artifact_checkpoint=False):
        if type(value) is dict:
            for key, child in value.items():
                visit(key, is_key=True)
                normalized = re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", key).lower())
                require(
                    not SECRET.fullmatch(normalized)
                    and normalized not in {"secret", "token", "credential", "credentials", "secretkey"},
                    "secret or credential field in JSON evidence",
                )
                if normalized in MARKER_FIELDS and child not in (False, None, "", "0", "false"):
                    markers.add("synthetic, repeated or dry-run evidence")
                # Matches distinctKeys and its distinct_keys alias.
                if (normalized == "distinctkeys" and child is False) or (
                        key == "synthetic_evidence" and child):
                    markers.add("synthetic, repeated or dry-run evidence")
                # Builtin quorum-prover uses --checkpoint-dir {artifacts} to emit
                # fresh per-run proof artifacts (run_once creates a new directory
                # and parse_quorum enforces l0_real_proved == capacity).
                builtin_command = (
                    key == "command"
                    and value.get("command_source") == "builtin"
                    and type(child) is list
                    and child in BUILTIN_COMMANDS
                )
                visit(
                    child,
                    key,
                    mapped_hash=field in ("artifacts", "input_sha256", "manifests"),
                    allow_artifact_checkpoint=builtin_command,
                )
        elif type(value) is list:
            for idx, child in enumerate(value):
                skip_cp = (
                    allow_artifact_checkpoint
                    and child == "--checkpoint-dir"
                    and idx + 1 < len(value)
                    and value[idx + 1] == offchain.ARTIFACT_ARG
                )
                visit(child, field, allow_artifact_checkpoint=skip_cp)
        elif type(value) is str:
            text = unicodedata.normalize("NFKC", value)
            for _ in range(3):
                decoded = unquote(text)
                if decoded == text:
                    break
                text = decoded
            require(not (ASSIGNMENT.search(text) or PROVIDER_TOKEN.search(text)),
                    "secret or credential material in evidence")
            if "://" in text:
                require(all(suite.rpc_url_is_safe(url) for url in receipts.URL.findall(text)),
                        "credential-bearing URL in evidence")
                text = receipts.URL.sub(" ", text)
            if not ((mapped_hash or field in HASH_FIELDS) and SECRET_WORD.fullmatch(text)):
                require(not SECRET_WORD.search(text), "unclassified key material in evidence")
            for flag in FLAG.findall(text):
                if allow_artifact_checkpoint and flag.lower() == "checkpoint-dir":
                    continue
                markers.add("--" + flag.lower())
            if not is_key and text in ("repeated_witness", "SYNTHETIC"):
                markers.add("synthetic, repeated or dry-run evidence")

    visit(document)
    return markers


def index_rows(document, counts):
    result = {}
    for row in capacity.input_rows(document, "evidence"):
        scheme = capacity.scheme_id(row["scheme"], "evidence scheme")
        n = row["n"]
        require(type(n) is int and n in counts, "unsupported signer count")
        require((scheme, n) not in result, "duplicate scheme and signer count")
        result[scheme, n] = row
    return result


def numeric(value):
    return type(value) in (float, int) and math.isfinite(value) and value > 0


def campaign_index(document):
    require(
        type(document["schema_version"]) is int and document["schema_version"] == 1
        and document["release"] == suite.RELEASE and document["schemes"] == list(SCHEMES)
        and document["limits"] == suite.LIMITS and suite.LIMITS["osaka_tx_gas"] == CAP
        and document["direct_counts"] == list(suite.DIRECT)
        and document["stark_counts"] == list(suite.SWEEP)
        and document["mode"] in ("offline-only", "live-testnet")
        and type(document["synthetic"]) is bool
        and offchain.is_int(document["runs_per_slot"], 1)
        and document["runs_per_slot"] <= offchain.MAX_RUNS,
        "campaign release, scheme matrix, or Osaka limits are invalid",
    )
    index = document["artifacts"]
    require(type(index) is dict and 0 < len(index) <= 100_000, "invalid campaign artifact index")
    for name, digest in index.items():
        components(name)
        require(offchain.is_digest(digest), "invalid campaign artifact digest")
    return index


class Gate:
    def __init__(self, fd, args):
        self.fd = fd
        self.args = args
        self.checks = {}
        self.schemes = {scheme: {"checks": {}, "measurements": {}} for scheme in SCHEMES}
        self.markers = set()
        self.input_digests = {}
        self.exclusions = []
        self.oversized_receipts = []

    def record(self, name, reason, *, scheme=None, status="PASS"):
        target = self.checks if scheme is None else self.schemes[scheme]["checks"]
        target[name] = {"status": status, "reason": reason}

    def check(self, name, operation, reason, *operands, scheme=None):
        try:
            result = operation(*operands)
        except GateError as exc:
            self.record(name, str(exc), scheme=scheme, status="FAIL")
        except BAD_INPUT:
            self.record(name, reason, scheme=scheme, status="FAIL")
        else:
            self.record(name, "Evidence consistent", scheme=scheme)
            return result
        return None

    def load(self, name, label=None):
        document, digest, size = read_json(self.fd, name)
        self.markers.update(scan(document))
        if label is not None:
            self.input_digests[label] = digest
        return document, digest, size

    def campaign(self):
        directory = self.args.campaign_dir
        header, _, _ = self.load(f"{directory}/campaign_manifest.json", "campaign")
        index = campaign_index(header)
        required = {"direct.json", "stark.json", "offchain.json", "prover_cpu.json", "capacity.json"}
        if header["mode"] == "live-testnet":
            required.update(("receipts.json", "receipt_verification.json"))
        require(required <= index.keys(), "missing indexed campaign files")
        documents, sizes = {}, {}
        # Inspect ancillary JSON as well, including every indexed per-run metrics file.
        for name, expected in sorted(index.items()):
            if not name.lower().endswith(".json"):
                continue
            document, digest, size = self.load(f"{directory}/{name}")
            require(digest == expected, "campaign artifact digest mismatch")
            if (name in required or re.fullmatch(r"prover_n\d+\.json", name)
                    or name.endswith("/artifacts/metrics.json")):
                documents[name] = document
                sizes[name] = size
        return header, index, documents, sizes

    def capacity(self, documents, index):
        inputs = {key: documents[f"{key}.json"] for key in ("direct", "stark", "offchain")}
        if "receipts.json" in documents:
            inputs["receipts"] = documents["receipts.json"]
        calls, _, runs, _, _ = capacity.load_evidence(inputs)
        report = documents["capacity.json"]
        digests = {key: index[f"{key}.json"] for key in inputs}
        recomputed = capacity.build_report(inputs, digests, report["prices"])
        require(encode(report) == encode(recomputed), "capacity report disagrees with recomputed evidence")
        require(report["osaka_tx_gas_cap"] == CAP, "capacity report has the wrong Osaka gas cap")
        return calls, runs, report["schemes"]

    def prover(self, slot, entry, cpu, run, call, campaign):
        scheme, _, n = slot
        header, index, documents, sizes = campaign
        name = f"prover_n{n}.json"
        require(entry["status"] == "MEASURED", "off-chain prover run is incomplete")
        # A prover's own count is not evidence. Every multi-slot run lists one digest per key.
        digests = entry["pubkey_digests"]
        require(n == 1 or (entry["distinct_key_evidence"] == "pubkey-digests"
                           and type(digests) is list and len(digests) == n),
                "off-chain prover run lacks one public-key digest per distinct key")
        require(entry["slot_count"] == entry["distinct_keys_count"] == run["distinct_keys"] == n,
                "off-chain slot and distinct-key counts disagree")
        require(run["source_sha256"] == index[name], "off-chain source receipt digest disagrees")
        samples = entry["samples"]
        require(type(cpu["runs"]) is int and cpu["runs"] == header["runs_per_slot"] == len(samples),
                "CPU/RAM sample count disagrees")
        require(numeric(cpu["peak_rss_mb"]) and run["prover_wall_s"] == entry["total_s"]["median"]
                and cpu["peak_rss_mb"] == run["peak_rss_mb"] == entry["peak_rss_mb"],
                "off-chain wall time or peak RAM disagrees")
        for field in ("verifier", "model_id"):
            require(cpu[field] == run[field] == call[field], "off-chain verifier or model disagrees")
        cpu_times, verify_times = [], []
        for sample in samples:
            location = sample["evidence_dir"]
            components(location)
            require(location.startswith(name + ".evidence/"), "sample escapes its evidence directory")
            path = location + "/artifacts/metrics.json"
            metric = documents[path]
            recorded = next((f for f in sample["artifact"]["files"] if f["name"] == "metrics.json"), {})
            require(recorded.get("sha256") == index[path] and recorded.get("bytes") == sizes[path],
                    "prover metrics disagree with the sample artifact digest")
            require(all(numeric(metric[key]) for key in
                        ("cpu_s", "verify_ms", "johnson_bits", "conjectured_bits")),
                    "prover metrics must be positive finite numbers")
            require(all(metric[key] == run[key] for key in ("johnson_bits", "conjectured_bits")),
                    "prover soundness metadata disagrees")
            require(metric["signature_verification"] in ("in_proof", "external"),
                    "invalid prover signature verification profile")
            profile = ("verifier", "model_id", "signature_verification")
            if scheme == "calendar-shrincs":
                require(metric["signing_path"] in ("fast", "fallback", "mixed"),
                        "invalid Calendar-SHRINCS signing path")
                profile += ("signing_path",)
            require(all(metric[key] == cpu[key] for key in profile), "prover sample profile disagrees")
            cpu_times.append(metric["cpu_s"])
            verify_times.append(metric["verify_ms"])
        require(numeric(cpu["median_cpu_s"]) and cpu["median_cpu_s"] == statistics.median(cpu_times)
                and run["verify_ms"] == statistics.median(verify_times),
                "CPU or verification median disagrees with prover samples")
        return cpu["median_cpu_s"], cpu["peak_rss_mb"]

    def local(self, campaign):
        _, index, documents, _ = campaign
        result = self.check("capacity_report", lambda: self.capacity(documents, index),
                            "invalid Forge gas formula, capacity model, or report schema")
        if result is None:
            return {}, {}, {}
        calls, runs, report = result
        cpu = self.check("cpu_index", lambda: index_rows(documents["prover_cpu.json"], suite.SWEEP),
                         "invalid prover CPU schema") or {}
        measured = {}

        def load_prover(filename):
            data = documents[filename]
            offchain.validate_receipt(data)
            return data["schemes"]

        def check_prover(slot, entries):
            scheme, _, n = slot
            return self.prover(slot, entries[scheme], cpu[scheme, n], runs[slot], calls[slot], campaign)

        for scheme in SCHEMES:
            for n in suite.DIRECT:
                run = runs.get((scheme, "direct", n))
                if not (run and numeric(run["sign_ms"]) and numeric(run["verify_ms"])
                        and (run["distinct_keys"] == n or
                             self.args.mode == "local-preview" and run["synthetic"])):
                    self.record(f"native_distinct_keys_{n}", "missing distinct-key native timing evidence",
                                scheme=scheme, status="FAIL")
        for n in sorted({n for _, regime, n in calls if regime == "stark"}):
            entries = self.check(f"prover_receipt_{n}", load_prover,
                                 "invalid or missing six-scheme distinct-key prover receipt",
                                 f"prover_n{n}.json")
            if entries is None:
                continue
            for scheme in SCHEMES:
                slot = (scheme, "stark", n)
                if slot in calls:
                    result = self.check(
                        f"prover_{n}", check_prover, "missing or invalid off-chain CPU/RAM evidence",
                        slot, entries, scheme=scheme,
                    )
                    if result is not None:
                        measured[slot] = result
        maxima = {}
        for scheme in SCHEMES:
            models = [model for model in report[scheme]["capacity_models"]
                      if model["verifier"] == capacity.MERGE_L2]
            maximum = max((model["max_txs_per_stark"] for model in models), default=0)
            model_ids = {model["id"] for model in models if model["max_txs_per_stark"] == maximum}
            call = calls.get((scheme, "stark", maximum))
            if call and call["model_id"] in model_ids:
                maxima[scheme] = maximum
        return calls, measured, maxima

    def deployment_set(self, names, label):
        documents = {}
        for ordinal, name in enumerate(sorted(names), 1):
            document, digest, _ = self.load(name, f"{label}_{ordinal}")
            chain = deploy.validate_manifest(document)
            aliases = receipts.load_deployments(document)
            rows = {row["role"]: row for row in document["contracts"]}
            require(chain not in documents, "duplicate deployment chain")
            require(len({row["address"].lower() for row in rows.values()}) == len(rows),
                    "deployment roles share an address")
            for role, row in rows.items():
                require(row.get("contract_name", role) in {role, ROLE_NAMES[role]},
                        "contract name disagrees with its canonical role")
            documents[chain] = rows, aliases, digest
        return documents

    def deployments(self):
        observed = self.check("deployments", lambda: self.deployment_set(self.args.manifest, "deployment"),
                              "invalid testnet deployment manifest")
        pins = self.check("local_build_pins",
                          lambda: self.deployment_set(self.args.local_build_manifest, "local_build"),
                          "invalid independent local build manifest")
        if observed is None or pins is None:
            return None
        require(observed and observed.keys() == pins.keys(),
                "deployment and build pin chain sets disagree")
        addresses = receipts.DeploymentMap()
        targets = {}
        self.input_digests["manifests"] = {str(chain): observed[chain][2] for chain in sorted(observed)}
        for chain, (rows, aliases, _) in sorted(observed.items()):
            addresses.update(aliases)
            addresses.codehashes.update(aliases.codehashes)
            pin_rows = pins[chain][0]
            for role in sorted(ROLES.keys() | rows.keys() | pin_rows.keys()):
                scope = role.split(".", 1)[0]
                scheme = ("slh-dsa-sha2-128s" if role in deploy.OPTIONAL_SLH_VERIFIERS
                          else scope if scope in SCHEMES else None)
                row, pin = rows.get(role), pin_rows.get(role)
                if row is None or pin is None:
                    reason = "missing deployment role or local build pin"
                elif row["address"] != pin["address"] or row["codehash"].lower() != pin["codehash"].lower():
                    reason = "deployment address or runtime codehash differs from the local build pin"
                elif ("runtime_size_bytes" in row and "runtime_size_bytes" in pin
                      and row["runtime_size_bytes"] != pin["runtime_size_bytes"]):
                    reason = "deployment runtime size differs from the local build pin"
                else:
                    reason = None
                    targets[chain, row["address"].lower()] = role, pin
                self.record(f"{chain}/{role}", reason or "Deployment matches the local runtime pin",
                            scheme=scheme, status="FAIL" if reason else "PASS")
        return addresses, targets

    def receipt_parity(self, raw, index, deployments, calls):
        row = receipts.canonical_fields(raw, "receipt")
        addresses, targets = deployments
        require(type(row.get("status")) is int and row["status"] == 1,
                "receipt reverted or has an invalid status")
        require("codeHash" in row, "receipt has no runtime codeHash")
        require("rlpBytes" in row, "receipt has no measured signed RLP size")
        require(self.args.scope != "direct-only" or row["regime"] in matrix.DIRECT,
                "receipt is outside direct-only scope")
        if type(row["rlpBytes"]) is int and row["rlpBytes"] > matrix.GOSSIP_LIMIT:
            require(self.args.allow_over_128kib_builder and row["regime"] in matrix.STARK,
                    "receipt exceeds the signed RLP ceiling")
        chain = row["chainId"]
        role, pin = targets.get((chain, row["to"].lower()), (None, None))
        require(pin and receipts.normalize_codehash(row["codeHash"], "receipt") == pin["codehash"].lower(),
                "receipt runtime codehash differs from the local build pin")
        rec = receipts.normalize_record(
            row, index, addresses, allow_over_128kib_builder=self.args.allow_over_128kib_builder,
        )
        chain, n, scheme = rec["chain_id"], rec["signers"], rec["scheme"]
        regime = "direct" if rec["regime"] in matrix.DIRECT else "stark"
        slot = (scheme, regime, n)
        require(slot in calls, "receipt has no matching local Forge call")
        call = calls[slot]
        selector = row["calldata_hex"][:10].lower()
        if regime == "direct":
            component = deploy.DIRECT_ADAPTER if selector == matrix.QUORUM_SELECTOR else deploy.DIRECT_VERIFIER
            roles = {deploy.role(scheme, component)}
            require(n == 1 or component == deploy.DIRECT_ADAPTER,
                    "two-signature direct receipt needs a quorum entry point")
        elif rec["mode"] == "merge_tree":
            roles = ({deploy.MERGE_VERIFIER} if call["verifier"] == capacity.MERGE_L2
                     and selector == matrix.MERGE_PROOF_SELECTOR else set())
        else:
            component = deploy.L2_ADAPTER if selector == matrix.QUORUM_SELECTOR else deploy.L2_VERIFIER
            roles = {deploy.role(scheme, component)} if call["verifier"] == capacity.SINGLE_L2 else set()
            if roles and scheme == "slh-dsa-sha2-128s" and selector == matrix.QUORUM_PROOF_SELECTOR:
                roles.update(deploy.OPTIONAL_SLH_VERIFIERS)
            require(selector in matrix.POLICY_OFFSETS, "single-statement receipt must commit to its signer count")
        require(role in roles, "receipt targets the wrong verifier or adapter role for its scheme and regime")
        require(call["code_hash"] is None or rec["code_hash"] == call["code_hash"],
                "receipt runtime codehash differs from local evidence")
        if "codeBytes" in row and "runtime_size_bytes" in pin:
            require(row["codeBytes"] == pin["runtime_size_bytes"], "receipt runtime size disagrees")
        require(all(call[key] == rec[key] for key in ("calldata_bytes", "zero_bytes")),
                "receipt calldata bytes or zero-byte count disagree with Forge")
        actual, expected = rec["gas_used"], call["tx_gas"]
        if chain == receipts.ARBITRUM_SEPOLIA:
            require("gasUsedForL1" in row, "Arbitrum receipt has no poster gas field")
            actual -= row["gasUsedForL1"]
            expected = 21_000 + call["standard_calldata_gas"] + call["exec_gas"]
        require(abs(actual - expected) <= self.args.gas_tolerance,
                "receipt gas drift exceeds the configured tolerance")
        return slot, rec, {"chain_id": chain, "gas_used": rec["gas_used"],
                           "comparable_gas": actual, "expected_gas": expected,
                           **{key: rec[key] for key in receipts.SUBMISSION_FIELDS if key in rec}}

    def live(self, calls, campaign):
        if not (self.args.receipts or self.args.manifest or self.args.local_build_manifest):
            status = "SKIP" if self.args.mode == "local-preview" else "FAIL"
            self.record("live_receipts", "No live receipt and deployment evidence supplied", status=status)
            return {}
        require(self.args.receipts and self.args.manifest and self.args.local_build_manifest,
                "live evidence requires a receipt bundle, deployment manifests and local build pins")
        require(not {p.casefold() for p in self.args.manifest}
                & {p.casefold() for p in self.args.local_build_manifest},
                "local build pins must be a separate input")
        bundle, digest, _ = self.load(self.args.receipts, "receipts")
        deployments = self.deployments()
        items = receipts.check_document(bundle, receipts.BUNDLE_KIND, "receipts", "bundle")
        require(bundle.get("scope", "all") in ("all", self.args.scope),
                "receipt bundle scope differs from publication scope")
        require(items, "receipt bundle is empty")
        if deployments is None:
            return {}
        self.exclusions = receipts.check_exclusions(bundle, deployments[0])
        if campaign and campaign[0]["mode"] == "live-testnet":
            header, _, documents, _ = campaign
            hashes = header["input_sha256"]
            supplied = self.input_digests["manifests"]
            require(hashes["receipts"] == digest
                    and ("manifests" in hashes or "manifest" in hashes)
                    and ("manifests" not in hashes or hashes["manifests"] == supplied)
                    and ("manifest" not in hashes or list(supplied.values()) == [hashes["manifest"]]),
                    "live benchmark campaign inputs disagree with supplied receipt or deployment file")
            expected = receipts.verify(
                bundle, deployments[0], strict=True, scope=self.args.scope,
                allow_over_128kib_builder=self.args.allow_over_128kib_builder,
            )
            require(encode(expected) == encode(documents["receipt_verification.json"]),
                    "saved receipt verification summary disagrees with recomputed verification")
            joined = {"schema_version": 1, "rows": [r for r, _ in suite.verified_rows(bundle, expected)]}
            require(encode(joined) == encode(documents["receipts.json"]),
                    "capacity receipt rows disagree with the verified live bundle")
        result, seen, chains = {}, set(), set()
        excluded = {(r["chain_id"], r["scheme"], r["regime"], r["signers"]) for r in self.exclusions}
        for index, row in enumerate(items):
            declared = row.get("scheme", row.get("scheme_id")) if type(row) is dict else None
            scheme = suite.canonical_scheme(declared) if type(declared) is str else None
            verified = self.check(
                f"receipt_{index + 1}",
                self.receipt_parity,
                "receipt failed schema, calldata policy, deployment, floor or gas cap checks",
                row, index, deployments, calls, scheme=scheme if scheme in SCHEMES else None,
            )
            if verified is None:
                continue
            slot, receipt, parity = verified
            chain = receipt["chain_id"]
            key = chain, receipt["tx_hash"]
            require(key not in seen, "duplicate transaction receipt")
            require((chain, receipt["scheme"], receipt["regime"], receipt["signers"]) not in excluded,
                    "oversized fixture exclusion overlaps a receipt")
            seen.add(key)
            chains.add(chain)
            if receipt["over_limit"]:
                self.oversized_receipts.append({
                    "chain_id": chain, "scheme": receipt["scheme"], "regime": receipt["regime"],
                    "signers": receipt["signers"], "rlp_bytes": receipt["rlp_bytes"],
                    "tx_hash": receipt["tx_hash"], **{key: receipt[key] for key in receipts.SUBMISSION_FIELDS},
                })
            result.setdefault(slot, []).append(parity)
        require(chains == {chain for chain, _ in deployments[0]}, "a deployment chain lacks valid receipts")
        if self.args.scope == "direct-only":
            require(all({row["chain_id"] for row in result.get((scheme, "direct", n), [])} == chains
                        for scheme in SCHEMES for n in suite.DIRECT),
                    "direct-only scope requires both Direct regimes for every scheme and chain")
        return result

    def completeness(self, calls, measured, maxima, live):
        need_live = self.args.mode == "publish" or self.args.receipts is not None
        for scheme in SCHEMES:
            single = [(scheme, "stark", n) for name, regime, n in calls
                      if name == scheme and regime == "stark"
                      and calls[name, regime, n]["verifier"] == capacity.SINGLE_L2
                      and n in matrix.REGIMES.values()]
            single.sort(key=lambda slot: (slot not in live, slot not in measured, slot[2]))
            slots = {
                "direct_1sig": (scheme, "direct", 1),
                "direct_2sig": (scheme, "direct", 2),
                "stark_l2": single[0] if single else None,
                "merge_tree_max": (scheme, "stark", maxima.get(scheme)),
            }
            for label, slot in slots.items():
                call = calls.get(slot)
                if call is None:
                    self.record(label, "missing required local Forge measurement or MergeTree maximum",
                                scheme=scheme, status="FAIL")
                    continue
                parity = sorted(live.get(slot, ()),
                                key=lambda row: (row["chain_id"], row["gas_used"]))
                view = {"signers": slot[2], "forge_tx_gas": call["tx_gas"], "receipt_parity": parity}
                self.schemes[scheme]["measurements"][label] = view
                if slot in measured:
                    view["median_cpu_s"], view["peak_rss_mb"] = measured[slot]
                if label in ("stark_l2", "merge_tree_max") and slot not in measured:
                    reason = "missing matched distinct-key CPU/RAM run"
                elif self.args.scope == "direct-only" and label in ("stark_l2", "merge_tree_max"):
                    self.record(label, "Live receipt outside direct-only scope", scheme=scheme, status="SKIP")
                    continue
                elif need_live and slot not in live:
                    reason = "missing matching live receipt"
                else:
                    reason = None
                self.record(label, reason or "Required evidence present",
                            scheme=scheme, status="FAIL" if reason else "PASS")

    def run(self):
        campaign = self.check("campaign", self.campaign, "unable to read campaign evidence safely")
        calls, measured, maxima = self.local(campaign) if campaign else ({}, {}, {})
        live = self.check("live_evidence", lambda: self.live(calls, campaign),
                          "invalid, missing or unsafe live evidence") or {}
        self.completeness(calls, measured, maxima, live)
        if self.markers:
            self.record("evidence_mode", "Fixture markers recorded (" + ", ".join(sorted(self.markers)) + ")",
                        status="FAIL" if self.args.mode == "publish" else "WARN")
        else:
            self.record("evidence_mode", "No synthetic or incomplete fixture markers")
        checks = [self.checks, *(result["checks"] for result in self.schemes.values())]
        passed = all(check["status"] != "FAIL" for section in checks for check in section.values())
        return {
            "schema_version": 1, "release": suite.RELEASE, "mode": self.args.mode,
            "verdict": "PASS" if passed else "FAIL",
            "publication_ready": passed and self.args.mode == "publish" and self.args.scope == "all",
            "scope": self.args.scope,
            receipts.EXCLUSIONS: self.exclusions,
            "oversized_receipts": sorted(self.oversized_receipts, key=lambda row: (row["chain_id"], row["tx_hash"])),
            "watermark": WATERMARK if self.args.mode == "local-preview" else None,
            "gas_tolerance": self.args.gas_tolerance, "osaka_tx_gas_cap": CAP,
            "input_sha256": self.input_digests, "checks": self.checks,
            "schemes": {
                scheme: {"scheme_id": f"0x{i:02x}", **self.schemes[scheme]}
                for i, scheme in enumerate(SCHEMES, 1)
            },
        }


def markdown(verdict):
    lines = ["# pq-stark-prover v1.0.0 publication gate", ""]
    if verdict["watermark"]:
        lines += [f"**{WATERMARK}**", ""]
        if verdict["checks"]["evidence_mode"]["status"] == "WARN":
            lines += ["**Synthetic, repeated, or incomplete fixture markers detected.**", ""]
    lines += [
        f"**Gate verdict {verdict['verdict']}**", "",
        f"Receipt scope {verdict['scope']}.", "",
        f"Osaka transaction gas cap {CAP:,}. Receipt tolerance {verdict['gas_tolerance']:,} gas.",
        "Forge transaction gas includes the EIP-7623 floor. Receipt parity uses saved testnet evidence.", "",
        ("| Scheme | ID | Direct 1 gas | Direct 2 gas | Single L2 signers | Single L2 gas | "
         "MergeTree modeled max | MergeTree gas | Single L2 CPU s | Single L2 RAM MB | "
         "MergeTree CPU s | MergeTree RAM MB | Matched receipts |"),
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for scheme in SCHEMES:
        item = verdict["schemes"][scheme]
        row = item["measurements"]
        fields = [
            ("direct_1sig", "forge_tx_gas"), ("direct_2sig", "forge_tx_gas"),
            ("stark_l2", "signers"), ("stark_l2", "forge_tx_gas"),
            ("merge_tree_max", "signers"), ("merge_tree_max", "forge_tx_gas"),
            ("stark_l2", "median_cpu_s"), ("stark_l2", "peak_rss_mb"),
            ("merge_tree_max", "median_cpu_s"), ("merge_tree_max", "peak_rss_mb"),
        ]
        cells = [scheme, item["scheme_id"], *(str(row.get(mode, {}).get(field, "n/a"))
                                              for mode, field in fields)]
        cells.append(str(sum(len(view["receipt_parity"]) for view in row.values())))
        lines.append("| " + " | ".join(cells) + " |")
    if verdict[receipts.EXCLUSIONS] or verdict["oversized_receipts"]:
        lines += ["", "## Proofs above the public RPC size limit", ""]
        for row in verdict[receipts.EXCLUSIONS]:
            lines.append(f"- Excluded {row['chain_id']}/{row['scheme']}/{row['regime']}/{row['signers']} "
                         f"({row['signed_rlp_upper_bytes']:,} bytes RLP upper bound). {row['submission_channel']}")
        for row in verdict["oversized_receipts"]:
            lines.append(f"- Receipt {row['chain_id']}/{row['scheme']}/{row['regime']}/{row['signers']} "
                         f"({row['rlp_bytes']:,} signed RLP bytes). {row['submission_channel']}")
    return "\n".join(lines) + "\n"


def write_reports(fd, outputs):
    # Stage complete files and publish without replacing evidence or following symlinks.
    with ExitStack() as cleanup:
        staged = []
        for name, payload in outputs:
            parent, leaf = cleanup.enter_context(file_parent(fd, name))
            temp = f".publication-{uuid.uuid4().hex}"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(temp, flags, 0o644, dir_fd=parent), "w", encoding="utf-8") as file:
                cleanup.callback(os.unlink, temp, dir_fd=parent)
                file.write(payload)
                file.flush()
                os.fsync(file.fileno())
            staged.append((parent, temp, leaf))
        created = []
        try:
            for parent, temp, leaf in staged:
                os.link(temp, leaf, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                created.append((parent, temp, leaf))
        except OSError:
            for parent, temp, leaf in created:
                before = os.stat(temp, dir_fd=parent, follow_symlinks=False)
                after = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                if os.path.samestat(before, after):
                    os.unlink(leaf, dir_fd=parent)
            raise


def main(argv=None):
    parser = matrix.Parser(description=__doc__, allow_abbrev=False,
                           formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", choices=("publish", "local-preview"), required=True)
    parser.add_argument("--campaign-dir", required=True)
    parser.add_argument("--receipts")
    parser.add_argument("--manifest", action="append", default=[])
    receipts.add_submission_options(parser)
    parser.add_argument("--local-build-manifest", action="append", default=[])
    parser.add_argument("--gas-tolerance", type=int, default=0)
    parser.add_argument("--out-json", required=True)
    parser.add_argument("--out-md", required=True)
    args = parser.parse_args(argv)
    try:
        require(0 <= args.gas_tolerance < CAP, "gas tolerance is outside the supported range")
        root = Path.cwd()
        for field in ("campaign_dir", "receipts", "out_json", "out_md"):
            value = getattr(args, field)
            if value is not None:
                setattr(args, field, relative_path(value, root))
        for field in ("manifest", "local_build_manifest"):
            setattr(args, field, [relative_path(value, root) for value in getattr(args, field)])
        require(args.out_json.casefold() != args.out_md.casefold(), "output files must be distinct")
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            verdict = Gate(fd, args).run()
            report = markdown(verdict)
            scan(report)
            write_reports(fd, [
                (args.out_md, report),
                (args.out_json, json.dumps(verdict, indent=2, allow_nan=False) + "\n"),
            ])
        finally:
            os.close(fd)
    except GateError as exc:
        print(f"Gate error: {exc}", file=sys.stderr)
        return 2
    except BAD_INPUT:
        print("Gate error: unable to process evidence or create reports safely", file=sys.stderr)
        return 2
    if verdict["watermark"]:
        print(WATERMARK)
    print(verdict["verdict"])
    return int(verdict["verdict"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
