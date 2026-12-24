#!/usr/bin/env python3
"""Model v1.0.0 verifier fees offline with Python 3.10+ and the repository scripts.

Pass the campaign's direct.json and stark.json with --direct-json and
--stark-json, or its capacity.json with --summary-json. The flags also accept
renamed copies (e.g. direct_gas.json, stark_gas.json, summary.json). The dossier
renderer bundle omits calldata byte composition.

Example:
  python3 quorum/scripts/model_l1_l2_fee_scenarios.py --summary-json capacity.json \
      --eth-usd 3000 --out-md fees.md --out-csv fees.csv --out-json fees.json

Use --rollup-parameters to override integer fields in ROLLUP_PRESETS with a
JSON object such as {"base": {"gas_price_wei": 30000000}}. Compression ratios
are in basis points of signed RLP bytes; 10000 means 100%. The default prices
and rollup parameters are sensitivity assumptions. The CLI works offline.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass
from decimal import Decimal, localcontext
from pathlib import Path

import bench_full_6schemes_capacity as capacity
from bench_quorum_comparison import (
    BASE_GAS,
    GAS_CAP,
    GOSSIP_LIMIT,
    path_key,
    rlp_tx_bytes,
    write_reports,
)
from v1_testnet_matrix import MAX_ROWS, hex_string, integer

WEI_PER_ETH = 10**18
WEI_PER_GWEI = 10**9
GAS_PER_BLOB = 131_072
L1_PRICES_WEI = (500_000_000, 3 * WEI_PER_GWEI, 15 * WEI_PER_GWEI, 50 * WEI_PER_GWEI)
BLOB_PRICES_WEI = (1, WEI_PER_GWEI, 10 * WEI_PER_GWEI)
REPORT_COUNTS = (1, 2, 4, 8, 16)
SCHEME_NAMES = {
    "slh-dsa-sha2-128s": "SLH-DSA-SHA2-128s",
    "leansphincs-160": "leanSPHINCS-160",
    "ml-dsa-65": "ML-DSA-65",
    "falcon-512": "Falcon-512",
    "lean-xmss-poseidon2": "leanXMSS",
    "calendar-shrincs": "Calendar-SHRINCS",
}
CHAIN_NAMES = {
    "ethereum": "Ethereum L1",
    "base": "Base",
    "optimism": "Optimism",
    "arbitrum": "Arbitrum One",
}
OP_PARAMETERS = {
    "compression_bps": 10_000,
    "base_fee_scalar": 2_000,
    "blob_fee_scalar": 1_000_000,
    "operator_fee_scalar": 0,
    "operator_fee_constant_wei": 0,
}
ROLLUP_PRESETS = {
    "base": {"gas_price_wei": 20_000_000, **OP_PARAMETERS},
    "optimism": {"gas_price_wei": 10_000_000, **OP_PARAMETERS},
    "arbitrum": {
        "gas_price_wei": 20_000_000,
        "compression_bps": 10_000,
        "l1_posting_gas_per_blob": 21_000,
        "used_payload_bytes_per_blob": 120_000,
    },
}
FIT = "FITS"
OVER_CAP = "EXCEEDS_OSAKA_CAP"
NO_CROSSOVER = "NO_CROSSOVER"
PLACEHOLDERS = {"pending", "unmeasured", "placeholder", "unknown", "tbd", "todo", "na", "null", "missing"}
SYNTHETIC_COMMAND = re.compile(r"(?<![A-Za-z0-9_-])--synthetic(?![A-Za-z0-9])")
CSV_FORMULA_CHARS = ("=", "+", "-", "@", "\t", "\r")
CSV_FORMULA_LEADERS = ("=", "+", "-", "@")
SYSTEM_SYMLINK_ROOTS = frozenset({Path("/tmp"), Path("/var")})

FORMULAS = (
    ("For an ordinary call, tokens = zero bytes + 4 × nonzero bytes. "
    "Standard gas = 21,000 + net execution gas + 4 × tokens. "
    "The calldata floor is 21,000 + 10 × tokens. Charged gas is the larger value. "
    "[EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)"),
    ("The Osaka minimum gas limit also reserves any execution refund. "
    "If the benchmark supplies a transaction gas limit, headroom uses that limit. "
    "The cap is 16,777,216 inclusive. [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825)"),
    ("Ethereum fees use charged gas × the scenario's effective gas price. "
    "Base and Optimism apply the OP Stack EIP-7623 execution schedule. "
    "The Arbitrum One scenario uses standard gas. "
    "[OP Stack Isthmus](https://specs.optimism.io/protocol/isthmus/overview.html) · "
    "[ArbOS calldata floor](https://developer.arbitrum.io/launch-arbitrum-chain/chain-config/costs/gas-optimization)"),
    ("Base and Optimism add the Fjord data fee. With F the assumed FastLZ byte count, "
    "S = max(100,000,000, 836,500 × F − 42,585,600). The data fee is floor(S × "
    "(16 × base scalar × L1 base fee + blob scalar × blob base fee) / 10¹²) wei. "
    "The Jovian operator fee adds a constant plus charged gas × operator scalar × 100. "
    "[Fjord](https://specs.optimism.io/protocol/fjord/exec-engine.html) · "
    "[Jovian](https://specs.optimism.io/protocol/jovian/exec-engine.html)"),
    ("The Nitro poster fee uses estimated Brotli-zero bytes × parent price per byte. "
    "The scenario derives this dynamic price input as ceil((L1 posting gas per blob × L1 base fee "
    "+ 131,072 × blob base fee) / used payload bytes per blob). "
    "The model converts the poster fee to child gas with integer division and charges those units "
    "at the assumed child base fee. "
    "[Arbitrum fees](https://docs.arbitrum.io/how-arbitrum-works/deep-dives/gas-and-fees) · "
    "[EIP-4844](https://eips.ethereum.org/EIPS/eip-4844) · "
    "[Nitro implementation](https://github.com/OffchainLabs/nitro/blob/master/arbos/block_processor.go)"),
)
ASSUMPTIONS = (
    ("Prices, FX, compression and rollup fee parameters are deterministic sensitivity inputs. "
    "The rollup execution traces use the supplied Ethereum benchmark execution gas. "
    "Estimated compressed bytes are ceil(signed RLP bytes × compression bps / 10,000). "
    "Measured signed sizes take precedence over the repository's Type 2 size model."),
    ("N counts signatures per on-chain transaction. For STARK it also counts one-signature leaves. "
    "Single-Statement supplies the small batches. MergeTree supports only the full four-way "
    "counts declared by the benchmark model."),
    ("Capacity and break-even use the Osaka gas cap as a common comparison limit. "
    "The 128 KiB signed transaction check is a separate constraint. Network-specific admission, "
    "proving expenses, and any signature checks performed outside the proof are outside the fee estimates. "
    "The repository's MergeTree fixtures aggregate externally authenticated records."),
    ("Break-even is the first feasible supported N whose total proof fee is strictly below the fee "
    "for N signatures in full direct transactions of the specified quorum size. The 2-sig baseline "
    "uses even N. Break-even uses integer wei before display rounding. The reported counts include "
    "the first crossover across either verifier and the first using MergeTree alone."),
)


@dataclass(frozen=True)
class Call:
    n: int
    evidence: str
    gas: dict
    verifier: str = "direct"
    model_id: str | None = None

    @property
    def fits(self):
        return self.gas["osaka_status"] == FIT


def gas_metrics(exec_gas, calldata_bytes, zero_bytes, *, refund_gas=0, gas_limit=None, rlp_bytes=None):
    integer(exec_gas, "exec_gas")
    integer(calldata_bytes, "calldata_bytes", 1)
    integer(zero_bytes, "zero_bytes")
    integer(refund_gas, "refund_gas")
    if zero_bytes > calldata_bytes:
        raise ValueError("zero_bytes exceeds calldata_bytes")
    gas = capacity.eip7623(exec_gas, calldata_bytes, zero_bytes)
    standard = BASE_GAS + exec_gas + gas["standard_calldata_gas"]
    minimum = max(gas["eip7623_floor_gas"], standard + refund_gas)
    limit = minimum if gas_limit is None else integer(gas_limit, "gas_limit", minimum)
    size = (
        rlp_tx_bytes(calldata_bytes, single_zero=calldata_bytes == zero_bytes == 1)
        if rlp_bytes is None else integer(rlp_bytes, "rlp_bytes", calldata_bytes + 1)
    )
    return {
        "exec_gas": exec_gas, "refund_gas": refund_gas,
        "calldata_bytes": calldata_bytes, "zero_bytes": zero_bytes, **gas,
        "standard_tx_gas": standard, "minimum_gas_limit": minimum,
        "osaka_checked_gas_limit": limit, "osaka_headroom": GAS_CAP - limit,
        "osaka_status": FIT if capacity.fits_eip7825(limit) else OVER_CAP,
        "rlp_bytes": size, "rlp_basis": "TYPE_2_MODEL" if rlp_bytes is None else "MEASURED",
        "fits_128kib": size <= GOSSIP_LIMIT,
    }


def reject_synthetic(item, context):
    if capacity.synthetic(item, context):
        raise ValueError(f"{context} uses synthetic evidence")
    command = item.get("command", "")
    if SYNTHETIC_COMMAND.search(command):
        raise ValueError(f"{context} uses synthetic evidence")
    if capacity.INCOMPLETE_PROVER.search(command):
        raise ValueError(f"{context} uses an incomplete prover command")


def checked_model_id(value, context):
    identifier = capacity.model_id(value, context)
    if identifier in PLACEHOLDERS:
        raise ValueError(f"{context} uses a placeholder model ID")
    return identifier


def measured_call(row, regime, context):
    stark = regime == "stark"
    capacity.fields(
        row, capacity.IDENTITY | capacity.CALL_FIELDS | ({"verifier"} if stark else set()),
        capacity.CALL_OPTIONAL | capacity.FLAGS | ({"model_id"} if stark else set()), context,
    )
    reject_synthetic(row, context)
    scheme, n = capacity.row_identity(row, regime, context)
    if "gas_limit" in row:
        integer(row["gas_limit"], f"{context} gas_limit", 1)
    gas = gas_metrics(
        row["exec_gas"], row["calldata_bytes"], row["zero_bytes"],
        refund_gas=row.get("refund_gas", 0), gas_limit=row.get("gas_limit"), rlp_bytes=row.get("rlp_bytes"),
    )
    if "tx_gas" in row and integer(row["tx_gas"], f"{context} tx_gas") != gas["tx_gas"]:
        raise ValueError(f"{context} tx_gas disagrees with EIP-7623")
    if row.get("code_hash") is not None:
        hex_string(row["code_hash"], 32, f"{context} code_hash")
    capacity.digest(row.get("source_sha256"), context)
    verifier = capacity.verifier_id(row["verifier"], n, context) if stark else "direct"
    identifier = checked_model_id(row["model_id"], context) if "model_id" in row else None
    return scheme, Call(n, "MEASURED", gas, verifier, identifier)


def bounded_list(value, context):
    if not isinstance(value, list) or len(value) > MAX_ROWS:
        raise ValueError(f"{context} must be a list within the input size limit")
    return value


def model_rows(rows):
    models = {}
    for index, row in enumerate(bounded_list(rows, "stark models")):
        context = f"model row {index}"
        model = capacity.parse_model(row, context)
        reject_synthetic(row, context)
        checked_model_id(model.id, context)
        capacity.digest(row.get("source_sha256"), context)
        key = (capacity.scheme_id(row["scheme"], context), model.id)
        if key in models:
            raise ValueError(f"{context} duplicate model ID for scheme")
        models[key] = model
    return models


def capacity_inputs(summary):
    """Project the capacity report back to its fee-relevant measurements/models."""
    if (
        not isinstance(summary, dict) or type(summary.get("schema_version")) is not int
        or summary["schema_version"] != 1 or summary.get("kind") != "glaux-full-6schemes-capacity"
        or type(summary.get("osaka_tx_gas_cap")) is not int
        or summary["osaka_tx_gas_cap"] != GAS_CAP
    ):
        raise ValueError("summary must be a v1 campaign capacity report")
    if summary.get("synthetic_evidence") != []:
        raise ValueError("summary synthetic_evidence must be an empty list")
    schemes = summary.get("schemes")
    capacity.fields(schemes, set(SCHEME_NAMES), set(), "summary schemes")
    inputs = {regime: {"schema_version": 1, "rows": []} for regime in capacity.BATCHES}
    models = inputs["stark"]["models"] = []
    normalized_metrics = {"calldata_tokens", "standard_calldata_gas", "eip7623_floor_gas", "minimum_gas_limit"}
    for scheme, entry in schemes.items():
        if not isinstance(entry, dict):
            raise TypeError("summary scheme must be an object")
        for regime, counts in capacity.BATCHES.items():
            context = f"summary {scheme}/{regime}"
            seen = set()
            for view in bounded_list(entry.get(regime), context):
                if not isinstance(view, dict) or "onchain" not in view:
                    raise ValueError(f"{context} view must include onchain")
                if view.get("status") == "SYNTHETIC":
                    raise ValueError(f"{context} uses synthetic evidence")
                n = capacity.enum(view.get("n"), counts, context)
                if n in seen:
                    raise ValueError(f"{context} duplicate measurement slot")
                seen.add(n)
                raw = view["onchain"]
                if raw is None:
                    continue
                required = capacity.CALL_FIELDS | normalized_metrics | {"tx_gas", "refund_gas", "synthetic"}
                if regime == "stark":
                    required |= {"verifier", "model_id"}
                capacity.fields(raw, required, capacity.CALL_OPTIONAL | {"input_row"}, context)
                if raw["synthetic"] is not False:
                    raise ValueError(f"{context} uses synthetic evidence")
                nullable = {"rlp_bytes", "gas_limit", "code_hash", "source_sha256", "model_id"}
                row = {"scheme": scheme, "n": n, **{
                    key: value for key, value in raw.items()
                    if key not in normalized_metrics | {"input_row"} and (key not in nullable or value is not None)
                }}
                _, call = measured_call(row, regime, context)
                if any(integer(raw[key], f"{context} {key}") != call.gas[key] for key in normalized_metrics):
                    raise ValueError(f"{context} inconsistent derived gas fields")
                inputs[regime]["rows"].append(row)
        for raw in bounded_list(entry.get("capacity_models"), "summary capacity_models"):
            if not isinstance(raw, dict) or raw.get("synthetic") is not False:
                raise ValueError("summary capacity model must be an object with synthetic false")
            fields = capacity.MODEL_FIELDS | capacity.MODEL_OPTIONAL | capacity.FLAGS | {"source_sha256"}
            row = {key: raw[key] for key in raw.keys() & fields}
            # asdict serializes an unrestricted Single-Statement domain as [].
            if row.get("supported_n") == [] and row.get("verifier") == capacity.SINGLE_L2:
                del row["supported_n"]
            if row.get("source_sha256") is None:
                row.pop("source_sha256", None)
            models.append({"scheme": scheme, **row})
    return inputs["direct"], inputs["stark"]


def build_matrix(direct_doc, stark_doc):
    measured = {}
    for regime, document in (("direct", direct_doc), ("stark", stark_doc)):
        fields = {"models"} if regime == "stark" else set()
        for index, row in enumerate(capacity.input_rows(document, regime, fields)):
            context = f"{regime} row {index}"
            scheme, call = measured_call(row, regime, context)
            key = (scheme, regime, call.n)
            if key in measured:
                raise ValueError(f"{context} duplicate measurement slot")
            measured[key] = call
    models = model_rows(stark_doc.get("models"))
    for (scheme, _, _), call in measured.items():
        if call.model_id is not None:
            model = models.get((scheme, call.model_id))
            if model is None or call.verifier != model.verifier or call.n not in model.counts():
                raise ValueError(f"{scheme} N={call.n} unrecognized model or count outside its verifier domain")
            if any(call.gas[key] != value for key, value in model.usage(call.n).items()):
                raise ValueError(f"{scheme} N={call.n} disagrees with capacity model gas or calldata")

    matrix = {}
    for scheme in SCHEME_NAMES:
        direct = [measured.get((scheme, "direct", n)) for n in (1, 2)]
        if any(call is None for call in direct):
            raise ValueError(f"{scheme} requires measured 1-sig and 2-sig direct calls")
        stark = [call for (name, regime, _), call in measured.items() if name == scheme and regime == "stark"]
        if not any(call.n == 1 for call in stark):
            raise ValueError(f"{scheme} requires a measured single-leaf STARK call")
        linked = {(call.model_id, call.n) for call in stark if call.model_id is not None}
        scheme_models = [model for (name, _), model in models.items() if name == scheme]
        if not any(model.verifier == capacity.MERGE_L2 for model in scheme_models):
            raise ValueError(f"{scheme} requires a MergeTree capacity model")
        for model in scheme_models:
            for n in model.counts():
                if (model.id, n) not in linked:
                    stark.append(Call(n, "MODELED", gas_metrics(**model.usage(n)), model.verifier, model.id))
        if set(REPORT_COUNTS) - {call.n for call in stark}:
            raise ValueError(f"{scheme} needs STARK measurements or supported models for N=1,2,4,8,16")
        stark.sort(key=lambda call: (call.n, call.verifier, call.evidence, call.model_id or ""))
        matrix[scheme] = direct, stark
    return matrix


def ceil_div(numerator, denominator):
    return (numerator + denominator - 1) // denominator


def fjord_data_fee(fastlz_bytes, l1_base_fee_wei, blob_fee_wei, base_scalar, blob_scalar):
    size_scaled = max(100_000_000, 836_500 * fastlz_bytes - 42_585_600)
    price_scaled = 16 * base_scalar * l1_base_fee_wei + blob_scalar * blob_fee_wei
    return size_scaled * price_scaled // 10**12


def rollup_parameters(overrides):
    if not isinstance(overrides, dict) or overrides.keys() - ROLLUP_PRESETS.keys():
        raise ValueError("rollup parameters must be keyed by base, optimism or arbitrum")
    result = {}
    for chain, defaults in ROLLUP_PRESETS.items():
        data = capacity.fields(overrides.get(chain, {}), set(), defaults.keys(), f"{chain} parameters")
        result[chain] = parameters = defaults | data
        for key, value in parameters.items():
            minimum = int(key in {"gas_price_wei", "compression_bps", "used_payload_bytes_per_blob"})
            integer(value, f"{chain} {key}", minimum)
        if parameters.get("used_payload_bytes_per_blob", 0) > GAS_PER_BLOB:
            raise ValueError("used_payload_bytes_per_blob exceeds the EIP-4844 blob size")
    return result


def scenarios(parameters, l1_base_fee_wei):
    result = [
        {"scenario": f"ethereum_{label}_gwei", "chain": "ethereum", "gas_price_wei": price}
        for label, price in zip(("0.5", "3", "15", "50"), L1_PRICES_WEI)
    ]
    for chain, values in parameters.items():
        for label, blob_fee in zip(("1_wei", "1_gwei", "10_gwei"), BLOB_PRICES_WEI):
            item = {
                "scenario": f"{chain}_blob_{label}", "chain": chain, **values,
                "l1_base_fee_wei": l1_base_fee_wei, "blob_base_fee_wei": blob_fee,
            }
            if chain == "arbitrum":
                item["parent_price_per_byte_wei"] = ceil_div(
                    values["l1_posting_gas_per_blob"] * l1_base_fee_wei + GAS_PER_BLOB * blob_fee,
                    values["used_payload_bytes_per_blob"],
                )
            result.append(item)
    return result


def quote_fee(call, scenario):
    chain = scenario["chain"]
    gas_price = scenario["gas_price_wei"]
    exec_gas = call.gas["standard_tx_gas" if chain == "arbitrum" else "tx_gas"]
    compressed = poster_gas = operator = data_fee = None
    if chain != "ethereum":
        compressed = ceil_div(call.gas["rlp_bytes"] * scenario["compression_bps"], 10_000)
        if chain == "arbitrum":
            poster_gas = compressed * scenario["parent_price_per_byte_wei"] // gas_price
            data_fee = poster_gas * gas_price
        else:
            data_fee = fjord_data_fee(
                compressed, scenario["l1_base_fee_wei"], scenario["blob_base_fee_wei"],
                scenario["base_fee_scalar"], scenario["blob_fee_scalar"],
            )
            operator = scenario["operator_fee_constant_wei"] + exec_gas * scenario["operator_fee_scalar"] * 100
    execution = exec_gas * gas_price
    return {
        "charged_execution_gas": exec_gas, "estimated_compressed_bytes": compressed,
        "nitro_poster_gas": poster_gas, "execution_fee_wei": execution,
        "l1_data_fee_wei": data_fee, "operator_fee_wei": operator,
        "wei_per_tx": execution + (data_fee or 0) + (operator or 0),
    }


def break_even(candidates, direct, direct_wei):
    """First supported N with cheaper integer-wei fees for the same signature count."""
    if not direct.fits:
        return None
    return min(
        (call.n for call, wei in candidates
         if call.fits and call.n % direct.n == 0 and wei * direct.n < direct_wei * call.n),
        default=None,
    )


def money(wei, n, eth_usd):
    with localcontext() as ctx:
        ctx.prec = 50
        eth = Decimal(wei) / WEI_PER_ETH
        usd = eth * eth_usd
        return {
            "eth_per_tx": format(eth, "f"),
            "usd_per_tx": format(usd, "f"),
            "eth_per_signature": format(eth / n, "f"),
            "usd_per_signature": format(usd / n, "f"),
        }


def build_report(matrix, fee_scenarios, eth_usd, input_hashes):
    quotes, thresholds, maxima = [], [], []
    for scheme, (direct, stark) in matrix.items():
        merge = [call for call in stark if call.verifier == capacity.MERGE_L2]
        max_n = max((call.n for call in merge if call.fits), default=None)
        next_n = min((call.n for call in merge if max_n is None or call.n > max_n), default=None)
        maxima.append({
            "scheme": scheme, "max_feasible_osaka": max_n, "next_supported_merge_n": next_n,
        })
        selected = [
            call for call in direct + stark
            if call.verifier == "direct" or call.n in REPORT_COUNTS or (
                call.verifier == capacity.MERGE_L2 and call.n in (max_n, next_n)
            )
        ]
        for scenario in fee_scenarios:
            scope = {"chain": scenario["chain"], "scenario": scenario["scenario"], "scheme": scheme}
            candidates = [(call, quote_fee(call, scenario)["wei_per_tx"]) for call in stark]
            merge_fees = [(call, fee) for call, fee in candidates if call.verifier == capacity.MERGE_L2]
            for call in direct:
                direct_wei = quote_fee(call, scenario)["wei_per_tx"]
                n_star = break_even(candidates, call, direct_wei)
                merge_n_star = break_even(merge_fees, call, direct_wei)
                thresholds.append({
                    **scope,
                    "direct_quorum": call.n,
                    "n_star": n_star,
                    "merge_tree_n_star": merge_n_star,
                    "break_even_status": crossover_status(call, n_star),
                    "merge_tree_break_even_status": crossover_status(call, merge_n_star),
                })
            for call in selected:
                is_merge = call.verifier == capacity.MERGE_L2
                fee = quote_fee(call, scenario)
                quotes.append({
                    **scope, "regime": "direct" if call.verifier == "direct" else "stark",
                    "n": call.n, "verifier": call.verifier,
                    "model_id": call.model_id, "evidence": call.evidence,
                    "is_max_feasible_osaka": is_merge and call.n == max_n and call.fits,
                    **call.gas, **fee, **money(fee["wei_per_tx"], call.n, eth_usd),
                })
    return {
        "schema_version": 1, "release": "v1.0.0", "kind": "pq-stark-fee-sensitivity",
        "eth_usd": format(eth_usd, "f"), "osaka_tx_gas_cap": GAS_CAP,
        "signed_rlp_ceiling_bytes": GOSSIP_LIMIT, "input_sha256": input_hashes,
        "scenarios": fee_scenarios, "assumptions": ASSUMPTIONS, "formulas": FORMULAS,
        "merge_tree_capacity": maxima, "quotes": quotes, "break_even": thresholds,
    }


def crossover_status(direct, n_star):
    if not direct.fits:
        return OVER_CAP
    return NO_CROSSOVER if n_star is None else "CROSSES"


def csv_safe_value(value):
    if isinstance(value, str) and value:
        stripped = value.lstrip()
        if value[0] in CSV_FORMULA_CHARS or (stripped and stripped[0] in CSV_FORMULA_LEADERS):
            return "'" + value
    return value


def csv_safe_row(row):
    return {key: csv_safe_value(value) for key, value in row.items()}


class LfRecords:
    """Collect csv.writer records written with CRLF and end each one with LF."""

    def __init__(self):
        self.records = []

    def write(self, record):
        # csv.writer passes one complete record, terminator included, per call.
        self.records.append(record.removesuffix("\r\n") + "\n")


def render_csv(report):
    output = LfRecords()
    quotes, thresholds, maxima = report["quotes"], report["break_even"], report["merge_tree_capacity"]
    presets = report["scenarios"]
    scenario_fields = dict.fromkeys(key for preset in presets for key in preset)
    fields = dict.fromkeys(("record_type", "eth_usd", *quotes[0], *thresholds[0], *maxima[0], *scenario_fields))
    # Older csv.writer releases quote CR and LF only when they occur in the
    # terminator. Under an LF terminator a bare CR stays unquoted, ends the
    # record early and puts the rest of the cell in the next row's first column.
    writer = csv.DictWriter(output, fields, lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(csv_safe_row({"record_type": "scenario", "eth_usd": report["eth_usd"], **row}) for row in presets)
    for kind, rows in (("quote", quotes), ("break_even", thresholds), ("capacity", maxima)):
        writer.writerows(csv_safe_row({"record_type": kind, **row}) for row in rows)
    return "".join(output.records)


def table(headers, rows):
    return ["| " + " | ".join(row) + " |" for row in (headers, ["---"] * len(headers), *rows)]


def path_label(row):
    if row["regime"] == "direct":
        return f'{row["n"]}-sig direct'
    verifier = "MergeTree" if row["verifier"] == capacity.MERGE_L2 else "Single-Statement"
    model = f' ({row["model_id"]})' if row["model_id"] else ""
    maximum = " · max Osaka" if row["is_max_feasible_osaka"] else ""
    return f'{verifier} N={row["n"]}{maximum}{model}'


def shown(value):
    return "—" if value is None else str(value)


def render_markdown(report):
    lines = [
        "# v1.0.0 L1 and L2 fee sensitivity", "",
        f'Assumed ETH price is ${report["eth_usd"]} USD.', "",
        *(f"- {text}" for text in (*report["formulas"], *report["assumptions"])), "",
        "## Osaka gas and MergeTree capacity", "",
        "Rows over the cap show hypothetical fees for sensitivity. A dash marks an unavailable value.", "",
    ]
    lines += table(
        ("Scheme", "Max feasible MergeTree N", "Next supported MergeTree N"),
        [[SCHEME_NAMES[r["scheme"]], shown(r["max_feasible_osaka"]), shown(r["next_supported_merge_n"])]
         for r in report["merge_tree_capacity"]],
    )
    lines += [""] + table(
        ("Scheme", "Path", "Evidence", "Execution", "Tokens", "Calldata floor", "Charged gas",
         "Gas limit checked", "Osaka headroom", "Osaka status", "Signed bytes", "Fits 128 KiB"),
        [[SCHEME_NAMES[r["scheme"]], path_label(r), r["evidence"], f'{r["exec_gas"]:,}',
          f'{r["calldata_tokens"]:,}', f'{r["eip7623_floor_gas"]:,}', f'{r["tx_gas"]:,}',
          f'{r["osaka_checked_gas_limit"]:,}', f'{r["osaka_headroom"]:,}', r["osaka_status"],
          f'{r["rlp_bytes"]:,}', "yes" if r["fits_128kib"] else "no"]
         for r in report["quotes"] if r["scenario"] == report["scenarios"][0]["scenario"]],
    )
    for scenario in report["scenarios"]:
        name = scenario["scenario"]
        lines += ["", f'## {CHAIN_NAMES[scenario["chain"]]} · {name}', ""]
        lines += [" · ".join(f"`{key}={value}`" for key, value in scenario.items()
                             if key not in {"scenario", "chain"}), ""]
        lines += table(
            ("Scheme", "Path", "Evidence", "Charged gas", "Data fee (wei)", "ETH / tx", "USD / tx",
             "ETH / signature", "USD / signature"),
            [[SCHEME_NAMES[r["scheme"]], path_label(r), r["evidence"],
              f'{r["charged_execution_gas"]:,}', shown(r["l1_data_fee_wei"]),
              *(format(Decimal(r[key]), ".8g") for key in
                ("eth_per_tx", "usd_per_tx", "eth_per_signature", "usd_per_signature"))]
             for r in report["quotes"] if r["scenario"] == name],
        )
        lines += [""] + table(
            ("Scheme", "Direct quorum", "First cheaper STARK N", "First cheaper MergeTree N"),
            [[SCHEME_NAMES[r["scheme"]], str(r["direct_quorum"]), str(r["n_star"] or r["break_even_status"]),
              str(r["merge_tree_n_star"] or r["merge_tree_break_even_status"])]
             for r in report["break_even"] if r["scenario"] == name],
        )
    return "\n".join(lines) + "\n"


def decimal_arg(value):
    if not re.fullmatch(r"[0-9]{1,15}(?:\.[0-9]{1,9})?", value) or Decimal(value) <= 0:
        raise argparse.ArgumentTypeError("expected a positive decimal with up to 9 fractional digits")
    return Decimal(value)


def check_path(path):
    if any(part.lower().startswith(".env") for name in (path, path.resolve()) for part in name.parts):
        raise ValueError("environment paths cannot be used")


def check_input_path(path):
    check_path(path)
    if path.is_symlink():
        raise ValueError("input path cannot be a symlink")


def check_output_path(path):
    check_path(path)
    if not path.name or ".." in path.parts:
        raise ValueError("output path cannot use parent traversal")
    if path.is_symlink():
        raise ValueError("output path cannot be a symlink")
    for parent in path.parents:
        if parent.is_symlink() and parent not in SYSTEM_SYMLINK_ROOTS:
            raise ValueError("output path cannot traverse a symlinked directory")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--direct-json", type=Path)
    sources.add_argument("--summary-json", type=Path)
    parser.add_argument("--stark-json", type=Path)
    parser.add_argument("--eth-usd", type=decimal_arg, default=Decimal(3000))
    parser.add_argument("--l2-l1-base-fee-gwei", type=decimal_arg, default=Decimal(3))
    parser.add_argument("--rollup-parameters", type=Path)
    for format_name in ("md", "csv", "json"):
        parser.add_argument(f"--out-{format_name}", type=Path, required=True)
    args = parser.parse_args(argv)
    if (args.direct_json is None) != (args.stark_json is None):
        parser.error("--direct-json and --stark-json must be supplied together")
    inputs = {}
    hashes = {}
    try:
        script = Path(__file__).resolve()
        protected = [script, script.parent / "tests" / f"test_{script.name}"]
        for name in ("direct_json", "stark_json", "summary_json", "rollup_parameters"):
            path = getattr(args, name)
            if path is not None:
                check_input_path(path)
                inputs[name], hashes[name] = capacity.read_input(path)
                protected.append(path)
        outputs = (args.out_md, args.out_csv, args.out_json)
        protected_keys = set()
        protected_inodes = set()
        for path in protected:
            for candidate in (path, path.resolve()):
                if candidate.parent.is_dir():
                    protected_keys.add(path_key(candidate))
            try:
                info = path.stat()
            except FileNotFoundError:
                continue
            protected_inodes.add((info.st_dev, info.st_ino))
        for path in outputs:
            check_output_path(path)
            resolved_out = path.parent.resolve(strict=True) / path.name
            if path_key(path) in protected_keys or path_key(resolved_out) in protected_keys:
                raise ValueError("output paths must be distinct from inputs and scripts")
            try:
                info = resolved_out.lstat()
            except FileNotFoundError:
                continue
            if (info.st_dev, info.st_ino) in protected_inodes:
                raise ValueError("output paths must be distinct from inputs and scripts")
        direct, stark = (
            capacity_inputs(inputs["summary_json"]) if "summary_json" in inputs
            else (inputs["direct_json"], inputs["stark_json"])
        )
        fees = scenarios(
            rollup_parameters(inputs.get("rollup_parameters", {})),
            int(args.l2_l1_base_fee_gwei * WEI_PER_GWEI),
        )
        report = build_report(build_matrix(direct, stark), fees, args.eth_usd, hashes)
        write_reports([
            (args.out_md, render_markdown(report)),
            (args.out_csv, render_csv(report)),
            (args.out_json, json.dumps(report, indent=2, allow_nan=False) + "\n"),
        ], None)
    except (ValueError, TypeError, OSError, RecursionError, RuntimeError) as error:
        print(f"fee model: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
