#!/usr/bin/env python3
"""Recompute the canonical EIP-8288 vectors with the Python standard library."""

import argparse
import csv
import gzip
import hashlib
import json
import re
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "vectors" / "eip8288"
MAX_PROOF = 1 << 20
UINT64_MAX = (1 << 64) - 1
LEAN_TARGET = "00000000000000000000000000000000000081a3"
SECP_TARGET = "00000000000000000000000000000000000081a1"
FILES = {
    "master": {"master-frame", "master-gas", "master-resolve", "master-wrapper"},
    "proof-frames": {"proof-frame", "claim", "deps-hash", "canonical-hash",
                     "proof-limit", "block-check", "ssz"},
    "committed-vk": {"vk", "vk-check"},
    "aggregation": {"statement", "bounds"},
}
LABELS = {"upstream", "derived", "local"}
HEADER = ["id", "origin", "operation", "arguments", "expected"]
CORPUS_SHA256 = {
    "master": "c36ec6ede3b38adb8ad42bd41451a5d4d3b457beafbd097f85c6d515b81b305f",
    "proof-frames": "ed17dac516478dc7077674e2ec68688bfeed4723497e7cc06779d81064e7f0e4",
    "committed-vk": "4577b36c98920ca6926d5b45c13cd46320edd025964e7d4258eeb4707955239c",
    "aggregation": "4dc4d6c8513fd2c5204b676eeb944c830ca1abeadc1075fb58460bdb173c4e6b",
}


class Rejected(ValueError):
    """Expected rejection by the reference implementation."""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def uint(text, bits, label):
    value = int(text)
    require(0 <= value < (1 << bits), f"{label} outside unsigned {bits}-bit range")
    return value


def fixed_bytes(text, width, label):
    value = unpack(text)
    require(len(value) == width, f"{label} must be exactly {width} bytes")
    return value


def reject(condition, error):
    if condition:
        raise Rejected(error)


def unpack(text):
    """Decode lower-case hex runs. A suffix *N repeats a complete run N times."""
    if text == "-":
        return b""
    result = bytearray()
    for run in text.split("+"):
        encoded, sep, count = run.partition("*")
        require(re.fullmatch(r"(?:[0-9a-f]{2})+", encoded), f"invalid hex run {run!r}")
        count = int(count) if sep else 1
        length = len(encoded) // 2 * count
        require(0 < count and len(result) + length <= MAX_PROOF + 1,
                "byte run outside fixture limits")
        result.extend(bytes.fromhex(encoded) * count)
    return bytes(result)


def keccak256(data):
    """Keccak-256 reference for corpus checks. SHA3-256 uses a different suffix."""
    rotations = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
                 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)
    mask = UINT64_MAX
    rate = 136
    padded = bytearray(data) + b"\x01" + bytes((-len(data) - 1) % rate)
    padded[-1] |= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        for i in range(rate // 8):
            start = offset + 8 * i
            state[i] ^= int.from_bytes(padded[start:start + 8], "little")
        lfsr = 1
        for _ in range(24):
            columns = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^
                       state[x + 20] for x in range(5)]
            rotated = [0] * 25
            for x in range(5):
                right = columns[(x + 1) % 5]
                delta = columns[(x - 1) % 5] ^ (((right << 1) | (right >> 63)) & mask)
                for y in range(5):
                    i = x + 5 * y
                    value, shift = state[i] ^ delta, rotations[i]
                    rotated[y + 5 * ((2 * x + 3 * y) % 5)] = (
                        (value << shift) | (value >> (64 - shift))) & mask
            for y in range(0, 25, 5):
                for x in range(5):
                    state[y + x] = rotated[y + x] ^ (
                        ~rotated[y + (x + 1) % 5] & rotated[y + (x + 2) % 5])
            for j in range(7):
                state[0] ^= (lfsr & 1) << ((1 << j) - 1)
                lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 0xff
    return b"".join(lane.to_bytes(8, "little") for lane in state[:4])


def dependencies(raw, size):
    reject(len(raw) % size != 0, "Length")
    items = [raw[i:i + size] for i in range(0, len(raw), size)]
    for item in items:
        reject(any(item[:31]), "Padding")
        reject(item[31] != 16, "Scheme")
        reject(size == 112 and not any(item[32:72]), "ZeroKey")
    return items


def canonical(items):
    return sorted(set(items))


def master_frame(args):
    mode, flags, target, value, execution, state, preceding, raw = args
    mode = uint(mode, 8, "mode")
    flags = uint(flags, 8, "flags")
    value = uint(value, 256, "value")
    execution = uint(execution, 64, "execution gas")
    state = uint(state, 64, "state gas")
    preceding = uint(preceding, 8, "preceding flags")
    reject(mode != 5, "Mode")
    reject(flags != 0, "Flags")
    reject(target != "-", "Target")
    reject(value != 0, "Value")
    reject(preceding & 4, "AtomicBatch")
    raw = unpack(raw)
    reject(len(raw) % 96 != 0, "Length")
    count = len(raw) // 96
    reject(not 1 <= count <= 256, "Count")
    dependencies(raw, 96)
    reject(state != 0 or execution != 3000 * count, "Gas")
    return str(count)


def master_wrapper(args):
    mode, transactions, declared, witness = args
    inputs = [dependencies(unpack(tx), 96) for tx in transactions.split("/")]
    declared = dependencies(unpack(declared), 96)
    reject(mode not in ("0", "1"), "Mode")
    reject(len(declared) > 16 or any(len(tx) > 16 for tx in inputs), "Count")
    reject(any(tx != canonical(tx) for tx in inputs) or declared != canonical(declared),
           "NonCanonical")
    reject(declared != canonical([dep for tx in inputs for dep in tx]), "Coverage")
    reject(mode == "0" and int(witness) != len(declared), "Coverage")
    reject(mode == "1" and not unpack(witness), "ProofPresence")
    return "ok"


def split_claim(data):
    reject(len(data) < 2, "Length")
    k, m = data[:2]
    reject(not (32 <= k <= 64 and 32 <= m <= 64) or len(data) < 2 + k + m, "Length")
    key = data[2:2 + k]
    reject(not any(key), "ZeroKey")
    return key, data[2 + k:2 + k + m], data[:2 + k + m], data[2 + k + m:]


def resolve(message, sig_hash):
    return sig_hash[:len(message)] if len(message) in (32, 40) and not any(message) else message


def proof_frame(context, mode, flags, target, execution, state, value, data):
    require(context in ("standalone", "block", "mempool"), "invalid context")
    if mode != 3:
        reject(flags & 0x40, "Flags")
        return None
    reject(flags not in (0, 0x40), "Flags")
    stripped = flags == 0x40
    reject(stripped and context == "standalone", "StrippedContext")
    reject(value != 0, "Value")
    reject(state != 0, "Gas")
    key, msg, claim, tail = split_claim(data)
    reject(stripped and len(tail) != 4, "Length")
    length = int.from_bytes(tail, "big") if stripped else len(tail)
    aggregatable = target == LEAN_TARGET and len(key) == len(msg) == 40 and (
        length == 6772 and execution >= 23600)
    reject(stripped and not aggregatable, "NotAggregatable")
    return key, msg, claim, b"" if stripped else tail, length, aggregatable


def proof_frame_case(args):
    context, mode, flags, target, execution, state, value, data, sig_hash = args
    target = fixed_bytes(target, 20, "target").hex()
    sig_hash = fixed_bytes(sig_hash, 40, "signature hash")
    proof = proof_frame(context, uint(mode, 8, "mode"), uint(flags, 8, "flags"), target,
                        uint(execution, 64, "execution gas"), uint(state, 64, "state gas"),
                        uint(value, 256, "value"), unpack(data))
    if proof is None:
        return "skip"
    key, msg, claim, _, length, aggregatable = proof
    rate = 48 if target in (LEAN_TARGET, SECP_TARGET) else 64
    floor = 64 * (70 + len(claim)) + rate * length
    tokens = sum(4 if byte else 1 for byte in claim) + 4 * length
    dep = (bytes(31) + b"\x10" + key + resolve(msg, sig_hash)).hex() if aggregatable else "-"
    return f"{dep}:{floor}:{tokens}:{length}"


def parent(left, right):
    return hashlib.shake_256(left + right).digest(40)


def chunk(value):
    require(len(value) <= 40, "SSZ chunk too wide")
    return value.ljust(40, b"\0")


def scalar(value):
    return value.to_bytes(40, "little")


def progressive(chunks):
    """Build the 1, 4, 16, ... subtrees and fold their roots right to left."""
    result = bytes(40)
    start, width = 0, 1
    roots = []
    while start < len(chunks):
        level = chunks[start:start + width]
        level += [bytes(40)] * (width - len(level))
        while len(level) > 1:
            level = [parent(a, b) for a, b in zip(level[::2], level[1::2])]
        roots.append(level[0])
        start += width
        width *= 4
    for root in reversed(roots):
        result = parent(root, result)
    return result


def byte_list(data):
    chunks = [chunk(data[i:i + 40]) for i in range(0, len(data), 40)]
    return parent(progressive(chunks), scalar(len(data)))


def container(*fields):
    return parent(progressive(list(fields)), scalar((1 << len(fields)) - 1))


def ssz(args):
    context, chain_id, nonce, sender, fee, priority, blobs, frames = args
    require(context in ("standalone", "block", "mempool"), "invalid context")
    chain_id = uint(chain_id, 256, "chain id")
    nonce = uint(nonce, 64, "nonce")
    sender = fixed_bytes(sender, 20, "sender")
    fee = uint(fee, 128, "max fee")
    priority = uint(priority, 128, "priority fee")
    frames = [] if frames == "-" else frames.split(";")
    reject(not 1 <= len(frames) <= 64 or nonce == UINT64_MAX, "Transaction")
    frame_roots, proof_roots, stripped = [], [], []
    past_proofs = False
    for raw in frames:
        mode, flags, target, execution, state, value, data = raw.split(":")
        mode = uint(mode, 8, "mode")
        flags = uint(flags, 8, "flags")
        target = fixed_bytes(target, 20, "target")
        execution = uint(execution, 64, "execution gas")
        state = uint(state, 64, "state gas")
        value = uint(value, 256, "value")
        reject(mode > 3 or (past_proofs and mode == 3), "Mode")
        data = unpack(data)
        proof = proof_frame(context, mode, flags, target.hex(), execution, state, value, data)
        if proof is None:
            past_proofs = True
        else:
            key, msg, claim, witness, length, _ = proof
            proof_roots.append(byte_list(witness))
            data = claim + length.to_bytes(4, "big")
            if flags:
                stripped.append((key, msg))
            flags = 0
        fields = container(scalar(mode), scalar(flags), chunk(target),
                           container(scalar(execution), scalar(state)), scalar(value), byte_list(data))
        frame_roots.append(parent(fields, scalar(1)))
    blobs = [] if blobs == "-" else [chunk(fixed_bytes(blob, 32, "blob versioned hash"))
                                      for blob in blobs.split("/")]
    payload = parent(container(
        scalar(chain_id), parent(bytes(40), scalar(0)), scalar(nonce), chunk(sender),
        parent(progressive(frame_roots), scalar(len(frame_roots))),
        container(scalar(fee), scalar(priority)),
        parent(progressive(blobs), scalar(len(blobs))),
    ), scalar(1))
    signature = hashlib.shake_256(b"\x81" + payload + bytes.fromhex("06000008") + bytes(36)).digest(40)
    trie = b"\x06" + parent(payload, parent(progressive(proof_roots), scalar(len(proof_roots))))
    deps = canonical([bytes(31) + b"\x10" + key + resolve(msg, signature) for key, msg in stripped])
    return ":".join([payload.hex(), signature.hex(), signature[:32].hex(), trie.hex(),
                     b"".join(deps).hex() or "-"])


def block_check(args):
    deps, proof, deps_hash, proof_hash, backend = args
    items = dependencies(unpack(deps), 112)
    reject(items != canonical(items), "NonCanonical")
    reject(keccak256(b"".join(items)) != unpack(deps_hash), "DependencyHash")
    proof = unpack(proof)
    reject(len(proof) > MAX_PROOF, "ProofTooLarge")
    reject(keccak256(proof) != unpack(proof_hash), "ProofHash")
    reject(bool(items) != bool(proof), "ProofPresence")
    if items and backend != "accept":
        raise Rejected(backend)
    return "ok"


def statement(args):
    direct, children, discard, expected = args
    union = set(dependencies(unpack(direct), 96))
    for child in children.split("/"):
        union.update(dependencies(unpack(child), 96))
    result = sorted(union.difference(dependencies(unpack(discard), 96)))
    expected = dependencies(unpack(expected), 96)
    reject(expected != canonical(expected), "NonCanonical")
    reject(expected != result, "Coverage")
    return "ok"


def evaluate(operation, fields):
    args = fields.split(",")
    try:
        if operation == "master-frame":
            return master_frame(args)
        if operation == "master-wrapper":
            return master_wrapper(args)
        if operation == "master-resolve":
            sig_hash = fixed_bytes(args[0], 32, "signature hash")
            raw = unpack(args[1])
            items = dependencies(raw, 96)
            return b"".join(canonical([
                item[:32] + sig_hash + item[64:] if not any(item[32:64]) else item for item in items
            ])).hex() or "-"
        if operation == "master-gas":
            gas = uint(fields, 64, "declaration count") * 30000
            reject(gas > UINT64_MAX, "Overflow")
            return str(gas)
        if operation == "proof-frame":
            return proof_frame_case(args)
        if operation == "claim":
            raw = unpack(args[0])
            signature = fixed_bytes(args[1], 40, "signature hash")
            key, msg, _, _ = split_claim(raw)
            return (key + resolve(msg, signature)).hex()
        if operation in ("deps-hash", "canonical-hash"):
            items = dependencies(unpack(fields), 112)
            reject(operation == "deps-hash" and items != canonical(items), "NonCanonical")
            return keccak256(b"".join(canonical(items))).hex()
        if operation == "proof-limit":
            reject(uint(fields, 64, "proof length") > MAX_PROOF, "ProofTooLarge")
            return "ok"
        if operation == "block-check":
            return block_check(args)
        if operation == "ssz":
            return ssz(args)
        if operation in ("vk", "vk-check"):
            commitment = unpack(args[0])
            reject(len(commitment) != 32, "Length")
            identifier = keccak256(b"EIP8288:vk:v1" + commitment)
            if operation == "vk":
                return identifier.hex()
            reject(identifier != unpack(args[1]), "DependencyHash")
            return "ok"
        if operation == "statement":
            return statement(args)
        if operation == "bounds":
            bounds = tuple(uint(value, 64, "circuit bound") for value in args[0].split(":"))
            require(len(bounds) == 3, "invalid circuit bounds")
            samples = [] if args[1] == "-" else [
                tuple(uint(value, 64, "circuit sample") for value in sample.split(":"))
                for sample in args[1].split("/")
            ]
            require(all(len(sample) == 3 for sample in samples), "invalid circuit sample")
            return str(bool(samples) and all(
                all(cost <= limit for cost, limit in zip(sample, bounds, strict=True))
                for sample in samples
            )).lower()
        raise ValueError(f"unrecognized operation {operation}")
    except Rejected as exc:
        return f"err:{exc}"


def read_rlp(data):
    """Decode the upstream fixture's RLP as nested byte strings and lists."""
    tag = data[0]
    if tag < 128:
        return data[:1], data[1:]
    base = 192 if tag >= 192 else 128
    length, start = tag - base, 1
    if length > 55:
        end = start + length - 55
        length = int.from_bytes(data[start:end], "big")
        start = end
    value, rest = data[start:start + length], data[start + length:]
    if base == 128:
        return value, rest
    items = []
    while value:
        item, value = read_rlp(value)
        items.append(item)
    return items, rest


def upstream_cases(vectors):
    gz_path = vectors / "upstream" / "pr-13057.diff.gz"
    if gz_path.exists():
        diff = gzip.decompress(gz_path.read_bytes()).decode("utf-8")
    else:
        diff = (vectors / "upstream" / "pr-13057.diff").read_text(encoding="utf-8")
    asset = diff.split("+++ b/assets/eip-8288/stripped-transaction-vector.json\n", 1)[1]
    fixture = json.loads("\n".join(line[1:] for line in asset.splitlines() if line.startswith("+")))
    raw = bytes.fromhex(fixture["rawTransaction"][2:])
    tx, rest = read_rlp(raw[1:])
    require(raw[0] == 6 and not rest, "upstream frame transaction type or length mismatch")
    chain, nonce_keys, nonce, sender, frames, fees, blobs = tx
    require(nonce_keys == [], "upstream fixture nonce keys changed")
    def encode(data):
        return data.hex() or "-"

    def integer(data):
        return str(int.from_bytes(data, "big"))

    flat = []
    for mode, flags, target, (execution, state), value, data in frames:
        flat.append(":".join([integer(mode), integer(flags), encode(target), integer(execution),
                              integer(state), integer(value), encode(data)]))
    args = ",".join(["block", integer(chain), integer(nonce), encode(sender),
                     *map(integer, fees), "/".join(map(encode, blobs)) or "-", ";".join(flat)])
    deps = "".join(int(d["scheme"], 16).to_bytes(32, "big").hex() + d["key"][2:] + d["msg"][2:]
                   for d in fixture["dependencies"])
    expected = ":".join([fixture[field][2:] for field in
                         ("payloadRoot", "wideSigHash", "txHash", "transactionTrieValue")] + [deps])
    require(all(int(flag) != 64 or int(proof_frame_case([
        "block", mode, flag, target, execution, state, value, data, fixture["wideSigHash"][2:],
    ]).split(":")[1]) == fixture["strippedFrameFloorGas"]
        for mode, flag, target, execution, state, value, data in (frame.split(":") for frame in flat)),
        "upstream stripped frame floor gas mismatch")

    empty, repeated = re.findall(r"^\+\| (?:None|`\(K\(2\).*?) \| `0x([0-9a-f]{64})`",
                                 diff, re.MULTILINE)
    repeated_args = "+".join(f"00*31+10+0{k}*40+0{m}*40"
                             for k, m in [(2, 3), (1, 4), (2, 3), (1, 5)])
    return {
        "pr13057-empty-digest": ("deps-hash", "-", empty),
        "pr13057-repeated-digest": ("canonical-hash", repeated_args, repeated),
        "pr13057-stripped-transaction": ("ssz", args, expected),
    }


def check_manifest(root, vectors):
    manifest = json.loads((vectors / "committed-vk" / "local-manifest.json").read_text(encoding="utf-8"))
    require(manifest["schema"] == 1, "unsupported local manifest schema")
    entries = manifest["entries"]
    require(bool(entries), "empty local key manifest")
    key_directory = root / "quorum" / "vectors" / "quorum"
    require(set(entries) == {path.name for path in key_directory.glob("merge-*.vk")},
            "unexpected deployment key inventory")
    for name, entry in entries.items():
        match = re.fullmatch(r"merge-(compact|smoke)-c([1-9][0-9]*)-k(320|384)\.vk", name)
        require(match, f"unexpected deployment key name {name}")
        kind, capacity, width = match.groups()
        data = (key_directory / name).read_bytes()
        depth, _, digest_bytes = data[:3]
        require(4 ** depth == int(capacity) and 8 * digest_bytes == int(width),
                f"{name}: deployment key header mismatch")
        require(entry == {
            "profile": f"merge-{kind}-k{width}", "capacity": int(capacity), "depth": depth,
            "deployment_key_bytes": len(data), "deployment_vk_sha256": hashlib.sha256(data).hexdigest(),
            "deployment_vk_keccak256": keccak256(data).hex(), "program_commitment": None,
            "eip8288_vk_hash": None, "authentication_status": "local-deployment-key",
        }, f"{name}: deployment key manifest mismatch")
    return len(entries)


def check(root=ROOT):
    vectors = root / "vectors" / "eip8288"
    upstream = upstream_cases(vectors)
    labels = Counter()
    results = {}
    seen = set()
    for profile, operations in FILES.items():
        counts = Counter()
        corpus_path = vectors / profile / "cases.tsv"
        require(hashlib.sha256(corpus_path.read_bytes()).hexdigest() == CORPUS_SHA256[profile],
                f"{profile}: cases.tsv SHA-256 mismatch")
        with corpus_path.open(encoding="utf-8", newline="") as handle:
            rows = csv.reader(handle, delimiter="\t", quoting=csv.QUOTE_NONE)
            require(next(rows) == HEADER, f"{profile}: incorrect vector header")
            for case, origin, operation, args, expected in rows:
                require(re.fullmatch(r"[a-z0-9-]+", case) and case not in seen,
                        f"duplicate or invalid vector ID {case!r}")
                seen.add(case)
                require(origin in LABELS and operation in operations, f"{case}: invalid labels")
                if origin == "upstream":
                    require(upstream.pop(case, None) == (operation, args, expected),
                            f"{case}: upstream vector differs from pinned snapshot")
                actual = evaluate(operation, args)
                require(actual == expected, f"{case}: expected {expected}, computed {actual}")
                outcome = "negative" if actual.startswith("err:") or actual == "false" else "valid"
                counts[outcome] += 1
                labels[origin] += 1
        require(counts["valid"] and counts["negative"], f"{profile}: missing outcome coverage")
        results[profile] = counts
    require(not upstream, "upstream cases missing from corpus")
    require(sum(labels.values()) >= 100 and set(labels) == LABELS, "incomplete vector corpus")
    return results, labels, check_manifest(root, vectors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", required=True)
    parser.parse_args()
    try:
        results, labels, keys = check()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"eip8288 vectors: {exc}\n")
    for profile, counts in results.items():
        print(f"{profile}: {counts['valid']} valid, {counts['negative']} negative")
    print(f"{sum(labels.values())} vectors (offline): "
          + ", ".join(f"{labels[label]} {label}" for label in sorted(LABELS)))
    print(f"Verified {keys} local deployment keys.")


if __name__ == "__main__":
    main()
