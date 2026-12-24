#!/usr/bin/env python3
"""128-bit classical soundness under a 128 KiB (131,072 B) transaction.

Pure Python 3 standard library. Each constant names the Rust, Solidity or
Markdown source it mirrors (paths relative to the repository root).

1. Soundness. ``layer_report`` and ``union_bits`` port ``report`` and
   ``budget`` from quorum/crates/quorum-air/src/security.rs, with the challenge
   field degree as a parameter (3 = Fp3 as shipped, 4 = Fp4 = GoldilocksExt4).
2. Wire size. ``WireShape`` follows the execute wire of
   quorum/crates/quorum-prover/src/wire.rs, the L1b context of
   quorum/crates/quorum-air/src/wrap.rs and the salted K384 multiproof of
   quorum/crates/quorum-zk/src/multiproof.rs. Three sibling counts are given:
   ``naive`` (no sharing, the quorum/README.md bound), ``tight`` (exact
   combinatorial worst case of a deduplicated multiproof) and ``expected``
   (mean over uniform distinct draws).
3. Transaction and gas. Safe ``execTransaction`` and ``controller.execute``
   calldata, the signed Type 2 RLP size of
   quorum/scripts/bench_quorum_comparison.py, calldata gas and L2 Merkle hashing
   as KECCAK256 opcode gas or as Keccak-f[1600] permutations. The repository
   does not define an EIP-8563 price, so ``--keccak-f-gas`` is an input.

Run ``python3 quorum/scripts/calc_128bit_envelope.py`` for Markdown or add
``--json``. ``--grid`` adds a search over the L2 parameters.
"""

from __future__ import annotations

import argparse
import json
import math
from dataclasses import dataclass, replace

# Field and fixed geometry ----------------------------------------------------
P = 0xFFFF_FFFF_0000_0001  # crates/pq-field, Goldilocks
CHUNKS = 8  # quorum/crates/quorum-zk/src/polynomial.rs:6
LIST_M = 4.0  # security.rs:28, list parameter m
SLH_L0_ROWS = 262_144  # crates/slh-air/src/lib.rs:19-21 (4096 * 64)
L1A_PERIOD = 16_384  # crates/recursion/src/slh/mod.rs:6
L1B_PERIOD = 8_192  # quorum/crates/quorum-air/src/l1b.rs:26
L1A_PUBLIC = 36  # quorum/crates/quorum-air/src/recursion/engine.rs:177
L1B_PUBLIC = 18  # quorum/crates/quorum-air/src/l1b.rs:35
K384_MAX_GRINDING = 32  # crates/pq-hash/src/k384.rs:100, assert!(bits <= 32)
TX_LIMIT = 131_072  # Geth 128 KiB pool limit, bench_quorum_comparison.py:35
CAPACITIES = (16, 64, 128)
L1B_FOLDS = {16: (8, 8, 8), 64: (8, 8, 8, 4), 128: (8, 8, 8, 8)}  # quorum-zk params.rs:31-38

# Measured inputs, cited, never derived here.
MEASURED_SAFE_9OF12_WIRE = 102_937  # quorum/examples/safe-9of12/README.md:100
MEASURED_SAFE_9OF12_CALLDATA = 103_492  # quorum/examples/safe-9of12/README.md:104
MEASURED_CONTROLLER_WIRE = 103_993  # quorum/README.md:15
MEASURED_CONTROLLER_CALLDATA = 104_388  # quorum/README.md:15
MEASURED_CONTROLLER_RLP = 104_504  # quorum/README.md:15
README_NO_SHARING_BOUND = 123_289  # quorum/README.md:30-31
FRI_FOLD8_FP4_GAS = 14_452  # quorum/docs/fp4-leansphincs-v050-bench.md:101


@dataclass(frozen=True)
class AirShape:
    """Trace shape used by the estimator (stark.rs:48-50 ood_len)."""

    name: str
    main: int
    prep: int
    aux: int
    next_cols: int
    constraints: int
    max_degree: int = 8  # stark.rs:63 requires 8

    @property
    def ood_len(self) -> int:
        return self.main + self.prep + self.aux + CHUNKS + self.next_cols


# Widths from quorum-zk/src/stark.rs:54-58 and leaf.rs:43-56, constraints from
# crates/slh-air/src/columns.rs:5, recursion/engine.rs:176, l1b.rs:33,
# wrap/schedule.rs:19.
SLH_AIR = AirShape("SlhAir", 216, 66, 12, 99, 282)
FOLD_AIR = AirShape("QuorumFoldAir", 185, 62, 7, 38, 310)
L1B_AIR = AirShape("QuorumL1bAir", 185, 59, 7, 38, 292)
WRAP_AIR = AirShape("QuorumWrapAir", 70, 0, 0, 45, 116)


@dataclass(frozen=True)
class Layer:
    """One proof layer. Mirrors quorum-zk params.rs Layer::degree and Degree::new."""

    rows: int
    blowup: int
    queries: int
    grinding: int
    folds: tuple[int, ...]

    @property
    def fold_product(self) -> int:
        return math.prod(self.folds)

    @property
    def r(self) -> int:
        # params.rs:63, (2q + 22).next_multiple_of(product of folds)
        minimum = 2 * self.queries + 22
        return -(-minimum // self.fold_product) * self.fold_product

    @property
    def k(self) -> int:
        return self.rows + self.r

    @property
    def domain(self) -> int:
        return self.rows * self.blowup

    @property
    def final_len(self) -> int:
        return self.k // self.fold_product

    def validate(self) -> None:
        n, r = self.rows, self.r
        if n & (n - 1) or n * 16 > 0xFFFF_FFFF or self.queries <= 0:
            raise ValueError("rows must be a power of two with 16n < 2^32")
        if r >= n // 8 or 7 * n + 8 * r >= 8 * n:  # params.rs:92
            raise ValueError("randomizer degree too large for the trace")
        if self.blowup < 2 or self.blowup & (self.blowup - 1):
            raise ValueError("blowup must be a power of two")
        if self.domain.bit_length() - 1 > 32:  # squeeze_bits width
            raise ValueError("query index exceeds 32 bits")
        if not 0 <= self.grinding <= K384_MAX_GRINDING:
            raise ValueError("grinding above the K384 cap")
        k = self.k
        for a in self.folds:  # params.rs:113-120
            if a not in (2, 4, 8) or k % a:
                raise ValueError("invalid fold arity")
            k //= a


# Soundness -------------------------------------------------------------------
def layer_report(air: AirShape, layer: Layer, ext: int = 3) -> dict:
    """Exact port of security.rs:20-56 with field size p^ext."""
    layer.validate()
    domain = float(layer.domain)
    k = float(layer.k)
    rate = k / domain
    size = float(P) ** ext
    batch = float(max(air.constraints, air.ood_len))
    m = LIST_M
    lst = m / (rate - 2.0 * m / domain)
    finite = (math.sqrt(rate) * (1.0 + 0.5 / m)) ** layer.queries * 2.0 ** (-layer.grinding)
    gap = (m + 0.5) ** 7 * domain**2 / (rate**1.5 * size)
    proximity = (batch + 1.0) * gap / 3.0
    composition = (air.constraints - 1) / size
    deep = batch * lst / size + ((air.max_degree + 1.0) * k + 2.0) * lst**2 / (
        size - size / float(P) - 2.0 * domain - k
    )
    masking = gap / 3.0 + lst**2 / (size - 1.0)
    fri = gap / 6.0 + (2.0 * m + 1.0) * (domain + 1.0) * sum(layer.folds) / (math.sqrt(rate) * size)
    non_query = composition + proximity + deep + masking + fri
    total = finite + non_query
    return {
        "rate": rate,
        "finite_query_bits": -math.log2(finite),
        "non_query_bits": -math.log2(non_query),
        "total_error": total,
        "bits": -math.log2(total),
    }


@dataclass(frozen=True)
class Profile:
    """Four-layer parameter set. L1b is (blowup, queries, grinding) for every capacity."""

    name: str
    ext: int
    l0: Layer
    l1a: Layer
    l1b_params: tuple[int, int, int]
    l2: Layer

    def l1b(self, capacity: int) -> Layer:
        blowup, queries, grinding = self.l1b_params
        return Layer(L1B_PERIOD * capacity // 4, blowup, queries, grinding, L1B_FOLDS[capacity])


def union_bits(profile: Profile, capacity: int) -> dict:
    """Port of security.rs:93-111 (4m L0 slots, m L1a groups, L1b, L2, lookup)."""
    groups = capacity // 4
    slots = 4 * groups
    ext = profile.ext
    layers = [
        layer_report(SLH_AIR, profile.l0, ext),
        layer_report(FOLD_AIR, profile.l1a, ext),
        layer_report(L1B_AIR, profile.l1b(capacity), ext),
        layer_report(WRAP_AIR, profile.l2, ext),
    ]
    lookup = (
        slots * 276 * SLH_L0_ROWS
        + slots * (48 * L1A_PERIOD + L1A_PUBLIC)
        + groups * (48 * L1B_PERIOD + L1B_PUBLIC)
    ) / float(P) ** ext
    error = (
        slots * layers[0]["total_error"]
        + groups * layers[1]["total_error"]
        + layers[2]["total_error"]
        + layers[3]["total_error"]
        + lookup
    )
    return {"layers": [layer["bits"] for layer in layers], "union_bits": -math.log2(error)}


V051 = Profile(
    "v0.5.1 Fp3",
    3,
    Layer(262_144, 16, 48, 24, (8, 8, 8, 4)),  # quorum-air l0.rs:8-11, slh-air lib.rs:23-30
    Layer(65_536, 64, 30, 24, (8, 8, 8, 2)),  # quorum-air l1a.rs:19-22
    (64, 28, 24),  # quorum-air l1b.rs:18-21
    Layer(32_768, 512, 17, 29, (8, 8, 8)),  # quorum-air wrap.rs:22-29
)
# Inner Fp4 layers: L0 and L1a from docs/fp4-profile-spec.md:150-152; L1b keeps
# 28 draws (wrap/schedule.rs:20, T = 28 * 256) and raises blowup to 256.
FP4_L0 = Layer(262_144, 16, 63, 24, (8, 8, 8, 4))
FP4_L1A = Layer(65_536, 256, 30, 24, (8, 8, 8, 2))
FP4_L1B = (256, 28, 24)


# Wire ------------------------------------------------------------------------
def ceil32(n: int) -> int:
    return -(-n // 32) * 32


@dataclass(frozen=True)
class WireShape:
    """Execute wire: statement, tag, ABI preimage, L1b context, L2 header, multiproof."""

    ext: int
    l2: Layer
    digest: int = 48  # K384 digest bytes for L2 roots and siblings (pq-hash k384.rs:29-36)
    l2_main: int = 70  # wrap.rs:35
    l2_next: int = 45  # wrap.rs:36-39
    l1b_ood: int = 297  # l1b.rs:32
    l1b_final: int = 65  # l1b.rs:18-21
    salt: int = 32  # leaf.rs:32
    preimage_words: int = 14  # wire.rs:40, execute

    def widened(self) -> WireShape:
        """Direct extension-register widening, by analogy with docs/fp4-profile-spec.md:232-240:
        +6 L2 main and shifted columns, +10 L1b OOD openings."""
        return replace(self, l2_main=self.l2_main + 6, l2_next=self.l2_next + 6, l1b_ood=self.l1b_ood + 10)

    @property
    def prefix_bytes(self) -> int:
        return 112 + 1 + 32 * self.preimage_words  # wire.rs:38-39

    @property
    def context_bytes(self) -> int:
        # wrap.rs:30-33: 42 root words, ext words per OOD and final value, nonce
        return 8 * (42 + self.ext * (self.l1b_ood + self.l1b_final) + 1)

    @property
    def l2_ood(self) -> int:
        return self.l2_main + CHUNKS + self.l2_next

    @property
    def header_bytes(self) -> int:
        # stark.rs:195-207: main and quotient roots, OOD, FRI roots, final, nonce
        return (
            2 * self.digest
            + 8 * self.ext * self.l2_ood
            + self.digest * len(self.l2.folds)
            + 8 * self.ext * self.l2.final_len
            + 8
        )

    def trees(self) -> list[tuple[str, int, int, int]]:
        """(name, payload words, depth, domain values per leaf), multiproof.rs:128-155."""
        log_domain = self.l2.domain.bit_length() - 1
        out = [
            ("main", self.l2_main, log_domain, 1),
            ("quotient", self.ext * (CHUNKS + 1), log_domain, 1),
        ]
        product = 1
        for j, arity in enumerate(self.l2.folds):
            product *= arity
            out.append((f"fri{j}", self.ext * arity, log_domain - (product.bit_length() - 1), product))
        return out


def tight_occupancy(q: int, depth: int) -> list[int]:
    """Maximum distinct nodes per level (leaf level first) for q opened leaves."""
    return [min(q, 1 << (depth - h)) for h in range(depth + 1)]


def expected_occupancy(q: int, depth: int, domain: int, per_leaf: int) -> list[float]:
    """Mean distinct nodes per level for q distinct uniform draws (stark.rs:274-288)."""
    out = []
    for h in range(depth + 1):
        covered = (1 << h) * per_leaf
        empty = 0.0
        if domain - covered >= q:
            empty = 1.0
            for t in range(q):
                empty *= (domain - covered - t) / (domain - t)
        out.append((1 << (depth - h)) * (1.0 - empty))
    return out


def siblings(occupancy: list) -> float:
    """Missing siblings sent level by level (multiproof.rs:43-52)."""
    return sum(2 * occupancy[h + 1] - occupancy[h] for h in range(len(occupancy) - 1))


def occupancies(shape: WireShape, mode: str) -> list[tuple[str, int, list]]:
    q = shape.l2.queries
    out = []
    for name, words, depth, per_leaf in shape.trees():
        if mode == "naive":
            occ = None
        elif mode == "tight":
            occ = tight_occupancy(q, depth)
        elif mode == "expected":
            occ = expected_occupancy(q, depth, shape.l2.domain, per_leaf)
        else:
            raise ValueError(mode)
        out.append((name, words, depth, occ))
    return out


def wire_bytes(shape: WireShape, mode: str = "tight") -> float:
    shape.l2.validate()
    q = shape.l2.queries
    total = shape.prefix_bytes + shape.context_bytes + shape.header_bytes
    for _, words, depth, occ in occupancies(shape, mode):
        leaf = shape.salt + 8 * words
        if occ is None:
            total += q * (leaf + shape.digest * depth)
        else:
            total += occ[0] * leaf + shape.digest * siblings(occ)
    return total


def merkle_cap_delta_bytes(q: int, depth: int, cap_levels: int, digest: int, occ=None) -> float:
    """Bytes added by sending 2^c cap nodes instead of the root (negative = saving)."""
    occ = tight_occupancy(q, depth) if occ is None else occ
    removed = sum(2 * occ[h + 1] - occ[h] for h in range(depth - cap_levels, depth))
    return digest * ((1 << cap_levels) - 1 - removed)


def arity_sibling_factor(arity: int) -> float:
    """Worst-case siblings per path relative to a binary tree, (a - 1) / log2(a)."""
    return (arity - 1) / math.log2(arity)


# Transactions and gas -----------------------------------------------------------
FIXED_FIELDS = sum((1, 1, 5, 5, 5, 21, 1, 1, 1, 33, 33))  # bench_quorum_comparison.py:54


def rlp_prefix_size(length: int) -> int:
    return 1 if length <= 55 else 1 + (length.bit_length() + 7) // 8


def rlp_tx_bytes(calldata: int) -> int:
    """Signed Type 2 transaction size, bench_quorum_comparison.py:83-91."""
    payload = FIXED_FIELDS + rlp_prefix_size(calldata) + calldata
    return 1 + rlp_prefix_size(payload) + payload


def controller_execute_calldata(wire: int) -> int:
    """Selector, nine head words, two lengths, one target-data word, padded proof (README.md:30-32)."""
    return 4 + 9 * 32 + 2 * 32 + 32 + ceil32(wire)


def safe_exec_calldata(wire: int, data_len: int = 6) -> int:
    """Safe 1.5.0 execTransaction: ten head words, data, and the v = 0 contract
    signature r || s || v || len || (validAfter, validUntil, proof)
    (examples/safe-9of12/README.md:66-72; the fixture data is "quorum")."""
    signature = 32 + 32 + 1 + 32 + 16 + wire
    return 4 + 10 * 32 + 32 + ceil32(data_len) + 32 + ceil32(signature)


def keccak_call(nbytes: int) -> tuple[int, int]:
    """KECCAK256 opcode gas (30 + 6 per word) and Keccak-f[1600] permutations (rate 136)."""
    return 30 + 6 * (-(-nbytes // 32)), nbytes // 136 + 1


def k384_cost(message: int, digest: int) -> tuple[int, int]:
    """K384 hashes 0x80/0x81 || tag || message (k384.rs:29-36). Digests of at most
    32 bytes need only the first branch."""
    calls = 1 if digest <= 32 else 2
    gas, perms = keccak_call(2 + message)
    return calls * gas, calls * perms


def merkle_hashing(shape: WireShape) -> dict:
    """Tight worst-case L2 multiproof authentication: leaf hashes plus every
    computed internal node (leaf.rs:224-238)."""
    gas = perms = leaves = nodes = 0
    for _, words, depth, occ in occupancies(shape, "tight"):
        leaf_gas, leaf_perms = k384_cost(16 + shape.salt + 8 * words, shape.digest)
        node_gas, node_perms = k384_cost(2 * shape.digest, shape.digest)
        internal = sum(occ[1:])
        leaves += occ[0]
        nodes += internal
        gas += occ[0] * leaf_gas + internal * node_gas
        perms += occ[0] * leaf_perms + internal * node_perms
    return {"leaf_hashes": leaves, "node_hashes": nodes, "keccak256_opcode_gas": gas, "keccak_f_permutations": perms}


def calldata_gas(calldata: int) -> dict:
    """All bytes nonzero: 16 gas standard, 40 gas EIP-7623 floor (bench_quorum_comparison.py:102-104)."""
    return {"standard": 16 * calldata, "eip7623_floor": 21_000 + 40 * calldata}


# L2 schedule feasibility (quorum-air wrap/schedule.rs) ----------------------------
def l2_window_slots(capacity: int, ext: int = 3, l1b_blowup: int = 64, l1b_main: int = 185) -> int:
    """Permutation slots per L1b query, replaying schedule.rs:24-40 and 96-147."""
    n = L1B_PERIOD * capacity // 4
    d = (l1b_blowup * n).bit_length() - 1
    trees = [
        (l1b_main, d, True),
        (59, (L1B_PERIOD * l1b_blowup).bit_length() - 1, False),
        (ext * 7, d, True),
        (ext * (CHUNKS + 1), d, True),
    ]
    while n > 64:
        k = min(8, n // 64)
        n //= k
        trees.append((ext * k, (n * l1b_blowup).bit_length() - 1, True))
    return 1 + sum(int(head) + length // 6 + 1 + depth + 1 for length, depth, head in trees)


def schedule(profile: Profile, capacity: int) -> dict:
    """Window <= 256 * rows / 32768 slots and at most 28 L1b draws (T = 7168, schedule.rs:20).
    Doubling L2 rows is assumed to double the window and keep 28 windows."""
    window = 256 * profile.l2.rows // 32_768
    slots = l2_window_slots(capacity, profile.ext, profile.l1b_params[0])
    return {
        "slots": slots,
        "window": window,
        "fits": slots <= window and profile.l1b_params[1] <= 28,
    }


def child_rows_per_query(openings, ext: int = 3, extra_depth: int = 0) -> int:
    """Poseidon2 rows per child query, floor(limbs / 6) + depth + 1 per tree
    (docs/fp4-profile-spec.md:161-163). Extension leaves are scaled from Fp3."""
    total = 0
    for i, (width, depth) in enumerate(openings):
        if i >= 2:  # auxiliary, quotient and FRI leaves hold extension values
            width = width // 3 * ext
        total += width // 6 + depth + extra_depth + 1
    return total


OPENINGS_L0 = [(216, 22), (66, 22), (36, 22), (27, 22), (24, 19), (24, 16), (24, 13), (12, 11)]  # l0.rs:12-16
OPENINGS_L1A = [(185, 22), (62, 20), (21, 22), (27, 22), (24, 19), (24, 16), (24, 13), (6, 12)]  # l1b.rs:45-54


def absorb_rows(values: int, ext: int) -> int:
    return values * ext // 6 + 2  # docs/fp4-profile-spec.md:172-173


def recursion_rows() -> dict:
    """Projected verifier rows for the Fp4 inner layers against PROFILE.md:67 and :89."""
    l0 = 11_702 + 63 * child_rows_per_query(OPENINGS_L0, 4) - 48 * child_rows_per_query(OPENINGS_L0)
    l0 += absorb_rows(401, 4) - absorb_rows(401, 3) + absorb_rows(129, 4) - absorb_rows(129, 3)
    l1a = 7_002 + 30 * (child_rows_per_query(OPENINGS_L1A, 4, 2) - child_rows_per_query(OPENINGS_L1A))
    l1a += absorb_rows(300, 4) - absorb_rows(300, 3) + absorb_rows(65, 4) - absorb_rows(65, 3)
    return {
        "l1a_verifier_end": l0,
        "l1a_with_quorum_rows": l0 + 275,
        "l1a_limit": L1A_PERIOD - 2,
        "l1b_verifier_end": l1a,
        "l1b_with_quorum_rows": l1a + 195,
        "l1b_limit": L1B_PERIOD - 2,
    }


# Frozen-core Fp4 baseline (docs/fp4-profile-spec.md:226-258) -------------------------
def fp4_spec_wire(q: int, f: int, s: int) -> int:
    return 17_360 + (552 + 224) * q + 256 * f + 48 * s


def fp4_spec_tx(wire: int, bridge: int = 8_672) -> int:
    return 536 + 32 * (-(-(bridge + wire) // 32))


FP4_SPEC_TABLE = [  # (q, s, wire, transaction) from docs/fp4-profile-spec.md:255-258
    (17, 1_315, 106_728, 115_960),
    (23, 1_736, 136_200, 145_432),
    (24, 1_811, 141_344, 150_552),
    (31, 2_266, 173_992, 183_224),
]


# Candidates ----------------------------------------------------------------------
@dataclass(frozen=True)
class Candidate:
    name: str
    profile: Profile
    digest: int
    note: str


def fp4(name: str, l2: Layer) -> Profile:
    return Profile(name, 4, FP4_L0, FP4_L1A, FP4_L1B, l2)


CANDIDATES = [
    Candidate("fp3-v0.5.1", V051, 48, "Shipped profile"),
    Candidate("fp4-field-only", replace(V051, name="Fp4, v0.5.1 parameters", ext=4), 48, "Field change only"),
    Candidate(
        "fp4-spec-l2",
        fp4("Fp4, spec L2 (512, 24, 29)", Layer(32_768, 512, 24, 29, (8, 8, 8))),
        48,
        "L2 of docs/fp4-profile-spec.md:150",
    ),
    Candidate(
        "A-48B-B4096",
        fp4("Fp4, L2 (4096, 17, 32)", Layer(32_768, 4_096, 17, 32, (8, 8, 8))),
        48,
        "K384 unchanged, 8x L2 LDE",
    ),
    Candidate(
        "B-40B-B1024",
        fp4("Fp4, L2 (1024, 21, 32)", Layer(32_768, 1_024, 21, 32, (8, 8, 8))),
        40,
        "40-byte K384 truncation, 2x L2 LDE",
    ),
    Candidate(
        "C-32B-B512",
        fp4("Fp4, L2 (512, 23, 32)", Layer(32_768, 512, 23, 32, (8, 8, 8))),
        32,
        "32-byte Keccak-256 Merkle digests, same L2 LDE",
    ),
    Candidate(
        "D-32B-rows65536",
        fp4("Fp4, L2 n=65536 (512, 23, 32)", Layer(65_536, 512, 23, 32, (8, 8, 8))),
        32,
        "512-slot L2 windows for C = 64 and 128",
    ),
]


def evaluate(candidate: Candidate, keccak_f_gas: int | None = None) -> dict:
    profile = candidate.profile
    shape = WireShape(profile.ext, profile.l2, candidate.digest)
    sizes = {}
    for label, s in (("fixed_width", shape), ("widened", shape.widened())):
        tight = int(wire_bytes(s, "tight"))
        safe = safe_exec_calldata(tight)
        controller = controller_execute_calldata(tight)
        sizes[label] = {
            "naive": int(wire_bytes(s, "naive")),
            "tight": tight,
            "expected": round(wire_bytes(s, "expected")),
            "safe_calldata": safe,
            "safe_rlp": rlp_tx_bytes(safe),
            "controller_calldata": controller,
            "controller_rlp": rlp_tx_bytes(controller),
        }
    rlp = max(sizes[w][t] for w in sizes for t in ("safe_rlp", "controller_rlp"))
    hashing = merkle_hashing(shape)
    if keccak_f_gas is not None:
        hashing["eip8563_gas"] = hashing["keccak_f_permutations"] * keccak_f_gas
    folds8 = sum(1 for a in profile.l2.folds if a == 8)
    per_capacity = {}
    for capacity in CAPACITIES:
        bits = union_bits(profile, capacity)
        plan = schedule(profile, capacity)
        per_capacity[capacity] = {
            **bits,
            "schedule": plan,
            "meets": bits["union_bits"] >= 128.0 and rlp <= TX_LIMIT and plan["fits"],
        }
    return {
        "name": candidate.name,
        "profile": profile.name,
        "note": candidate.note,
        "ext": profile.ext,
        "digest_bytes": candidate.digest,
        "l2": {
            "rows": profile.l2.rows,
            "blowup": profile.l2.blowup,
            "queries": profile.l2.queries,
            "grinding": profile.l2.grinding,
            "folds": list(profile.l2.folds),
            "final_len": profile.l2.final_len,
        },
        "l2_lde_cells": profile.l2.domain * (WRAP_AIR.main + profile.ext * (CHUNKS + 1)),
        "wire": sizes,
        "max_rlp_bytes": rlp,
        "salt_bytes": len(shape.trees()) * profile.l2.queries * shape.salt,
        "calldata_gas": calldata_gas(sizes["fixed_width"]["safe_calldata"]),
        "merkle_hashing": hashing,
        "fri_fold8_fp4_gas": FRI_FOLD8_FP4_GAS * profile.l2.queries * folds8 if profile.ext == 4 else None,
        "capacities": per_capacity,
    }


def grid(capacity: int, target: float = 128.0) -> list[dict]:
    """Smallest L2 query count per (digest, rows, blowup, grinding, folds) that
    reaches the target union, kept only if every encoding fits 128 KiB."""
    found = []
    for digest in (48, 40, 32):
        for rows in (32_768, 65_536):
            for blowup in (512, 1_024, 2_048, 4_096):
                for grinding in (29, 30, 31, 32):
                    for folds in ((8, 8, 8), (8, 8, 8, 2), (8, 8, 8, 4)):
                        for q in range(8, 40):
                            layer = Layer(rows, blowup, q, grinding, folds)
                            try:
                                layer.validate()
                            except ValueError:
                                break
                            profile = fp4("grid", layer)
                            if union_bits(profile, capacity)["union_bits"] < target:
                                continue
                            if not schedule(profile, capacity)["fits"]:
                                break
                            result = evaluate(Candidate("grid", profile, digest, ""))
                            if result["max_rlp_bytes"] <= TX_LIMIT:
                                found.append(
                                    {
                                        "digest": digest,
                                        "rows": rows,
                                        "blowup": blowup,
                                        "grinding": grinding,
                                        "folds": list(folds),
                                        "queries": q,
                                        "bits": union_bits(profile, capacity)["union_bits"],
                                        "max_rlp_bytes": result["max_rlp_bytes"],
                                    }
                                )
                            break
    return sorted(found, key=lambda r: r["max_rlp_bytes"])


def report(keccak_f_gas: int | None = None, with_grid: bool = False) -> dict:
    out = {
        "tx_limit": TX_LIMIT,
        "fp4_spec_baseline_tx": fp4_spec_tx(fp4_spec_wire(24, 72, 1_811)),
        "candidates": [evaluate(c, keccak_f_gas) for c in CANDIDATES],
        "recursion_rows": recursion_rows(),
        "window_slots": {
            f"ext{ext}_b{b}": {c: l2_window_slots(c, ext, b) for c in CAPACITIES}
            for ext in (3, 4)
            for b in (64, 128, 256)
        },
    }
    if with_grid:
        out["grid"] = {c: grid(c) for c in CAPACITIES}
    return out


def markdown(data: dict) -> str:
    lines = [
        "# 128-bit envelope",
        "",
        f"Limit {TX_LIMIT:,} B RLP. Wire = tight worst case. RLP = max over Safe/controller and fixed/widened.",
        "",
        (
            "| Candidate | L2 (n, B, q, g) | Digest | Bits C16 / C64 / C128 | Wire tight | Wire expected "
            "| Max RLP | Schedule C16/C64/C128 | Meets C16/C64/C128 |"
        ),
        "| --- | --- | ---: | --- | ---: | ---: | ---: | --- | --- |",
    ]
    for c in data["candidates"]:
        l2 = c["l2"]
        caps = c["capacities"]
        bits = " / ".join(f"{caps[k]['union_bits']:.2f}" for k in CAPACITIES)
        sched = "/".join(f"{caps[k]['schedule']['slots']}" for k in CAPACITIES)
        meets = "/".join("yes" if caps[k]["meets"] else "no" for k in CAPACITIES)
        w = c["wire"]["fixed_width"]
        lines.append(
            f"| {c['name']} | ({l2['rows']}, {l2['blowup']}, {l2['queries']}, {l2['grinding']}) "
            f"| {c['digest_bytes']} | {bits} | {w['tight']:,} | {w['expected']:,} "
            f"| {c['max_rlp_bytes']:,} | {sched} | {meets} |"
        )
    rows = data["recursion_rows"]
    lines += [
        "",
        f"Frozen-core Fp4 spec transaction at q = 24: {data['fp4_spec_baseline_tx']:,} B.",
        (
            f"Projected Fp4 L1a verifier rows: {rows['l1a_with_quorum_rows']:,} / {rows['l1a_limit']:,}; "
            f"L1b: {rows['l1b_with_quorum_rows']:,} / {rows['l1b_limit']:,}."
        ),
        "",
        "| Candidate | Safe calldata | 16 gas/B | KECCAK256 opcode gas | Keccak-f perms | Fp4 fold gas |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for c in data["candidates"]:
        h = c["merkle_hashing"]
        fold = "n/a" if c["fri_fold8_fp4_gas"] is None else f"{c['fri_fold8_fp4_gas']:,}"
        lines.append(
            f"| {c['name']} | {c['wire']['fixed_width']['safe_calldata']:,} "
            f"| {c['calldata_gas']['standard']:,} | {h['keccak256_opcode_gas']:,} "
            f"| {h['keccak_f_permutations']:,} | {fold} |"
        )
    if "grid" in data:
        for capacity, found in data["grid"].items():
            lines += ["", f"Grid C{capacity}: {len(found)} fitting settings"]
            for r in found[:8]:
                lines.append(
                    f"- digest {r['digest']} n {r['rows']} B {r['blowup']} g {r['grinding']} "
                    f"folds {r['folds']} q {r['queries']}: {r['bits']:.2f} bits, {r['max_rlp_bytes']:,} B"
                )
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--grid", action="store_true", help="search L2 parameters")
    parser.add_argument(
        "--keccak-f-gas",
        type=int,
        metavar="G",
        help="all-in gas per Keccak-f[1600] permutation under EIP-8563 (no default)",
    )
    args = parser.parse_args(argv)
    if args.keccak_f_gas is not None and args.keccak_f_gas < 0:
        parser.error("--keccak-f-gas must be non-negative")
    data = report(args.keccak_f_gas, args.grid)
    print(json.dumps(data, indent=2, sort_keys=True) if args.json else markdown(data), end="")
    if args.json:
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
