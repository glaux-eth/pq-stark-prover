// SPDX-License-Identifier: MIT
//! Instrumented verification operation counts, projected Goldilocks L0 STARK geometry,
//! and Prague/Osaka EIP-7623 direct-EVM vs STARK break-even (`t*`) cost model for
//! EXPERIMENTAL / PROTOTYPE / NON-NIST Calendar-SHRINCS and the 5-scheme comparison.
//!
//! No Calendar-SHRINCS AIR, recursive STARK proof, or L2 EVM verifier is implemented in
//! this crate. All L0 STARK rows/witness figures for Calendar-SHRINCS, ML-DSA-65, and
//! Falcon-512 are explicit projections. Calendar-SHRINCS reuses the implemented `LeanSphincsAir`
//! geometry (`3,618` main / `90` fixed / `9` aux / `5,729` constraints). ML-DSA-65 starts from the
//! narrower `keccak-air` core (`docs/ml-dsa-65-benchmark.md`). The Falcon-512 inputs and the
//! Calendar-SHRINCS `validateUserOp` gas are imported from companion suites outside this repository.

use crate::{
    FALLBACK_ENVELOPE_SIG_LEN, FAST_ENVELOPE_SIG_LEN, PUBLIC_KEY_LEN, keccak::HashCounter,
};

/// Which path of the hybrid Calendar-SHRINCS envelope was executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyMode {
    /// Stateful 2-layer XMSS + 16-level calendar Merkle fast path (`0x01`, `2,261 B` sig).
    FastPath,
    /// Stateless `leanSPHINCS-160` fallback path (`0x02`, `6,834 B` sig).
    FallbackPath,
}

/// Exact hash call and Keccak-f[1600] permutation counts observed during verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyOps {
    pub mode: VerifyMode,
    pub counter: HashCounter,
    /// Fast path: bottom WOTS+C (`233` perms); fallback: `0`.
    pub bottom_wots_perms: usize,
    /// Fast path: bottom Merkle climb (`10` perms); fallback: `0`.
    pub bottom_merkle_perms: usize,
    /// Fast path: top WOTS+C (`233` perms); fallback: `0`.
    pub top_wots_perms: usize,
    /// Fast path: top Merkle climb (`5` perms); fallback: `0`.
    pub top_merkle_perms: usize,
    /// Fast path: calendar Merkle climb (`16` perms); fallback: `0`.
    pub calendar_merkle_perms: usize,
    /// Fast path: `master_commitment` (`1` perm); fallback: `fallback_pk_hash + master_commitment` (`2` perms).
    pub commitment_perms: usize,
    /// Fallback path: `H_msg` (`1` perm); fast path: `0`.
    pub fallback_h_msg_perms: usize,
    /// Fallback path: 17 FORS leaves + 170 FORS parents (`187` perms); fast path: `0`.
    pub fallback_fors_tree_perms: usize,
    /// Fallback path: `FORS_ROOTS` compression (`3` perms); fast path: `0`.
    pub fallback_fors_roots_perms: usize,
    /// Fallback path: 3 hypertree WOTS+C proofs (`699` perms); fast path: `0`.
    pub fallback_hypertree_wots_perms: usize,
    /// Fallback path: 3 hypertree Merkle climbs (`5 + 5 + 20 = 30` perms); fast path: `0`.
    pub fallback_hypertree_merkle_perms: usize,
    /// Semantic rows required after Keccak-f[1600] round rows in the `LeanSphincsAir` model.
    pub semantic_rows: usize,
}

impl VerifyOps {
    /// Total Keccak-f[1600] permutations executed during verification.
    pub const fn total_keccak_f_perms(&self) -> usize {
        self.counter.total_perms()
    }

    /// Verify that the phase breakdown sums exactly to `counter.total_perms()`.
    pub const fn breakdown_sum(&self) -> usize {
        self.bottom_wots_perms
            + self.bottom_merkle_perms
            + self.top_wots_perms
            + self.top_merkle_perms
            + self.calendar_merkle_perms
            + self.commitment_perms
            + self.fallback_h_msg_perms
            + self.fallback_fors_tree_perms
            + self.fallback_fors_roots_perms
            + self.fallback_hypertree_wots_perms
            + self.fallback_hypertree_merkle_perms
    }

    /// Project Goldilocks L0 STARK trace geometry reusing the implemented `LeanSphincsAir`
    /// bit-unpacked Keccak-f[1600] width (`3,618` main / `90` fixed / `9` aux / `5,729` constraints).
    ///
    /// Note: in a hybrid quorum where any signer may use the fallback path, a single unified
    /// L0 AIR must size to the fallback height (`32,768` rows), or L1a must route two distinct
    /// L0 verifying keys (`16,384`-row fast L0 and `32,768`-row fallback L0).
    pub const fn estimate_l0(&self) -> L0Estimate {
        let round_rows = 24 * self.total_keccak_f_perms();
        let active_rows = round_rows + self.semantic_rows;
        let rows = active_rows.next_power_of_two();
        L0Estimate {
            round_rows,
            semantic_rows: self.semantic_rows,
            active_rows,
            padding_rows: rows - active_rows,
            geometry: Geometry {
                rows,
                main: LEAN_GEOM.main,
                fixed: LEAN_GEOM.fixed,
                auxiliary: LEAN_GEOM.auxiliary,
                constraints: LEAN_GEOM.constraints,
            },
        }
    }
}

/// Projected Goldilocks L0 STARK row breakdown and geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L0Estimate {
    pub round_rows: usize,
    pub semantic_rows: usize,
    pub active_rows: usize,
    pub padding_rows: usize,
    pub geometry: Geometry,
}

/// Goldilocks L0 AIR trace geometry (matching `crates/ml-dsa-65/src/stark_cost.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub rows: usize,
    pub main: usize,
    pub fixed: usize,
    pub auxiliary: usize,
    pub constraints: usize,
}

/// Cubic extension (`Fp3`) limbs per auxiliary column in the Goldilocks STARK backend.
pub const AUX_LIMBS: usize = 3;

impl Geometry {
    /// Trace-domain Goldilocks words before FRI blowup, excluding preprocessed fixed columns:
    /// `rows * (main + 3 * auxiliary)`.
    pub const fn witness_words(&self) -> usize {
        self.rows * (self.main + AUX_LIMBS * self.auxiliary)
    }

    /// Dense base-domain constraint slots before blowup and without degree weighting:
    /// `rows * constraints`.
    pub const fn constraint_slots(&self) -> usize {
        self.rows * self.constraints
    }
}

/// Implemented `SlhAir` (`crates/slh-air`, measured L0/L1/L2 pipeline, live on Mainnet).
pub const SLH_GEOM: Geometry = Geometry {
    rows: 262_144,
    main: 216,
    fixed: 66,
    auxiliary: 12,
    constraints: 282,
};

/// Implemented `LeanSphincsAir` (`lean-sphincs/crates/lean-sphincs-air`, measured L0/L1a/L1b).
pub const LEAN_GEOM: Geometry = Geometry {
    rows: 32_768,
    main: 3_618,
    fixed: 90,
    auxiliary: 9,
    constraints: 5_729,
};

/// Projected `ML-DSA-65` L0 geometry (`docs/ml-dsa-65-benchmark.md`, unimplemented AIR).
pub const ML_DSA_65_GEOM: Geometry = Geometry {
    rows: 16_384,
    main: 3_690,
    fixed: 128,
    auxiliary: 64,
    constraints: 6_564,
};

/// Projected `Falcon-512` L0 geometry (companion benchmark outside this repository, unimplemented AIR).
pub const FALCON_512_GEOM: Geometry = Geometry {
    rows: 4_096,
    main: 3_682,
    fixed: 128,
    auxiliary: 64,
    constraints: 5_796,
};

/// Projected `Calendar-SHRINCS` fast-path (`0x01`) L0 geometry (unimplemented AIR):
/// `498 * 24 = 11,952` round rows + `1,316` semantic rows = `13,268` active -> `16,384` (`2^14`).
pub const CALENDAR_FAST_GEOM: Geometry = Geometry {
    rows: 16_384,
    main: 3_618,
    fixed: 90,
    auxiliary: 9,
    constraints: 5_729,
};

/// Projected `Calendar-SHRINCS` fallback-path (`0x02`) L0 geometry (unimplemented AIR):
/// `922 * 24 = 22,128` round rows + `2,147` semantic rows = `24,275` active -> `32,768` (`2^15`).
pub const CALENDAR_FALLBACK_GEOM: Geometry = Geometry {
    rows: 32_768,
    main: 3_618,
    fixed: 90,
    auxiliary: 9,
    constraints: 5_729,
};

/// Semantic row count for `Calendar-SHRINCS` fast path (`0x01`):
/// bottom XMSS (`1 + 640 + 1 + 10 = 652`) + top XMSS (`1 + 640 + 1 + 5 = 647`)
/// + 16 calendar Merkle parents (`16`) + master commitment / disabled-root check (`1`) = `1,316`.
pub const FAST_SEMANTIC_ROWS: usize = 652 + 647 + 16 + 1;

/// Semantic row count for `Calendar-SHRINCS` fallback path (`0x02`):
/// `2` wrapper hashes (`fallback_pk_hash` + `master_commitment`)
/// + `2,145` `LeanSphincsAir` semantic rows (`189` H_msg/FORS + `647` L0 + `647` L1 + `662` L2) = `2,147`.
pub const FALLBACK_SEMANTIC_ROWS: usize = 2 + 2_145;

/// Fixed non-signature ERC-20 `handleOps` bytes in the EntryPoint v0.7 single-op benchmark.
pub const ENTRYPOINT_V07_ERC20_FIXED_BYTES: usize = 996;

/// EntryPoint v0.7 single-op ERC-20 `handleOps` calldata length for any envelope signature length.
pub const fn entrypoint_v07_erc20_calldata(sig_len: usize) -> usize {
    ENTRYPOINT_V07_ERC20_FIXED_BYTES + sig_len.next_multiple_of(32)
}

/// Computed EntryPoint v0.7 single-op ERC-20 `handleOps` calldata for Calendar-SHRINCS fast path (`0x01`).
pub const ENTRYPOINT_V07_FAST_CALLDATA: usize =
    entrypoint_v07_erc20_calldata(FAST_ENVELOPE_SIG_LEN);

/// Computed EntryPoint v0.7 single-op ERC-20 `handleOps` calldata for Calendar-SHRINCS fallback path (`0x02`).
pub const ENTRYPOINT_V07_FALLBACK_CALLDATA: usize =
    entrypoint_v07_erc20_calldata(FALLBACK_ENVELOPE_SIG_LEN);

const _: () = assert!(ENTRYPOINT_V07_FAST_CALLDATA == 3_268);
const _: () = assert!(ENTRYPOINT_V07_FALLBACK_CALLDATA == 7_844);

/// Blinded C=16 `Zero-DKG Quorum` controller `execute` calldata bytes (`quorum/README.md`).
pub const QUORUM_CALLDATA: u64 = 104_388;

/// Blinded C=16 `Zero-DKG Quorum` worst-case all-nonzero Prague/Osaka transaction gas (`quorum/README.md`).
pub const QUORUM_GAS: u64 = 4_915_856;

/// Base intrinsic transaction gas on Ethereum.
pub const BASE_GAS: u64 = 21_000;

/// Direct on-chain verification cost profile for one approval under Prague/Osaka `EIP-7623`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectCost {
    /// Packed bytes per approval (e.g. `pk + sig` or `sig`-only depending on the scenario).
    pub bytes: u64,
    /// Per-approval EVM execution gas excluding intrinsic gas and calldata.
    pub execution: u64,
}

impl DirectCost {
    /// Marginal gas per approval under worst-case all-nonzero Prague/Osaka `EIP-7623`:
    /// `max(16 * B + E, 40 * B)`.
    pub const fn marginal_gas(self) -> u64 {
        let standard = 16 * self.bytes + self.execution;
        let floor = 40 * self.bytes;
        if standard > floor { standard } else { floor }
    }

    /// True if the `EIP-7623` `40 gas/byte` calldata floor dominates execution gas (`E <= 24 * B`).
    pub const fn floor_binds(self) -> bool {
        40 * self.bytes >= 16 * self.bytes + self.execution
    }

    /// Worst-case single-transaction gas for `t` approvals (`21,000 + t * marginal_gas`).
    pub const fn transaction_gas(self, t: u64) -> u64 {
        BASE_GAS + t * self.marginal_gas()
    }

    /// Smallest integer `t` where direct gas strictly exceeds `QUORUM_GAS = 4,915,856`.
    pub const fn gas_break_even(self) -> u64 {
        (QUORUM_GAS - BASE_GAS) / self.marginal_gas() + 1
    }

    /// Smallest integer `t` where direct bytes strictly exceed `QUORUM_CALLDATA = 104,388`.
    pub const fn bytes_break_even(self) -> u64 {
        QUORUM_CALLDATA / self.bytes + 1
    }
}

/// `SLH-DSA-SHA2-128s` (`32 B pk + 7,856 B sig = 7,888 B`, `856,821` measured `GlauxSlhVerifier` gas).
pub const DIRECT_SLH_PK_SIG: DirectCost = DirectCost {
    bytes: 32 + 7_856,
    execution: 856_821,
};

/// `leanSPHINCS-160` (`40 B pk + 6,772 B sig = 6,812 B`, `91,330` measured `LeanSphincs160Verifier` gas).
pub const DIRECT_LEAN_PK_SIG: DirectCost = DirectCost {
    bytes: 40 + 6_772,
    execution: 91_330,
};

/// `ML-DSA-65` (`1,952 B pk + 3,309 B sig = 5,261 B`), calldata-floor lower bound (`E = 0` assumed).
pub const DIRECT_ML_DSA_65_FLOOR: DirectCost = DirectCost {
    bytes: 1_952 + 3_309,
    execution: 0,
};

/// `Falcon-512` Round-3 SHAKE256 (`897 B pk + 666 B sig = 1,563 B`, `1,365,693` max measured verify gas).
pub const DIRECT_FALCON_512_SHAKE_PK_SIG: DirectCost = DirectCost {
    bytes: 897 + 666,
    execution: 1_365_693,
};

/// `Falcon-512` non-standard Keccak HashToPoint (`1,563 B`, `569,267` max measured verify gas).
pub const DIRECT_FALCON_512_KECCAK_PK_SIG: DirectCost = DirectCost {
    bytes: 897 + 666,
    execution: 569_267,
};

/// `Calendar-SHRINCS` fast path (`0x01`, `40 B pk + 2,261 B sig = 2,301 B`) using measured
/// steady-state funded `validateUserOp` gas (`84,926` gas, initialized bitmap word, Prague == Osaka).
pub const DIRECT_CALENDAR_FAST_STEADY_PK_SIG: DirectCost = DirectCost {
    bytes: (PUBLIC_KEY_LEN + FAST_ENVELOPE_SIG_LEN) as u64,
    execution: 84_926,
};

/// `Calendar-SHRINCS` fast path (`0x01`, `2,301 B`) using an unmeasured pure-verify estimate
/// (`498 / 920 * 91,330 ≈ 49,437` gas, where EIP-7623 `40 gas/B` floor binds at `92,040` gas).
pub const DIRECT_CALENDAR_FAST_FLOOR_PK_SIG: DirectCost = DirectCost {
    bytes: (PUBLIC_KEY_LEN + FAST_ENVELOPE_SIG_LEN) as u64,
    execution: 49_437,
};

/// `Calendar-SHRINCS` fallback path (`0x02`, `40 B pk + 6,834 B sig = 6,874 B`) using measured
/// steady-state funded `validateUserOp` gas (`119,898` gas, Prague == Osaka; EIP-7623 floor binds).
pub const DIRECT_CALENDAR_FALLBACK_STEADY_PK_SIG: DirectCost = DirectCost {
    bytes: (PUBLIC_KEY_LEN + FALLBACK_ENVELOPE_SIG_LEN) as u64,
    execution: 119_898,
};
