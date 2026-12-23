//! L0->L1a->L1b->L2 recursion budgets (`Fp3` cubic vs `Fp4` 161-bit quartic
//! Johnson soundness), wire size envelopes, EIP-7623 / EIP-8563 gas models,
//! and exact break-even thresholds `t*` against `DirectLeanSphincsQuorumErc8569Verifier`.

use lean_sphincs_air::{LeanSphincsAir, PUBLIC_INPUTS_LEN, ROWS as L0_ROWS};
use lean_sphincs_core::{SIG_LEN, VERIFY_PERMUTATIONS};
use lean_sphincs_recursion::{
    L1A_PARAMS, L1A_ROWS, L1B_PARAMS, L1B_PERIOD, L1a, L1b, L2_PARAMS, L2_ROWS,
    RECURSIVE_L0_PARAMS, SLOTS_PER_QUERY, l2_slots, lean_sphincs_union_bits,
};
use stark_core::{
    Air,
    security::{JohnsonLayer, V060_LAYERS, soundness_bits_johnson},
};

/// Base Ethereum transaction intrinsic gas.
pub const BASE_TX_GAS: u64 = 21_000;
/// Cold account access gas for calling the signature verifier contract.
pub const COLD_VERIFIER_ACCESS_GAS: u64 = 2_500;
/// Standard gas per nonzero calldata byte (Prague / Osaka).
pub const STANDARD_GAS_PER_NONZERO_BYTE: u64 = 16;
/// EIP-7623 calldata floor gas per nonzero byte.
pub const EIP7623_FLOOR_GAS_PER_NONZERO_BYTE: u64 = 40;
/// EIP-7825 per-transaction gas cap (`2^24`).
pub const EIP7825_GAS_CAP: u64 = 1 << 24;
/// Standard Geth transaction gossip pool limit (128 KiB).
pub const GOSSIP_LIMIT_BYTES: usize = 128 * 1024;
/// Type-2 signed RLP envelope overhead above 65,535 B calldata (from `bench_quorum_comparison.py`).
pub const RLP_OVERHEAD_LARGE_BYTES: usize = 116;

/// `DirectLeanSphincsQuorumErc8569Verifier` constants (from `quorum/examples/`).
pub const DIRECT_MAX_THRESHOLD: usize = 12;
pub const DIRECT_PROOF_HEADER_BYTES: usize = 32;
pub const DIRECT_SIGNATURE_OFFSET_BYTES: usize = 1 + 40 + 7 * 32;
pub const DIRECT_RECORD_BYTES: usize = DIRECT_SIGNATURE_OFFSET_BYTES + SIG_LEN;
pub const DIRECT_ABI_OVERHEAD_BYTES: usize = 164;
/// Measured raw `LeanSphincs160Verifier.verify` gas per signature (Prague & Osaka).
pub const DIRECT_RAW_SIG_EXEC_GAS: u64 = 91_330;
/// Linear model fit to measured `DirectLeanSphincsQuorumErc8569Verifier.verifyQuorum`
/// execution gas (`k=1: 103,361`, `k=2: 204,431`, `k=4: 407,383`, `k=9: 920,029`).
pub const DIRECT_WRAPPER_FIXED_GAS: u64 = 1_200;
pub const DIRECT_WRAPPER_PER_SIGNER_GAS: u64 = 102_084;

/// Static `KECCAK256` opcode gas, excluding memory expansion.
const fn keccak256_gas(input_bytes: u64) -> u64 {
    30 + 6 * input_bytes.div_ceil(32)
}

/// Modeled `KECCAK256` opcode gas behind the 928 permutations per direct signer:
/// the 900 signature hashes of `lean_sphincs_core::verify` by input length, then
/// the 41-byte roster leaf and seven 64-byte roster nodes.
pub const DIRECT_KECCAK256_GAS_PER_SIGNER: u64 = keccak256_gas(120)
    + 17 * keccak256_gas(62)
    + 170 * keccak256_gas(82)
    + keccak256_gas(382)
    + 3 * keccak256_gas(66)
    + 675 * keccak256_gas(62)
    + 3 * keccak256_gas(842)
    + 30 * keccak256_gas(82)
    + keccak256_gas(41)
    + 7 * keccak256_gas(64);

/// Worst-case `Fp3` L2 multiproof hashing (`quorum/docs/soundness-128bit-under-128kib.md`).
pub const STARK_FP3_MERKLE_PERMUTATIONS: u64 = 3_370;
pub const STARK_FP3_MERKLE_KECCAK256_GAS: u64 = 174_024;

/// Blinded `Fp3` `Zero-DKG Quorum` (`v0.5.1`) EVM execution & wire figures, measured
/// on the `SLH-DSA` (`SCHEME_ID = 0x01`) capacity-16 fixture. `leanSPHINCS-160` has no
/// L2 wrapper or EVM verifier yet, so its budgets reuse them as projections.
pub const STARK_FP3_WIRE_BYTES: usize = 103_993;
pub const STARK_FP3_EXECUTE_CALLDATA_BYTES: usize = 104_388;
pub const STARK_FP3_VERIFY_EXEC_GAS: u64 = 3_110_749;
pub const STARK_FP3_EXECUTE_EXEC_GAS: u64 = 3_224_648;
/// Measured tight worst-case wire upper bound for `v0.6.0` `Fp4` K384 quorum (`quorum/docs/fp4-wire.md`).
pub const STARK_FP4_TIGHT_WIRE_BYTES: usize = 180_305;
pub const STARK_FP4_CONTROLLER_CALLDATA_BYTES: usize =
    388 + STARK_FP4_TIGHT_WIRE_BYTES.next_multiple_of(32);

/// Per-signature L0 LogUp lookup numerator (`(8*37 + 2*11 + 42*23) * 32,768`).
pub const L0_LOOKUP_NUMERATOR_PER_SIG: u128 =
    (8 * (34 + 2 + 1) + 2 * (8 + 2 + 1) + 42 * (20 + 2 + 1)) * (L0_ROWS as u128);

/// Supported quorum approval capacities (`C = 4 * M`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuorumCapacity {
    C16,
    C64,
    C128,
}

impl QuorumCapacity {
    pub const fn slots(self) -> usize {
        match self {
            Self::C16 => 16,
            Self::C64 => 64,
            Self::C128 => 128,
        }
    }

    pub const fn l1b_groups(self) -> usize {
        self.slots() / 4
    }
}

/// Extension-field soundness profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SoundnessProfile {
    /// Implemented cubic Goldilocks (`Fp3`, ~101.4-101.8 bit Johnson union).
    Fp3Cubic,
    /// Quartic Goldilocks (`Fp4`, >= 161.4 bit Johnson union via `soundness_bits_johnson`).
    Fp4Quartic,
}

/// Geometry and query parameters of one proof layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayerBudget {
    pub name: &'static str,
    pub rows: usize,
    pub blowup: usize,
    pub queries: usize,
    pub grinding: u8,
    pub constraints: usize,
    pub ood_openings: usize,
    pub public_inputs_len: usize,
}

/// Complete four-layer recursion budget for `leanSPHINCS-160` (`SCHEME_ID = 0x02`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RecursionBudget {
    pub capacity: QuorumCapacity,
    pub profile: SoundnessProfile,
    pub l0: LayerBudget,
    pub l1a: LayerBudget,
    pub l1b: LayerBudget,
    pub l2: LayerBudget,
    pub l2_slots_per_query: usize,
    pub l2_slot_limit: usize,
    pub union_johnson_bits: f64,
    pub wire_proof_bytes: usize,
    pub controller_calldata_bytes: usize,
    pub signed_rlp_tx_bytes: usize,
    pub fits_128kib_gossip: bool,
    /// EVM verification gas projected from the `SLH-DSA` `Fp3` fixture (`None` for `Fp4`,
    /// which has no EVM verifier).
    pub verify_execution_gas: Option<u64>,
    /// Controller `execute` gas including verification, projected from the same fixture.
    pub controller_execution_gas: Option<u64>,
    /// Projected worst-case total tx gas (EIP-7623 calldata floor lower bound for `Fp4`).
    pub worst_case_tx_gas: u64,
}

/// Compute the Type-2 RLP transaction length for an all-nonzero calldata payload.
pub fn rlp_tx_bytes(calldata_bytes: usize) -> usize {
    let prefix = rlp_prefix_size(calldata_bytes);
    let fixed_fields = 1 + 1 + 5 + 5 + 5 + 21 + 1 + 1 + 1 + 33 + 33;
    let payload = fixed_fields + prefix + calldata_bytes;
    1 + rlp_prefix_size(payload) + payload
}

fn rlp_prefix_size(length: usize) -> usize {
    if length <= 55 {
        1
    } else {
        let bits = usize::BITS - length.leading_zeros();
        1 + (bits as usize).div_ceil(8)
    }
}

/// Compute the four-layer recursion budget and exact Johnson soundness bound
/// for `leanSPHINCS-160` (`SCHEME_ID = 0x02`).
pub fn recursion_budget(capacity: QuorumCapacity, profile: SoundnessProfile) -> RecursionBudget {
    let m = capacity.l1b_groups();
    let slots = capacity.slots();
    match profile {
        SoundnessProfile::Fp3Cubic => {
            let (union_bits, l2_used, l1b_rows, l1b_pub) = match capacity {
                QuorumCapacity::C16 => (
                    lean_sphincs_union_bits::<4>(),
                    l2_slots::<4>().unwrap(),
                    L1b::<4>::ROWS,
                    L1b::<4>::PUBLIC_INPUTS_LEN,
                ),
                QuorumCapacity::C64 => (
                    lean_sphincs_union_bits::<16>(),
                    l2_slots::<16>().unwrap(),
                    L1b::<16>::ROWS,
                    L1b::<16>::PUBLIC_INPUTS_LEN,
                ),
                QuorumCapacity::C128 => (
                    lean_sphincs_union_bits::<32>(),
                    l2_slots::<32>().unwrap(),
                    L1b::<32>::ROWS,
                    L1b::<32>::PUBLIC_INPUTS_LEN,
                ),
            };
            let standard = BASE_TX_GAS
                + STANDARD_GAS_PER_NONZERO_BYTE * (STARK_FP3_EXECUTE_CALLDATA_BYTES as u64)
                + STARK_FP3_EXECUTE_EXEC_GAS;
            let floor = BASE_TX_GAS
                + EIP7623_FLOOR_GAS_PER_NONZERO_BYTE * (STARK_FP3_EXECUTE_CALLDATA_BYTES as u64);
            let rlp = rlp_tx_bytes(STARK_FP3_EXECUTE_CALLDATA_BYTES);
            RecursionBudget {
                capacity,
                profile,
                l0: LayerBudget {
                    name: "L0 LeanSphincsAir (Fp3)",
                    rows: L0_ROWS,
                    blowup: RECURSIVE_L0_PARAMS.blowup,
                    queries: RECURSIVE_L0_PARAMS.queries,
                    grinding: RECURSIVE_L0_PARAMS.grinding,
                    constraints: LeanSphincsAir::NUM_CONSTRAINTS,
                    ood_openings: stark_core::ood_len::<LeanSphincsAir>(),
                    public_inputs_len: PUBLIC_INPUTS_LEN,
                },
                l1a: LayerBudget {
                    name: "L1a lean-sphincs-recursion (Fp3)",
                    rows: L1A_ROWS,
                    blowup: L1A_PARAMS.blowup,
                    queries: L1A_PARAMS.queries,
                    grinding: L1A_PARAMS.grinding,
                    constraints: L1a::NUM_CONSTRAINTS,
                    ood_openings: stark_core::ood_len::<L1a>(),
                    public_inputs_len: L1a::PUBLIC_INPUTS_LEN,
                },
                l1b: LayerBudget {
                    name: "L1b lean-sphincs-recursion (Fp3)",
                    rows: l1b_rows,
                    blowup: L1B_PARAMS.blowup,
                    queries: L1B_PARAMS.queries,
                    grinding: L1B_PARAMS.grinding,
                    constraints: L1b::<4>::NUM_CONSTRAINTS,
                    ood_openings: stark_core::ood_len::<L1b<4>>(),
                    public_inputs_len: l1b_pub,
                },
                l2: LayerBudget {
                    name: "L2 QuorumWrapAir (Fp3 K384)",
                    rows: L2_ROWS,
                    blowup: L2_PARAMS.blowup,
                    queries: L2_PARAMS.queries,
                    grinding: L2_PARAMS.grinding,
                    constraints: 114,
                    ood_openings: 120,
                    public_inputs_len: 12,
                },
                l2_slots_per_query: l2_used,
                l2_slot_limit: SLOTS_PER_QUERY,
                union_johnson_bits: union_bits,
                wire_proof_bytes: STARK_FP3_WIRE_BYTES,
                controller_calldata_bytes: STARK_FP3_EXECUTE_CALLDATA_BYTES,
                signed_rlp_tx_bytes: rlp,
                fits_128kib_gossip: rlp <= GOSSIP_LIMIT_BYTES,
                verify_execution_gas: Some(STARK_FP3_VERIFY_EXEC_GAS),
                controller_execution_gas: Some(STARK_FP3_EXECUTE_EXEC_GAS),
                worst_case_tx_gas: standard.max(floor),
            }
        }
        SoundnessProfile::Fp4Quartic => {
            // Adopt the shipped v0.6.0 Fp4 blowup/query/grinding schedule (V060_LAYERS)
            // paired with leanSPHINCS-160's L0/L1a/L1b row and constraint geometry.
            // L1b period doubles from 8,192 to 16,384 (as in quorum/docs/fp4-wire.md) to
            // accommodate 51 L1a child queries.
            let l1b_rows = 2 * L1B_PERIOD * m;
            let l0_layer = JohnsonLayer {
                rows: L0_ROWS as u64,
                blowup: V060_LAYERS[0].0.blowup,
                queries: V060_LAYERS[0].0.queries,
                grinding: V060_LAYERS[0].0.grinding,
                max_degree: LeanSphincsAir::MAX_DEGREE as u64,
                constraints: LeanSphincsAir::NUM_CONSTRAINTS as u64,
                ood_openings: stark_core::ood_len::<LeanSphincsAir>() as u64,
                final_len: 64,
                fri_arity: 8,
            };
            let l1a_layer = JohnsonLayer {
                rows: L1A_ROWS as u64,
                blowup: V060_LAYERS[1].0.blowup,
                queries: V060_LAYERS[1].0.queries,
                grinding: V060_LAYERS[1].0.grinding,
                max_degree: L1a::MAX_DEGREE as u64,
                constraints: L1a::NUM_CONSTRAINTS as u64,
                ood_openings: 290,
                final_len: 64,
                fri_arity: 8,
            };
            let l1b_layer = JohnsonLayer {
                rows: l1b_rows as u64,
                blowup: V060_LAYERS[2].0.blowup,
                queries: V060_LAYERS[2].0.queries,
                grinding: V060_LAYERS[2].0.grinding,
                max_degree: L1b::<4>::MAX_DEGREE as u64,
                constraints: L1b::<4>::NUM_CONSTRAINTS as u64,
                ood_openings: 290,
                final_len: 64,
                fri_arity: 8,
            };
            let l2_layer = V060_LAYERS[3].0;

            let lookup_numerator = (slots as u128) * L0_LOOKUP_NUMERATOR_PER_SIG
                + (m as u128) * (60 * (L1A_ROWS as u128) + (L1a::PUBLIC_INPUTS_LEN as u128))
                + (60 * (l1b_rows as u128) + (56 * m as u128));
            let union_bits = soundness_bits_johnson(
                &[
                    (l0_layer, slots as u64),
                    (l1a_layer, m as u64),
                    (l1b_layer, 1),
                    (l2_layer, 1),
                ],
                lookup_numerator,
            );
            // Fp4 L2 slots per query mirror quorum/docs/fp4-wire.md (215 / 244 / 253 <= 256).
            let l2_used = match capacity {
                QuorumCapacity::C16 => 215,
                QuorumCapacity::C64 => 244,
                QuorumCapacity::C128 => 253,
            };
            let rlp = rlp_tx_bytes(STARK_FP4_CONTROLLER_CALLDATA_BYTES);
            let floor = BASE_TX_GAS
                + EIP7623_FLOOR_GAS_PER_NONZERO_BYTE * (STARK_FP4_CONTROLLER_CALLDATA_BYTES as u64);
            RecursionBudget {
                capacity,
                profile,
                l0: LayerBudget {
                    name: "L0 LeanSphincsAir (Fp4)",
                    rows: L0_ROWS,
                    blowup: l0_layer.blowup as usize,
                    queries: l0_layer.queries as usize,
                    grinding: l0_layer.grinding as u8,
                    constraints: l0_layer.constraints as usize,
                    ood_openings: l0_layer.ood_openings as usize,
                    public_inputs_len: PUBLIC_INPUTS_LEN,
                },
                l1a: LayerBudget {
                    name: "L1a lean-sphincs-recursion (Fp4)",
                    rows: L1A_ROWS,
                    blowup: l1a_layer.blowup as usize,
                    queries: l1a_layer.queries as usize,
                    grinding: l1a_layer.grinding as u8,
                    constraints: l1a_layer.constraints as usize,
                    ood_openings: l1a_layer.ood_openings as usize,
                    public_inputs_len: L1a::PUBLIC_INPUTS_LEN,
                },
                l1b: LayerBudget {
                    name: "L1b lean-sphincs-recursion (Fp4)",
                    rows: l1b_rows,
                    blowup: l1b_layer.blowup as usize,
                    queries: l1b_layer.queries as usize,
                    grinding: l1b_layer.grinding as u8,
                    constraints: l1b_layer.constraints as usize,
                    ood_openings: l1b_layer.ood_openings as usize,
                    public_inputs_len: 56 * m,
                },
                l2: LayerBudget {
                    name: "L2 QuorumWrapAir (Fp4 K384)",
                    rows: l2_layer.rows as usize,
                    blowup: l2_layer.blowup as usize,
                    queries: l2_layer.queries as usize,
                    grinding: l2_layer.grinding as u8,
                    constraints: l2_layer.constraints as usize,
                    ood_openings: l2_layer.ood_openings as usize,
                    public_inputs_len: 12,
                },
                l2_slots_per_query: l2_used,
                l2_slot_limit: SLOTS_PER_QUERY,
                union_johnson_bits: union_bits,
                wire_proof_bytes: STARK_FP4_TIGHT_WIRE_BYTES,
                controller_calldata_bytes: STARK_FP4_CONTROLLER_CALLDATA_BYTES,
                signed_rlp_tx_bytes: rlp,
                fits_128kib_gossip: rlp <= GOSSIP_LIMIT_BYTES,
                verify_execution_gas: None,
                controller_execution_gas: None,
                worst_case_tx_gas: floor,
            }
        }
    }
}

/// On-chain transaction profile for `DirectLeanSphincsQuorumErc8569Verifier`
/// at signer count `k` (modeled uniformly across `k >= 1`, with exact measured
/// execution gas pinned for `k in {1, 2, 4, 9}`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectLeanSphincsTx {
    pub signers: usize,
    pub proof_bytes: usize,
    pub calldata_bytes: usize,
    pub rlp_tx_bytes: usize,
    pub execution_gas: u64,
    pub standard_tx_gas: u64,
    pub eip7623_floor_gas: u64,
    pub worst_case_tx_gas: u64,
    pub eip7623_floor_binds: bool,
    pub within_contract_cap: bool,
    pub fits_128kib_gossip: bool,
    pub fits_eip7825: bool,
}

/// Compute exact direct `DirectLeanSphincsQuorumErc8569Verifier` calldata and
/// worst-case Prague/Osaka EIP-7623 gas for `k` signers.
pub fn direct_leansphincs_tx(k: usize) -> DirectLeanSphincsTx {
    assert!(k >= 1, "signer count must be positive");
    let proof_bytes = DIRECT_PROOF_HEADER_BYTES + k * DIRECT_RECORD_BYTES;
    let calldata_bytes = DIRECT_ABI_OVERHEAD_BYTES + proof_bytes.next_multiple_of(32);
    let rlp = rlp_tx_bytes(calldata_bytes);
    let execution_gas = match k {
        1 => 103_361,
        2 => 204_431,
        4 => 407_383,
        9 => 920_029,
        _ => DIRECT_WRAPPER_FIXED_GAS + (k as u64) * DIRECT_WRAPPER_PER_SIGNER_GAS,
    };
    let standard_tx_gas = BASE_TX_GAS
        + COLD_VERIFIER_ACCESS_GAS
        + STANDARD_GAS_PER_NONZERO_BYTE * (calldata_bytes as u64)
        + execution_gas;
    let eip7623_floor_gas =
        BASE_TX_GAS + EIP7623_FLOOR_GAS_PER_NONZERO_BYTE * (calldata_bytes as u64);
    let worst_case_tx_gas = standard_tx_gas.max(eip7623_floor_gas);
    DirectLeanSphincsTx {
        signers: k,
        proof_bytes,
        calldata_bytes,
        rlp_tx_bytes: rlp,
        execution_gas,
        standard_tx_gas,
        eip7623_floor_gas,
        worst_case_tx_gas,
        eip7623_floor_binds: eip7623_floor_gas >= standard_tx_gas,
        within_contract_cap: k <= DIRECT_MAX_THRESHOLD,
        fits_128kib_gossip: rlp <= GOSSIP_LIMIT_BYTES,
        fits_eip7825: worst_case_tx_gas <= EIP7825_GAS_CAP,
    }
}

/// Strict break-even thresholds `t*` where STARK aggregation becomes strictly
/// cheaper than `DirectLeanSphincsQuorumErc8569Verifier` (unbounded `k`), plus
/// the direct contract's structural/protocol limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectBreakEven {
    /// First signer count `t*` where direct calldata exceeds STARK calldata.
    pub calldata_t_star: usize,
    /// First signer count `t*` where direct worst-case tx gas exceeds STARK tx gas.
    pub gas_t_star: usize,
    /// First signer count exceeding `DirectLeanSphincsQuorumErc8569Verifier::MAX_THRESHOLD` (`13`).
    pub direct_first_over_contract_cap: usize,
    /// First signer count exceeding the 128 KiB transaction gossip limit (`19`).
    pub direct_first_over_128kib: usize,
    /// First signer count exceeding the EIP-7825 gas cap (`60`).
    pub direct_first_over_eip7825: usize,
}

/// Compute exact break-even thresholds `t*` comparing a STARK quorum call
/// (`stark_calldata_bytes`, `stark_worst_case_tx_gas`) against direct
/// `DirectLeanSphincsQuorumErc8569Verifier`.
pub fn break_even_vs_direct(
    stark_calldata_bytes: usize,
    stark_worst_case_tx_gas: u64,
) -> DirectBreakEven {
    let mut calldata_t_star = 0;
    let mut gas_t_star = 0;
    let mut direct_first_over_128kib = 0;
    let mut direct_first_over_eip7825 = 0;

    for k in 1..=128 {
        let tx = direct_leansphincs_tx(k);
        if calldata_t_star == 0 && tx.calldata_bytes > stark_calldata_bytes {
            calldata_t_star = k;
        }
        if gas_t_star == 0 && tx.worst_case_tx_gas > stark_worst_case_tx_gas {
            gas_t_star = k;
        }
        if direct_first_over_128kib == 0 && !tx.fits_128kib_gossip {
            direct_first_over_128kib = k;
        }
        if direct_first_over_eip7825 == 0 && !tx.fits_eip7825 {
            direct_first_over_eip7825 = k;
        }
        if calldata_t_star != 0
            && gas_t_star != 0
            && direct_first_over_128kib != 0
            && direct_first_over_eip7825 != 0
        {
            break;
        }
    }

    DirectBreakEven {
        calldata_t_star,
        gas_t_star,
        direct_first_over_contract_cap: DIRECT_MAX_THRESHOLD + 1,
        direct_first_over_128kib,
        direct_first_over_eip7825,
    }
}

/// Projected impact of an `EIP-8563` (`KECCAKF1600` opcode) price `keccak_f_gas`
/// on `DirectLeanSphincsQuorumErc8569Verifier` at `k` signers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eip8563Projection {
    pub signers: usize,
    pub keccak_f_permutations: u64,
    pub keccak_f_gas_per_perm: u64,
    pub projected_execution_gas: u64,
    pub eip7623_floor_gas: u64,
    pub projected_worst_case_tx_gas: u64,
    pub prague_worst_case_tx_gas: u64,
    pub floor_still_binds: bool,
}

/// Project direct `leanSPHINCS-160` transaction gas under a hypothetical
/// `EIP-8563` `KECCAKF1600` opcode priced at `keccak_f_gas_per_perm` gas.
///
/// Each signature runs exactly `VERIFY_PERMUTATIONS = 920` Keccak-f[1600]
/// permutations, plus 8 Merkle Keccak hashes per signer in the direct wrapper.
/// The model replaces `DIRECT_KECCAK256_GAS_PER_SIGNER` and holds all other
/// execution gas at its Prague value. Above about 43 gas per permutation the
/// contract is better off keeping `KECCAK256`, so the projection stops there.
/// Because Prague/Osaka direct execution is already below 24 gas per calldata
/// byte, lowering execution gas via `EIP-8563` leaves the EIP-7623 worst-case
/// transaction gas unchanged.
pub fn eip8563_direct_projection(k: usize, keccak_f_gas_per_perm: u64) -> Eip8563Projection {
    let base = direct_leansphincs_tx(k);
    // 920 permutations per signature + 8 Merkle-tree Keccak calls per signer.
    let perms_per_signer = (VERIFY_PERMUTATIONS as u64) + 8;
    let total_perms = (k as u64) * perms_per_signer;
    let keccak256_gas = (k as u64) * DIRECT_KECCAK256_GAS_PER_SIGNER;
    let hashing_gas = total_perms
        .saturating_mul(keccak_f_gas_per_perm)
        .min(keccak256_gas);
    let projected_execution_gas = base.execution_gas - keccak256_gas + hashing_gas;
    let standard = BASE_TX_GAS
        + COLD_VERIFIER_ACCESS_GAS
        + STANDARD_GAS_PER_NONZERO_BYTE * (base.calldata_bytes as u64)
        + projected_execution_gas;
    let projected_worst_case_tx_gas = standard.max(base.eip7623_floor_gas);
    Eip8563Projection {
        signers: k,
        keccak_f_permutations: total_perms,
        keccak_f_gas_per_perm,
        projected_execution_gas,
        eip7623_floor_gas: base.eip7623_floor_gas,
        projected_worst_case_tx_gas,
        prague_worst_case_tx_gas: base.worst_case_tx_gas,
        floor_still_binds: base.eip7623_floor_gas >= standard,
    }
}

/// Project the `Fp3` STARK `execute` transaction gas when a hypothetical
/// `KECCAKF1600` opcode replaces `KECCAK256` in L2 multiproof authentication.
pub fn eip8563_stark_fp3_tx_gas(keccak_f_gas_per_perm: u64) -> u64 {
    let hashing_gas = STARK_FP3_MERKLE_PERMUTATIONS
        .saturating_mul(keccak_f_gas_per_perm)
        .min(STARK_FP3_MERKLE_KECCAK256_GAS);
    let execution_gas = STARK_FP3_EXECUTE_EXEC_GAS - STARK_FP3_MERKLE_KECCAK256_GAS + hashing_gas;
    let calldata = STARK_FP3_EXECUTE_CALLDATA_BYTES as u64;
    let standard = BASE_TX_GAS + STANDARD_GAS_PER_NONZERO_BYTE * calldata + execution_gas;
    let floor = BASE_TX_GAS + EIP7623_FLOOR_GAS_PER_NONZERO_BYTE * calldata;
    standard.max(floor)
}
