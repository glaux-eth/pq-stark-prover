// SPDX-License-Identifier: MIT
//! **EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK**
//!
//! Pure-Rust, zero-dependency verifier and instrumented benchmark for `Calendar-SHRINCS`:
//! - **Fast path (`0x01`)**: `2,261 B` outer signature (`0x01 || 2,260 B` inner 2-layer XMSS
//!   WOTS+C + 16-level calendar Merkle proof), yielding `3,268 B` EntryPoint v0.7 single-op
//!   ERC-20 `handleOps` calldata.
//! - **Stateless fallback path (`0x02`)**: `6,834 B` outer signature (`0x02 || 6,833 B` inner
//!   `leanSPHINCS-160` proof bound to the same `R_master` commitment), yielding `7,844 B`
//!   EntryPoint v0.7 single-op ERC-20 `handleOps` calldata.
//!
//! # Honest Caveats (Read Before Evaluating)
//! - **Experimental & unaudited research prototype**: not a NIST standard (neither FIPS 205
//!   nor FIPS 204/206) and not audited for production or real funds.
//! - **Stateful fast path**: the `0x01` fast path consumes one-time WOTS+C leaves indexed by
//!   `(epoch, replica, leaf)`. Reusing a leaf under the same `(epoch, replica)` breaks
//!   existential unforgeability. Production use requires durable **write-before-sign** storage,
//!   exclusive per-replica ownership, monotonic time, and crash/restore epoch quarantine.
//! - **Benchmark-only fixture signer**: [`SparseCalendar`] is an in-memory deterministic fixture
//!   generator with NO persistent state fencing; it exists solely for verification tests and
//!   benchmarking and must never be used to hold or sign real keys.

#![forbid(unsafe_code)]

pub mod fallback;
pub mod keccak;
pub mod stark_cost;
pub mod tree;

use fallback::{FALLBACK_PK_LEN, FallbackSigner, verify_proof, verify_proof_counted};
use keccak::{HashCounter, keccak256, shake256};
use stark_cost::{FALLBACK_SEMANTIC_ROWS, FAST_SEMANTIC_ROWS, VerifyMode, VerifyOps};
use tree::{Levels, Node, Tree, WOTS_PROOF_LEN, climb, hash20, hash20_counted, merkle, path, root};

/// Outer envelope selector byte for the stateful fast path (`2,261 B` total).
pub const OUTER_MODE_FAST: u8 = 0x01;

/// Outer envelope selector byte for the stateless `leanSPHINCS-160` fallback path (`6,834 B` total).
pub const OUTER_MODE_FALLBACK: u8 = 0x02;

/// Inner tag byte at offset 0 of a 2,260-byte fast-path payload.
pub const INNER_TAG_FAST: u8 = 0x00;

/// Inner tag byte at offset 0 of a 6,833-byte fallback-path payload.
pub const INNER_TAG_FALLBACK: u8 = 0x01;

/// Public key length: `20 B calendar_p || 20 B R_master`.
pub const PUBLIC_KEY_LEN: usize = 40;

/// Inner fast-path signature length (excluding outer `0x01` mode byte).
pub const FAST_INNER_SIG_LEN: usize = 2_260;

/// Outer fast-path signature length (`0x01 || 2,260 B`).
pub const FAST_ENVELOPE_SIG_LEN: usize = 1 + FAST_INNER_SIG_LEN;

/// Inner fallback-path signature length (excluding outer `0x02` mode byte).
pub const FALLBACK_INNER_SIG_LEN: usize = 6_833;

/// Outer fallback-path signature length (`0x02 || 6,833 B`).
pub const FALLBACK_ENVELOPE_SIG_LEN: usize = 1 + FALLBACK_INNER_SIG_LEN;

/// Number of 6-hour epochs in the calendar (`2^13 = 8,192`, ~5.6 years).
pub const MAX_EPOCHS: u16 = 8_192;

/// Maximum independent signer replicas per epoch (`2^3 = 8`).
pub const MAX_REPLICAS: u8 = 8;

/// Maximum stateful WOTS+C leaves per `(epoch, replica)` (`2^15 = 32,768`).
pub const LEAVES_PER_EPOCH: u16 = 32_768;

/// Six-hour calendar epoch duration in seconds (`21,600 s`).
pub const EPOCH_SECONDS: u64 = 21_600;

/// Ten-minute clock-skew boundary guard in seconds (`600 s`).
pub const GRACE_SECONDS: u64 = 600;

const CAL_TREE_FLAG: u64 = 1 << 63;
const CALENDAR_SLOTS: usize = 65_536;

/// Precomputed domain-separated nonzero sentinel (`keccak256("CALSHRINCS:DISABLED:CALENDAR:v1")[..20]`)
/// used when the stateful calendar mode is permanently closed (intended to match the constant
/// `DISABLED_CALENDAR_ROOT` in the companion `CalendarShrincsVerifier.sol`, outside this repository).
pub const DISABLED_CALENDAR_ROOT: Node = [
    0x84, 0x12, 0xe0, 0x6e, 0x51, 0x98, 0x05, 0x58, 0x4a, 0x16, 0xf2, 0x2a, 0x97, 0x46, 0xcc, 0xcf,
    0xa2, 0x7e, 0x5f, 0xf4,
];

/// Compute `keccak256("CALSHRINCS:DISABLED:CALENDAR:v1")[..20]`.
pub fn disabled_calendar_root() -> Node {
    hash20(b"CALSHRINCS:DISABLED:CALENDAR:v1")
}

/// Compute `master_commitment = keccak256("CALSHRINCS:MASTER:v1" || cal_root || fallback_pk_hash)[..20]`.
pub fn master_commitment(cal_root: &Node, fallback_pk_hash: &Node) -> Node {
    let mut input = [0u8; 60];
    input[..20].copy_from_slice(b"CALSHRINCS:MASTER:v1");
    input[20..40].copy_from_slice(cal_root);
    input[40..60].copy_from_slice(fallback_pk_hash);
    hash20(&input)
}

fn master_commitment_counted(
    cal_root: &Node,
    fallback_pk_hash: &Node,
    counter: &mut HashCounter,
) -> Node {
    let mut input = [0u8; 60];
    input[..20].copy_from_slice(b"CALSHRINCS:MASTER:v1");
    input[20..40].copy_from_slice(cal_root);
    input[40..60].copy_from_slice(fallback_pk_hash);
    hash20_counted(&input, counter)
}

fn calendar_tree(p: &Node) -> Tree<'_> {
    Tree {
        p,
        layer: 2,
        tree: CAL_TREE_FLAG,
    }
}

fn xmss_tree(p: &Node, idx: u16, layer: u8, subtree: u16) -> Tree<'_> {
    Tree {
        p,
        layer,
        tree: CAL_TREE_FLAG | (u64::from(idx) << 32) | u64::from(subtree),
    }
}

/// Verified stateful coordinates recovered from an accepted fast-path signature (`0x01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedFast {
    pub epoch: u16,
    pub replica: u8,
    pub leaf: u16,
}

/// Outcome of verifying a Calendar-SHRINCS outer envelope (`0x01` fast or `0x02` fallback).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifiedEnvelope {
    Fast(VerifiedFast),
    Fallback,
}

/// Explicit rejection reasons for Calendar-SHRINCS envelope verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    ZeroPublicKey,
    EmptySignature,
    UnknownOuterMode(u8),
    InvalidLength { expected: usize, actual: usize },
    InvalidInnerTag { expected: u8, actual: u8 },
    NonZeroPadding,
    EpochOutOfRange(u16),
    ReplicaOutOfRange(u8),
    LeafOutOfRange(u16),
    BottomWotsFailed,
    TopWotsFailed,
    ZeroCalendarRoot,
    DisabledCalendarRoot,
    MasterCommitmentMismatch,
    FallbackProofFailed,
}

fn split_pk(pk: &[u8; PUBLIC_KEY_LEN]) -> Result<(Node, Node), VerifyError> {
    let p: Node = pk[..20].try_into().unwrap();
    let r_master: Node = pk[20..40].try_into().unwrap();
    if p == [0u8; 20] || r_master == [0u8; 20] {
        return Err(VerifyError::ZeroPublicKey);
    }
    Ok((p, r_master))
}

/// Verify an inner 2,260-byte Calendar-SHRINCS fast signature (uninstrumented hot path).
pub fn verify_fast_inner(
    p: &Node,
    r_master: &Node,
    digest: &[u8; 32],
    sig: &[u8],
) -> Result<VerifiedFast, VerifyError> {
    if *p == [0u8; 20] || *r_master == [0u8; 20] {
        return Err(VerifyError::ZeroPublicKey);
    }
    if sig.len() != FAST_INNER_SIG_LEN {
        return Err(VerifyError::InvalidLength {
            expected: FAST_INNER_SIG_LEN,
            actual: sig.len(),
        });
    }
    if sig[0] != INNER_TAG_FAST {
        return Err(VerifyError::InvalidInnerTag {
            expected: INNER_TAG_FAST,
            actual: sig[0],
        });
    }
    if sig[6..12] != [0u8; 6] {
        return Err(VerifyError::NonZeroPadding);
    }
    let epoch = u16::from_be_bytes([sig[1], sig[2]]);
    let replica = sig[3];
    let leaf = u16::from_be_bytes([sig[4], sig[5]]);
    if epoch >= MAX_EPOCHS {
        return Err(VerifyError::EpochOutOfRange(epoch));
    }
    if replica >= MAX_REPLICAS {
        return Err(VerifyError::ReplicaOutOfRange(replica));
    }
    if leaf >= LEAVES_PER_EPOCH {
        return Err(VerifyError::LeafOutOfRange(leaf));
    }

    let idx = (epoch << 3) | u16::from(replica);
    let top = leaf >> 10;
    let bottom = leaf & 1023;

    let lower = xmss_tree(p, idx, 0, top);
    let bottom_leaf = lower
        .verify_wots(u32::from(bottom), digest, &sig[12..12 + WOTS_PROOF_LEN])
        .ok_or(VerifyError::BottomWotsFailed)?;
    let bottom_root = climb(
        bottom_leaf,
        usize::from(bottom),
        &sig[816..1016],
        |z, i, l, r| lower.parent(z, i, l, r),
    );

    let upper = xmss_tree(p, idx, 1, 0);
    let top_leaf = upper
        .verify_wots(
            u32::from(top),
            &bottom_root,
            &sig[1016..1016 + WOTS_PROOF_LEN],
        )
        .ok_or(VerifyError::TopWotsFailed)?;
    let top_root_node = climb(
        top_leaf,
        usize::from(top),
        &sig[1820..1920],
        |z, i, l, r| upper.parent(z, i, l, r),
    );

    let cal = calendar_tree(p);
    let cal_root = climb(
        top_root_node,
        usize::from(idx),
        &sig[1920..2240],
        |z, i, l, r| cal.parent(z, i, l, r),
    );
    if cal_root == [0u8; 20] {
        return Err(VerifyError::ZeroCalendarRoot);
    }
    if cal_root == DISABLED_CALENDAR_ROOT {
        return Err(VerifyError::DisabledCalendarRoot);
    }

    let fallback_hash: Node = sig[2240..2260].try_into().unwrap();
    if master_commitment(&cal_root, &fallback_hash) != *r_master {
        return Err(VerifyError::MasterCommitmentMismatch);
    }

    Ok(VerifiedFast {
        epoch,
        replica,
        leaf,
    })
}

/// Verify an inner 2,260-byte Calendar-SHRINCS fast signature with exact hash instrumentation.
pub fn verify_fast_inner_counted(
    p: &Node,
    r_master: &Node,
    digest: &[u8; 32],
    sig: &[u8],
) -> Result<(VerifiedFast, VerifyOps), VerifyError> {
    if *p == [0u8; 20] || *r_master == [0u8; 20] {
        return Err(VerifyError::ZeroPublicKey);
    }
    if sig.len() != FAST_INNER_SIG_LEN {
        return Err(VerifyError::InvalidLength {
            expected: FAST_INNER_SIG_LEN,
            actual: sig.len(),
        });
    }
    if sig[0] != INNER_TAG_FAST {
        return Err(VerifyError::InvalidInnerTag {
            expected: INNER_TAG_FAST,
            actual: sig[0],
        });
    }
    if sig[6..12] != [0u8; 6] {
        return Err(VerifyError::NonZeroPadding);
    }
    let epoch = u16::from_be_bytes([sig[1], sig[2]]);
    let replica = sig[3];
    let leaf = u16::from_be_bytes([sig[4], sig[5]]);
    if epoch >= MAX_EPOCHS {
        return Err(VerifyError::EpochOutOfRange(epoch));
    }
    if replica >= MAX_REPLICAS {
        return Err(VerifyError::ReplicaOutOfRange(replica));
    }
    if leaf >= LEAVES_PER_EPOCH {
        return Err(VerifyError::LeafOutOfRange(leaf));
    }

    let mut counter = HashCounter::default();
    let idx = (epoch << 3) | u16::from(replica);
    let top = leaf >> 10;
    let bottom = leaf & 1023;

    let lower = xmss_tree(p, idx, 0, top);
    let b0 = counter.total_perms();
    let bottom_leaf = lower
        .verify_wots_counted(
            u32::from(bottom),
            digest,
            &sig[12..12 + WOTS_PROOF_LEN],
            &mut counter,
        )
        .ok_or(VerifyError::BottomWotsFailed)?;
    let bottom_wots_perms = counter.total_perms() - b0;

    let b1 = counter.total_perms();
    let bottom_root = climb(
        bottom_leaf,
        usize::from(bottom),
        &sig[816..1016],
        |z, i, l, r| lower.parent_counted(z, i, l, r, &mut counter),
    );
    let bottom_merkle_perms = counter.total_perms() - b1;

    let upper = xmss_tree(p, idx, 1, 0);
    let b2 = counter.total_perms();
    let top_leaf = upper
        .verify_wots_counted(
            u32::from(top),
            &bottom_root,
            &sig[1016..1016 + WOTS_PROOF_LEN],
            &mut counter,
        )
        .ok_or(VerifyError::TopWotsFailed)?;
    let top_wots_perms = counter.total_perms() - b2;

    let b3 = counter.total_perms();
    let top_root_node = climb(
        top_leaf,
        usize::from(top),
        &sig[1820..1920],
        |z, i, l, r| upper.parent_counted(z, i, l, r, &mut counter),
    );
    let top_merkle_perms = counter.total_perms() - b3;

    let cal = calendar_tree(p);
    let b4 = counter.total_perms();
    let cal_root = climb(
        top_root_node,
        usize::from(idx),
        &sig[1920..2240],
        |z, i, l, r| cal.parent_counted(z, i, l, r, &mut counter),
    );
    let calendar_merkle_perms = counter.total_perms() - b4;

    if cal_root == [0u8; 20] {
        return Err(VerifyError::ZeroCalendarRoot);
    }
    if cal_root == DISABLED_CALENDAR_ROOT {
        return Err(VerifyError::DisabledCalendarRoot);
    }

    let fallback_hash: Node = sig[2240..2260].try_into().unwrap();
    let b5 = counter.total_perms();
    let master = master_commitment_counted(&cal_root, &fallback_hash, &mut counter);
    let commitment_perms = counter.total_perms() - b5;
    if master != *r_master {
        return Err(VerifyError::MasterCommitmentMismatch);
    }

    let ops = VerifyOps {
        mode: VerifyMode::FastPath,
        counter,
        bottom_wots_perms,
        bottom_merkle_perms,
        top_wots_perms,
        top_merkle_perms,
        calendar_merkle_perms,
        commitment_perms,
        fallback_h_msg_perms: 0,
        fallback_fors_tree_perms: 0,
        fallback_fors_roots_perms: 0,
        fallback_hypertree_wots_perms: 0,
        fallback_hypertree_merkle_perms: 0,
        semantic_rows: FAST_SEMANTIC_ROWS,
    };
    Ok((
        VerifiedFast {
            epoch,
            replica,
            leaf,
        },
        ops,
    ))
}

/// Verify an inner 6,833-byte Calendar-SHRINCS fallback signature (uninstrumented hot path).
pub fn verify_fallback_inner(
    r_master: &Node,
    digest: &[u8; 32],
    sig: &[u8],
) -> Result<(), VerifyError> {
    if *r_master == [0u8; 20] {
        return Err(VerifyError::ZeroPublicKey);
    }
    if sig.len() != FALLBACK_INNER_SIG_LEN {
        return Err(VerifyError::InvalidLength {
            expected: FALLBACK_INNER_SIG_LEN,
            actual: sig.len(),
        });
    }
    if sig[0] != INNER_TAG_FALLBACK {
        return Err(VerifyError::InvalidInnerTag {
            expected: INNER_TAG_FALLBACK,
            actual: sig[0],
        });
    }
    let fallback_pk = &sig[1..1 + FALLBACK_PK_LEN];
    let cal_root: Node = sig[41..61].try_into().unwrap();
    if cal_root == [0u8; 20] {
        return Err(VerifyError::ZeroCalendarRoot);
    }
    if master_commitment(&cal_root, &hash20(fallback_pk)) != *r_master {
        return Err(VerifyError::MasterCommitmentMismatch);
    }
    if !verify_proof(fallback_pk, digest, &sig[61..]) {
        return Err(VerifyError::FallbackProofFailed);
    }
    Ok(())
}

/// Verify an inner 6,833-byte Calendar-SHRINCS fallback signature with exact hash instrumentation.
pub fn verify_fallback_inner_counted(
    r_master: &Node,
    digest: &[u8; 32],
    sig: &[u8],
) -> Result<VerifyOps, VerifyError> {
    if *r_master == [0u8; 20] {
        return Err(VerifyError::ZeroPublicKey);
    }
    if sig.len() != FALLBACK_INNER_SIG_LEN {
        return Err(VerifyError::InvalidLength {
            expected: FALLBACK_INNER_SIG_LEN,
            actual: sig.len(),
        });
    }
    if sig[0] != INNER_TAG_FALLBACK {
        return Err(VerifyError::InvalidInnerTag {
            expected: INNER_TAG_FALLBACK,
            actual: sig[0],
        });
    }
    let fallback_pk = &sig[1..1 + FALLBACK_PK_LEN];
    let cal_root: Node = sig[41..61].try_into().unwrap();
    if cal_root == [0u8; 20] {
        return Err(VerifyError::ZeroCalendarRoot);
    }

    let mut counter = HashCounter::default();
    let pk_hash = hash20_counted(fallback_pk, &mut counter);
    let master = master_commitment_counted(&cal_root, &pk_hash, &mut counter);
    let commitment_perms = counter.total_perms();
    if master != *r_master {
        return Err(VerifyError::MasterCommitmentMismatch);
    }

    let proof_counts = verify_proof_counted(fallback_pk, digest, &sig[61..])
        .ok_or(VerifyError::FallbackProofFailed)?;
    counter.add_assign(proof_counts.counter);

    Ok(VerifyOps {
        mode: VerifyMode::FallbackPath,
        counter,
        bottom_wots_perms: 0,
        bottom_merkle_perms: 0,
        top_wots_perms: 0,
        top_merkle_perms: 0,
        calendar_merkle_perms: 0,
        commitment_perms,
        fallback_h_msg_perms: proof_counts.h_msg_perms,
        fallback_fors_tree_perms: proof_counts.fors_leaf_and_merkle_perms,
        fallback_fors_roots_perms: proof_counts.fors_roots_perms,
        fallback_hypertree_wots_perms: proof_counts.hypertree_wots_perms,
        fallback_hypertree_merkle_perms: proof_counts.hypertree_merkle_perms,
        semantic_rows: FALLBACK_SEMANTIC_ROWS,
    })
}

/// Verify an outer Calendar-SHRINCS envelope (`0x01` `2,261 B` fast or `0x02` `6,834 B` fallback)
/// using the envelope framing of the companion `CapabilityFragmentCalendarAccount.sol::authenticate`,
/// which is outside this repository (uninstrumented hot path).
pub fn verify_envelope(
    pk: &[u8; PUBLIC_KEY_LEN],
    digest: &[u8; 32],
    sig: &[u8],
) -> Result<VerifiedEnvelope, VerifyError> {
    let (p, r_master) = split_pk(pk)?;
    let (&mode, inner) = sig.split_first().ok_or(VerifyError::EmptySignature)?;
    match mode {
        OUTER_MODE_FAST => {
            if sig.len() != FAST_ENVELOPE_SIG_LEN {
                return Err(VerifyError::InvalidLength {
                    expected: FAST_ENVELOPE_SIG_LEN,
                    actual: sig.len(),
                });
            }
            verify_fast_inner(&p, &r_master, digest, inner).map(VerifiedEnvelope::Fast)
        }
        OUTER_MODE_FALLBACK => {
            if sig.len() != FALLBACK_ENVELOPE_SIG_LEN {
                return Err(VerifyError::InvalidLength {
                    expected: FALLBACK_ENVELOPE_SIG_LEN,
                    actual: sig.len(),
                });
            }
            verify_fallback_inner(&r_master, digest, inner).map(|()| VerifiedEnvelope::Fallback)
        }
        other => Err(VerifyError::UnknownOuterMode(other)),
    }
}

/// Verify an outer Calendar-SHRINCS envelope with exact Keccak-f[1600] instrumentation.
pub fn verify_envelope_counted(
    pk: &[u8; PUBLIC_KEY_LEN],
    digest: &[u8; 32],
    sig: &[u8],
) -> Result<(VerifiedEnvelope, VerifyOps), VerifyError> {
    let (p, r_master) = split_pk(pk)?;
    let (&mode, inner) = sig.split_first().ok_or(VerifyError::EmptySignature)?;
    match mode {
        OUTER_MODE_FAST => {
            if sig.len() != FAST_ENVELOPE_SIG_LEN {
                return Err(VerifyError::InvalidLength {
                    expected: FAST_ENVELOPE_SIG_LEN,
                    actual: sig.len(),
                });
            }
            verify_fast_inner_counted(&p, &r_master, digest, inner)
                .map(|(fast, ops)| (VerifiedEnvelope::Fast(fast), ops))
        }
        OUTER_MODE_FALLBACK => {
            if sig.len() != FALLBACK_ENVELOPE_SIG_LEN {
                return Err(VerifyError::InvalidLength {
                    expected: FALLBACK_ENVELOPE_SIG_LEN,
                    actual: sig.len(),
                });
            }
            verify_fallback_inner_counted(&r_master, digest, inner)
                .map(|ops| (VerifiedEnvelope::Fallback, ops))
        }
        other => Err(VerifyError::UnknownOuterMode(other)),
    }
}

fn shape_commitment(mode_tag: &[u8], active: &[bool]) -> [u8; 32] {
    assert_eq!(active.len(), CALENDAR_SLOTS);
    let mut packed = [0u8; CALENDAR_SLOTS / 8];
    for (i, &is_active) in active.iter().enumerate() {
        if is_active {
            packed[i / 8] |= 1 << (i % 8);
        }
    }
    let mut input = Vec::with_capacity(20 + mode_tag.len() + 16 + packed.len());
    input.extend_from_slice(b"CALSHRINCS:SHAPE:v1");
    input.extend_from_slice(mode_tag);
    input.extend_from_slice(&EPOCH_SECONDS.to_be_bytes());
    input.extend_from_slice(&GRACE_SECONDS.to_be_bytes());
    input.extend_from_slice(&packed);
    keccak256(&input)
}

/// **EXPERIMENTAL / BENCHMARK FIXTURE ONLY** — deterministic sparse Calendar-SHRINCS key
/// generator for tests and microbenchmarks. Holds no persistent state and provides no
/// write-before-sign leaf protection. Never use with real funds or production keys.
pub struct SparseCalendar {
    p: Node,
    seed: [u8; 32],
    fallback: FallbackSigner,
    cal_root: Node,
    levels: Levels,
    active: Vec<bool>,
}

impl SparseCalendar {
    /// Derive a sparse fixture calendar with only `slots` `(epoch, replica)` activated.
    pub fn sparse(master_seed: [u8; 32], slots: &[(u16, u8)]) -> Self {
        let mut active = vec![false; CALENDAR_SLOTS];
        for &(epoch, replica) in slots {
            assert!(epoch < MAX_EPOCHS && replica < MAX_REPLICAS);
            active[usize::from(epoch) * 8 + usize::from(replica)] = true;
        }
        let shape = shape_commitment(b"CALENDAR", &active);
        let mut derive_in = [0u8; 18 + 32 + 32];
        derive_in[..18].copy_from_slice(b"CALSHRINCS:KEYS:v2");
        derive_in[18..50].copy_from_slice(&shape);
        derive_in[50..82].copy_from_slice(&master_seed);
        let mut keys = [0u8; 84];
        shake256(&derive_in, &mut keys);
        let p: Node = keys[..20].try_into().unwrap();
        let seed: [u8; 32] = keys[20..52].try_into().unwrap();
        let fallback = FallbackSigner::new(keys[52..].try_into().unwrap());
        assert_ne!(p, [0u8; 20]);

        let cal = calendar_tree(&p);
        let leaves = (0..CALENDAR_SLOTS)
            .map(|i| {
                if active[i] {
                    root(&xmss_tree(&p, i as u16, 1, 0).levels(&seed, 5))
                } else {
                    hash20(&cal.prefix(10, i as u32, 0, 0))
                }
            })
            .collect();
        let levels = merkle(leaves, |z, i, l, r| cal.parent(z, i, l, r));
        let cal_root = root(&levels);
        assert_ne!(cal_root, [0u8; 20]);
        assert_ne!(cal_root, DISABLED_CALENDAR_ROOT);
        Self {
            p,
            seed,
            fallback,
            cal_root,
            levels,
            active,
        }
    }

    /// Derive a fallback-only fixture calendar whose stateful root is permanently closed
    /// at [`DISABLED_CALENDAR_ROOT`].
    pub fn fallback_only(master_seed: [u8; 32]) -> Self {
        let active = vec![false; CALENDAR_SLOTS];
        let shape = shape_commitment(b"FALLBACK_ONLY", &active);
        let mut derive_in = [0u8; 18 + 32 + 32];
        derive_in[..18].copy_from_slice(b"CALSHRINCS:KEYS:v2");
        derive_in[18..50].copy_from_slice(&shape);
        derive_in[50..82].copy_from_slice(&master_seed);
        let mut keys = [0u8; 84];
        shake256(&derive_in, &mut keys);
        let p: Node = keys[..20].try_into().unwrap();
        let seed: [u8; 32] = keys[20..52].try_into().unwrap();
        let fallback = FallbackSigner::new(keys[52..].try_into().unwrap());
        assert_ne!(p, [0u8; 20]);
        Self {
            p,
            seed,
            fallback,
            cal_root: DISABLED_CALENDAR_ROOT,
            levels: Vec::new(),
            active,
        }
    }

    /// Encoded 40-byte Calendar-SHRINCS public key (`calendar_p || R_master`).
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk[..20].copy_from_slice(&self.p);
        pk[20..].copy_from_slice(&self.master_root());
        pk
    }

    /// 20-byte master commitment binding `cal_root` and `hash20(fallback_pk)`.
    pub fn master_root(&self) -> Node {
        master_commitment(&self.cal_root, &hash20(&self.fallback.pk()))
    }

    /// 20-byte calendar public seed `p`.
    pub fn p(&self) -> Node {
        self.p
    }

    /// 20-byte calendar root.
    pub fn calendar_root(&self) -> Node {
        self.cal_root
    }

    /// 40-byte `leanSPHINCS-160` fallback public key.
    pub fn fallback_pk(&self) -> [u8; FALLBACK_PK_LEN] {
        self.fallback.pk()
    }

    /// Produce a valid 2,261-byte outer fast-path envelope (`0x01 || 2,260 B`) for fixture testing.
    pub fn sign_fast_envelope(
        &self,
        epoch: u16,
        replica: u8,
        leaf: u16,
        digest: &[u8; 32],
    ) -> Result<[u8; FAST_ENVELOPE_SIG_LEN], &'static str> {
        if epoch >= MAX_EPOCHS || replica >= MAX_REPLICAS || leaf >= LEAVES_PER_EPOCH {
            return Err("invalid slot");
        }
        let idx = (epoch << 3) | u16::from(replica);
        if !self.active[usize::from(idx)] || self.levels.is_empty() {
            return Err("inactive slot");
        }
        let top = leaf >> 10;
        let bottom = leaf & 1023;
        let mut sig = Vec::with_capacity(FAST_ENVELOPE_SIG_LEN);
        sig.push(OUTER_MODE_FAST);
        sig.push(INNER_TAG_FAST);
        sig.extend_from_slice(&epoch.to_be_bytes());
        sig.push(replica);
        sig.extend_from_slice(&leaf.to_be_bytes());
        sig.extend_from_slice(&[0u8; 6]);

        let lower = xmss_tree(&self.p, idx, 0, top);
        let lower_levels = lower.levels(&self.seed, 10);
        lower.sign_wots(&self.seed, u32::from(bottom), digest, &mut sig)?;
        path(&lower_levels, usize::from(bottom), &mut sig);

        let upper = xmss_tree(&self.p, idx, 1, 0);
        upper.sign_wots(&self.seed, u32::from(top), &root(&lower_levels), &mut sig)?;
        path(&upper.levels(&self.seed, 5), usize::from(top), &mut sig);
        path(&self.levels, usize::from(idx), &mut sig);
        sig.extend_from_slice(&hash20(&self.fallback.pk()));

        sig.try_into()
            .map_err(|_| "unexpected fast envelope length")
    }

    /// Produce a 2,261-byte fast-path envelope with an explicit bottom WOTS+C counter so tests
    /// can exercise genuine-chain wrong-sum (`sum != 375`) rejection.
    pub fn sign_fast_envelope_with_bottom_counter(
        &self,
        epoch: u16,
        replica: u8,
        leaf: u16,
        digest: &[u8; 32],
        bottom_counter: u32,
    ) -> Result<([u8; FAST_ENVELOPE_SIG_LEN], u16), &'static str> {
        if epoch >= MAX_EPOCHS || replica >= MAX_REPLICAS || leaf >= LEAVES_PER_EPOCH {
            return Err("invalid slot");
        }
        let idx = (epoch << 3) | u16::from(replica);
        if !self.active[usize::from(idx)] || self.levels.is_empty() {
            return Err("inactive slot");
        }
        let top = leaf >> 10;
        let bottom = leaf & 1023;
        let mut sig = Vec::with_capacity(FAST_ENVELOPE_SIG_LEN);
        sig.push(OUTER_MODE_FAST);
        sig.push(INNER_TAG_FAST);
        sig.extend_from_slice(&epoch.to_be_bytes());
        sig.push(replica);
        sig.extend_from_slice(&leaf.to_be_bytes());
        sig.extend_from_slice(&[0u8; 6]);

        let lower = xmss_tree(&self.p, idx, 0, top);
        let lower_levels = lower.levels(&self.seed, 10);
        let sum = lower.wots_digit_sum(u32::from(bottom), digest, bottom_counter);
        lower.sign_wots_with_counter(
            &self.seed,
            u32::from(bottom),
            digest,
            bottom_counter,
            &mut sig,
        );
        path(&lower_levels, usize::from(bottom), &mut sig);

        let upper = xmss_tree(&self.p, idx, 1, 0);
        upper.sign_wots(&self.seed, u32::from(top), &root(&lower_levels), &mut sig)?;
        path(&upper.levels(&self.seed, 5), usize::from(top), &mut sig);
        path(&self.levels, usize::from(idx), &mut sig);
        sig.extend_from_slice(&hash20(&self.fallback.pk()));

        let arr: [u8; FAST_ENVELOPE_SIG_LEN] = sig
            .try_into()
            .map_err(|_| "unexpected fast envelope length")?;
        Ok((arr, sum))
    }

    /// Find the first bottom WOTS+C counter satisfying `predicate(digit_sum)` (for tests).
    pub fn find_bottom_counter(
        &self,
        epoch: u16,
        replica: u8,
        leaf: u16,
        digest: &[u8; 32],
        start: u32,
        predicate: impl Fn(u16) -> bool,
    ) -> Option<(u32, u16)> {
        let idx = (epoch << 3) | u16::from(replica);
        let lower = xmss_tree(&self.p, idx, 0, leaf >> 10);
        let bottom = u32::from(leaf & 1023);
        for c in start..=u32::MAX {
            let sum = lower.wots_digit_sum(bottom, digest, c);
            if predicate(sum) {
                return Some((c, sum));
            }
        }
        None
    }

    /// Produce a valid 6,834-byte outer fallback envelope (`0x02 || 6,833 B`) for fixture testing.
    pub fn sign_fallback_envelope(&self, digest: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        let mut sig = Vec::with_capacity(FALLBACK_ENVELOPE_SIG_LEN);
        sig.push(OUTER_MODE_FALLBACK);
        sig.push(INNER_TAG_FALLBACK);
        sig.extend_from_slice(&self.fallback.pk());
        sig.extend_from_slice(&self.cal_root);
        self.fallback.sign(digest, &mut sig)?;
        if sig.len() != FALLBACK_ENVELOPE_SIG_LEN {
            return Err("unexpected fallback envelope length");
        }
        Ok(sig)
    }
}
