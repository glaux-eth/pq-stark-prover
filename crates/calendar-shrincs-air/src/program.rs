// SPDX-License-Identifier: MIT
//! Fixed program columns. They are instance independent and committed once per path.
//!
//! Every hash slot spans 25 rows: 24 round rows followed by one output row. The row before
//! a slot carries the selectors that describe how the slot absorbs its block. That row is
//! the output row of the previous slot, or the last trace row for slot zero.
use crate::{CHAIN_SLOTS, FORS_TREES, SLOT_ROWS, keccak};
use calendar_shrincs_bench::{OUTER_MODE_FALLBACK, OUTER_MODE_FAST};
use pq_field::Fp;
use stark_core::Columns;

/// Message lengths of final rate blocks. Byte `len` holds `0x01` and byte 135 holds `0x80`.
pub(crate) const LENS: [usize; 9] = [26, 40, 60, 62, 66, 78, 82, 110, 120];

/// Keccak round row and its round constant bits.
pub(crate) const ROUND: usize = 0;
pub(crate) const RC: usize = ROUND + 1;
/// Step, chain index and activity registers keep their value.
pub(crate) const HOLD: usize = RC + 7;
/// The digit queue and the node queue keep their value.
pub(crate) const KEEPD: usize = HOLD + 1;
pub(crate) const KEEPT: usize = KEEPD + 1;
/// The next row starts a new sponge, or absorbs a further block into the current one.
pub(crate) const FRESH: usize = KEEPT + 1;
pub(crate) const CONT: usize = FRESH + 1;
/// One-hot final block length.
pub(crate) const LEN: usize = CONT + 1;
/// The block starts with the 20-byte public seed register.
pub(crate) const PSEL: usize = LEN + LENS.len();
/// The block carries the 22-byte compressed address after the seed.
pub(crate) const HASP: usize = PSEL + 1;
pub(crate) const LAYERV: usize = HASP + 1;
pub(crate) const TYPV: usize = LAYERV + 1;
/// Constant and slot-index selector of the high tree word.
pub(crate) const THC: usize = TYPV + 1;
pub(crate) const THI: usize = THC + 1;
/// Coefficients of the five index windows in the low tree word and in the leaf word.
pub(crate) const TC: usize = THI + 1;
pub(crate) const LC: usize = TC + 5;
/// Constant part of the first address word and selector adding the chain index.
pub(crate) const AV: usize = LC + 5;
pub(crate) const ACI: usize = AV + 1;
/// The step register shifts right by one bit.
pub(crate) const SHR: usize = ACI + 1;
/// The step register loads a constant, index windows and twice the digit queue head.
pub(crate) const SLD: usize = SHR + 1;
pub(crate) const SC: usize = SLD + 1;
pub(crate) const SHB: usize = SC + 5;
pub(crate) const SHQ: usize = SHB + 1;
/// First chain slot, previous slot is a chain slot, both slots are chain slots, chain end.
pub(crate) const CF: usize = SHQ + 1;
pub(crate) const CPREV: usize = CF + 1;
pub(crate) const CNEW: usize = CPREV + 1;
pub(crate) const CEND: usize = CNEW + 1;
/// A FORS tree ends, and the message hash output loads the FORS indices.
pub(crate) const FEND: usize = CEND + 1;
pub(crate) const FLOAD: usize = FEND + 1;
/// Previous output at byte 42, and at byte 42 or 62 as the path bit selects.
pub(crate) const LNK42: usize = FLOAD + 1;
pub(crate) const MRK: usize = LNK42 + 1;
/// Public digest at byte 42.
pub(crate) const DIGA: usize = MRK + 1;
/// Master commitment tag, with the previous output at byte 20 or 40.
pub(crate) const MST: usize = DIGA + 1;
pub(crate) const ML20: usize = MST + 1;
pub(crate) const ML40: usize = ML20 + 1;
/// Fallback key hash and message hash layouts.
pub(crate) const PKH: usize = ML40 + 1;
pub(crate) const HMSG: usize = PKH + 1;
/// Blocks of the WOTS public key and FORS root compressions.
pub(crate) const PKB: usize = HMSG + 1;
pub(crate) const FRB: usize = PKB + 7;
/// The current output equals the public master root, or the fallback root register.
pub(crate) const OUTM: usize = FRB + 3;
pub(crate) const OUTR: usize = OUTM + 1;
/// The seed register equals the public calendar seed.
pub(crate) const PBIND: usize = OUTR + 1;
/// Nonzero checks of state bytes 0..20 and 20..40, optionally against the disabled root,
/// and of the seed and root registers.
pub(crate) const Z0: usize = PBIND + 1;
pub(crate) const Z160: usize = Z0 + 1;
pub(crate) const ZD: usize = Z160 + 1;
pub(crate) const ZP: usize = ZD + 1;
pub(crate) const ZR: usize = ZP + 1;
/// Outer envelope mode byte on every row.
pub(crate) const MODE: usize = ZR + 1;
pub const FIXED_COLS: usize = MODE + 1;

pub(crate) type FixedRow = [u64; FIXED_COLS];

/// Address material of one subtree. The five index windows are the bits 0..5, 5..10,
/// 10..15, 15..20 and 20..31 of the global index register.
#[derive(Clone, Copy)]
pub(crate) struct Adrs {
    layer: u64,
    /// Calendar flag in the top bit of the tree address.
    flag: bool,
    /// The high tree word also holds `(epoch << 3) | replica`.
    slot: bool,
    tree: [u64; 5],
    leaf: [u64; 5],
}

/// One hash slot.
#[derive(Clone, Copy)]
pub(crate) enum Op {
    /// `keccak256(fallback_pk)`.
    KeyHash,
    /// `keccak256("CALSHRINCS:MASTER:v1" || cal_root || fallback_pk_hash)`.
    Master,
    /// `keccak256(r || fallback_pk || FRAME || "CALSHR01" || digest)`.
    Message,
    /// WOTS+C digit hash over the public digest or over the previous output.
    Digit {
        adrs: Adrs,
        public: bool,
    },
    /// One of the 250 chain slots of a WOTS+C proof.
    Chain {
        adrs: Adrs,
        first: bool,
    },
    /// One of the seven blocks compressing the 40 chain tips.
    Compress {
        adrs: Adrs,
        block: usize,
    },
    /// Merkle parent at level `z`. The first level loads the leaf index.
    Climb {
        adrs: Adrs,
        z: u64,
        load: Option<[u64; 5]>,
    },
    ForsLeaf {
        adrs: Adrs,
        tree: u64,
    },
    ForsNode {
        adrs: Adrs,
        z: u64,
    },
    /// One of the three blocks compressing the 17 FORS roots.
    ForsRoots {
        adrs: Adrs,
        block: usize,
    },
}

fn climb(ops: &mut Vec<Op>, adrs: Adrs, index: [u64; 5], height: u64) {
    for z in 1..=height {
        let load = (z == 1).then_some(index);
        ops.push(Op::Climb { adrs, z, load });
    }
}

/// Digit hash, chain slots, tip compression and the climb from the WOTS leaf.
fn wots(ops: &mut Vec<Op>, adrs: Adrs, public: bool, height: u64) {
    ops.push(Op::Digit { adrs, public });
    for i in 0..CHAIN_SLOTS {
        ops.push(Op::Chain {
            adrs,
            first: i == 0,
        });
    }
    for block in 0..7 {
        ops.push(Op::Compress { adrs, block });
    }
    climb(ops, adrs, adrs.leaf, height);
}

fn program(fallback: bool) -> Vec<Op> {
    let mut ops = Vec::new();
    if fallback {
        // The 20-bit hypertree index occupies the first four windows.
        let hyper = |layer, tree, leaf| Adrs {
            layer,
            flag: false,
            slot: false,
            tree,
            leaf,
        };
        let bottom = hyper(0, [0, 1, 32, 1024, 0], [1, 0, 0, 0, 0]);
        ops.extend([Op::KeyHash, Op::Master, Op::Message]);
        for tree in 0..FORS_TREES as u64 {
            ops.push(Op::ForsLeaf { adrs: bottom, tree });
            for z in 1..=10 {
                ops.push(Op::ForsNode { adrs: bottom, z });
            }
        }
        for block in 0..3 {
            ops.push(Op::ForsRoots {
                adrs: bottom,
                block,
            });
        }
        wots(&mut ops, bottom, false, 5);
        wots(
            &mut ops,
            hyper(1, [0, 0, 1, 32, 0], [0, 1, 0, 0, 0]),
            false,
            5,
        );
        wots(&mut ops, hyper(2, [0; 5], [0, 0, 1, 32, 0]), false, 20);
    } else {
        // Windows 0 and 1 hold the bottom leaf, window 2 the top leaf, windows 3 and 4
        // the calendar slot `(epoch << 3) | replica`.
        let xmss = |layer, tree, leaf| Adrs {
            layer,
            flag: true,
            slot: true,
            tree,
            leaf,
        };
        wots(
            &mut ops,
            xmss(0, [0, 0, 1, 0, 0], [1, 32, 0, 0, 0]),
            true,
            10,
        );
        wots(&mut ops, xmss(1, [0; 5], [0, 0, 1, 0, 0]), false, 5);
        let calendar = Adrs {
            layer: 2,
            flag: true,
            slot: false,
            tree: [0; 5],
            leaf: [0; 5],
        };
        climb(&mut ops, calendar, [0, 0, 0, 1, 32], 16);
        ops.push(Op::Master);
    }
    ops
}

fn length(f: &mut FixedRow, len: usize) {
    let i = LENS
        .iter()
        .position(|&l| l == len)
        .expect("scheduled length");
    f[LEN + i] = 1;
}

/// Fresh block that starts with the seed and a compressed address of type `typ`.
fn hashed(f: &mut FixedRow, adrs: Adrs, typ: u64, leaf: bool) {
    f[FRESH] = 1;
    f[PSEL] = 1;
    f[HASP] = 1;
    f[LAYERV] = adrs.layer;
    f[TYPV] = typ;
    f[THC] = u64::from(adrs.flag) << 31;
    f[THI] = u64::from(adrs.slot);
    f[TC..TC + 5].copy_from_slice(&adrs.tree);
    if leaf {
        f[LC..LC + 5].copy_from_slice(&adrs.leaf);
    }
}

/// Trace height and slot list of one verification path.
pub(crate) struct Schedule {
    pub(crate) fallback: bool,
    pub(crate) rows: usize,
    pub(crate) ops: Vec<Op>,
}

impl Schedule {
    pub(crate) fn new(fallback: bool, rows: usize) -> Self {
        let ops = program(fallback);
        assert!(ops.len() * SLOT_ROWS < rows, "program exceeds the trace");
        Self {
            fallback,
            rows,
            ops,
        }
    }

    /// Selectors on the row before `slot`.
    fn setup(&self, f: &mut FixedRow, slot: usize) {
        match self.ops[slot] {
            Op::KeyHash => {
                f[FRESH] = 1;
                f[PSEL] = 1;
                f[PKH] = 1;
                length(f, 40);
            }
            Op::Master => {
                f[FRESH] = 1;
                f[MST] = 1;
                length(f, 60);
                if self.fallback {
                    f[ML40] = 1;
                } else {
                    f[ML20] = 1;
                    f[Z0] = 1;
                }
            }
            Op::Message => {
                f[FRESH] = 1;
                f[HMSG] = 1;
                length(f, 120);
            }
            Op::Digit { adrs, public } => {
                hashed(f, adrs, 7, true);
                f[SLD] = 1;
                if public {
                    f[DIGA] = 1;
                    length(f, 78);
                } else {
                    f[LNK42] = 1;
                    length(f, 66);
                }
            }
            Op::Chain { adrs, first } => {
                hashed(f, adrs, 0, true);
                length(f, 62);
                f[ACI] = 1;
                if first {
                    f[CF] = 1;
                    f[SLD] = 1;
                    f[SHQ] = 1;
                } else {
                    f[CNEW] = 1;
                }
            }
            Op::Compress { adrs, block } => {
                f[PKB + block] = 1;
                if block == 0 {
                    hashed(f, adrs, 1, true);
                    f[SLD] = 1;
                    f[CEND] = 1;
                } else {
                    f[CONT] = 1;
                }
                if block == 6 {
                    length(f, 26);
                }
            }
            Op::Climb { adrs, z, load } => {
                hashed(f, adrs, 2, false);
                length(f, 82);
                f[AV] = z;
                f[MRK] = 1;
                match load {
                    Some(index) => {
                        f[SLD] = 1;
                        f[SC..SC + 5].copy_from_slice(&index);
                    }
                    None => f[SHR] = 1,
                }
            }
            Op::ForsLeaf { adrs, tree } => {
                hashed(f, adrs, 3, true);
                length(f, 62);
                f[SLD] = 1;
                f[SHQ] = 1;
                f[SHB] = tree << 11;
                if tree == 0 {
                    f[FLOAD] = 1;
                }
            }
            Op::ForsNode { adrs, z } => {
                hashed(f, adrs, 3, true);
                length(f, 82);
                f[AV] = z;
                f[MRK] = 1;
                f[SHR] = 1;
            }
            Op::ForsRoots { adrs, block } => {
                f[FRB + block] = 1;
                if block == 0 {
                    hashed(f, adrs, 4, true);
                    f[SLD] = 1;
                } else {
                    f[CONT] = 1;
                }
                if block == 2 {
                    length(f, 110);
                }
            }
        }
        if slot == 0 {
            f[PBIND] = u64::from(!self.fallback);
            return;
        }
        match self.ops[slot - 1] {
            Op::Chain { .. } => f[CPREV] = 1,
            Op::ForsNode { z: 10, .. } => f[FEND] = 1,
            _ => {}
        }
    }

    /// Program words of one trace row.
    pub(crate) fn row(&self, row: usize) -> FixedRow {
        let mut f = [0; FIXED_COLS];
        let mode = if self.fallback {
            OUTER_MODE_FALLBACK
        } else {
            OUTER_MODE_FAST
        };
        f[MODE] = u64::from(mode);
        let end = self.ops.len() * SLOT_ROWS;
        if row < end {
            let step = row % SLOT_ROWS;
            if step < 24 {
                f[ROUND] = 1;
                for (j, p) in keccak::POS.iter().enumerate() {
                    f[RC + j] = (keccak::IOTA[step] >> p) & 1;
                }
            }
            match (self.ops[row / SLOT_ROWS], step) {
                (Op::KeyHash, 1) => f[ZP] = 1,
                (Op::KeyHash, 2) => f[ZR] = 1,
                (Op::Master, 0) => {
                    f[Z160] = 1;
                    f[ZD] = u64::from(!self.fallback);
                }
                (Op::Master, 24) => f[OUTM] = 1,
                _ => {}
            }
            if row + 1 == end && self.fallback {
                f[OUTR] = 1;
            }
        }
        let next = (row + 1) % self.rows;
        if next < end && next.is_multiple_of(SLOT_ROWS) {
            self.setup(&mut f, next / SLOT_ROWS);
        } else {
            f[HOLD] = 1;
        }
        if row + 1 != self.rows {
            f[KEEPT] = 1 - f[FEND] - f[CPREV];
            f[KEEPD] = f[KEEPT] - f[CF] - f[FLOAD];
        }
        f
    }

    pub(crate) fn fixed(&self) -> Columns<Fp> {
        let rows: Vec<_> = (0..self.rows).map(|row| self.row(row)).collect();
        (0..FIXED_COLS)
            .map(|col| {
                rows.iter()
                    .map(|r| Fp::from_canonical_checked(r[col]).expect("small program word"))
                    .collect()
            })
            .collect()
    }
}
