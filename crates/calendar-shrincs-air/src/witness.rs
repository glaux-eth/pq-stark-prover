// SPDX-License-Identifier: MIT
//! Witness generation.
//!
//! The builder executes the fixed program. The selectors on the row before a slot decide
//! how the registers and queues move and which address the slot absorbs, exactly as the
//! constraints read them. The envelope supplies the remaining bytes in wire order.
use crate::{
    ACT, CI, CI_BITS, DELTA, DG, FORS_TREES, G, G_BITS, INV, Instance, LAST, LIMB_AT, LIMB_LEN,
    LIMBS, MAIN_COLS, PARITY, PREG, QUEUE, RREG, SH, SH_BITS, SLOT_ROWS, STATE, TIPS,
    constraints::{DISABLED_WORDS, MASTER_TAG, MESSAGE_TAG},
    keccak,
    program::*,
};
use calendar_shrincs_bench::{
    FALLBACK_ENVELOPE_SIG_LEN, FAST_ENVELOPE_SIG_LEN, LEAVES_PER_EPOCH, MAX_EPOCHS, MAX_REPLICAS,
    OUTER_MODE_FALLBACK, keccak::keccak256, tree::Node,
};
use pq_field::Fp;
use stark_core::{Columns, Error, Result};
use std::ops::Range;

/// Step, chain and queue registers of one slot.
struct Registers {
    sh: u64,
    ci: u64,
    act: bool,
    digits: [u64; QUEUE],
    nodes: [Node; QUEUE],
}

impl Registers {
    /// An active chain slot hashes step 14 or skips a digit of 15.
    fn last(&self) -> bool {
        self.act && self.sh & 28 == 28
    }

    fn write(&self, t: &mut Columns<Fp>, rows: Range<usize>) {
        put(t, rows.clone(), SH, SH_BITS, self.sh);
        put(t, rows.clone(), CI, CI_BITS, self.ci);
        put(t, rows.clone(), ACT, 1, u64::from(self.act));
        put(t, rows.clone(), LAST, 1, u64::from(self.last()));
        for (column, &digit) in t[DG..TIPS].iter_mut().zip(&self.digits) {
            column[rows.clone()].fill(fp(digit));
        }
        let limbs = self
            .nodes
            .iter()
            .flat_map(|node| (0..LIMBS).map(move |l| limb(node, l)));
        for (column, value) in t[TIPS..G].iter_mut().zip(limbs) {
            column[rows.clone()].fill(fp(value));
        }
    }
}

impl Schedule {
    /// Trace of the program over one envelope of this path.
    ///
    /// The envelope is not verified here. An envelope that the reference verifier rejects
    /// still yields a trace when its length and coordinates fit, and that trace breaks a
    /// constraint.
    pub(crate) fn trace(&self, instance: &Instance, signature: &[u8]) -> Result<Columns<Fp>> {
        if (instance.mode == OUTER_MODE_FALLBACK) != self.fallback {
            return Err(Error::Shape);
        }
        let (index, seed, root, start) = if self.fallback {
            if signature.len() != FALLBACK_ENVELOPE_SIG_LEN {
                return Err(Error::Witness);
            }
            // The message hash fixes the hypertree index for the whole trace.
            let mut input = [0; 120];
            input[..20].copy_from_slice(&signature[62..82]);
            input[20..60].copy_from_slice(&signature[2..42]);
            input[60..88].copy_from_slice(&MESSAGE_TAG);
            input[88..].copy_from_slice(&instance.digest);
            let d = keccak256(&input);
            let high = u64::from(u32::from_be_bytes([d[22], d[23], d[24], d[25]]));
            let index = (32 * high + u64::from(d[26] & 31)) % (1 << 20);
            (index, node(&signature[2..22]), node(&signature[22..42]), 42)
        } else {
            if signature.len() != FAST_ENVELOPE_SIG_LEN {
                return Err(Error::Witness);
            }
            let epoch = u16::from_be_bytes([signature[2], signature[3]]);
            let replica = signature[4];
            let leaf = u16::from_be_bytes([signature[5], signature[6]]);
            if epoch >= MAX_EPOCHS || replica >= MAX_REPLICAS || leaf >= LEAVES_PER_EPOCH {
                return Err(Error::Witness);
            }
            // Bottom leaf (10 bits), top leaf (5 bits), then `(epoch << 3) | replica`.
            let slot = 8 * u64::from(epoch) + u64::from(replica);
            (u64::from(leaf) + (slot << 15), instance.p, [0; 20], 13)
        };
        let win = [
            index & 31,
            (index >> 5) & 31,
            (index >> 10) & 31,
            (index >> 15) & 31,
            index >> 20,
        ];

        let mut t = vec![vec![Fp::ZERO; self.rows]; MAIN_COLS];
        put(&mut t, 0..self.rows, G, G_BITS, index);
        let (seed_words, root_words) = (words(&seed), words(&root));
        for w in 0..5 {
            t[PREG + w].fill(Fp::from(seed_words[w]));
            t[RREG + w].fill(Fp::from(root_words[w]));
        }

        let mut free = &signature[start..];
        let mut r = Registers {
            sh: 0,
            ci: 0,
            act: false,
            digits: [0; QUEUE],
            nodes: [[0; 20]; QUEUE],
        };
        let mut lanes = [0u64; 25];
        // First 32 bytes of the previous sponge output.
        let mut out = [0u8; 32];
        // Chain values of the current WOTS+C proof and the input of the latest chain slot.
        let mut values = [0u8; 800];
        let mut x: Node = [0; 20];
        for (slot, &op) in self.ops.iter().enumerate() {
            let first = slot * SLOT_ROWS;
            let f = self.row((first + self.rows - 1) % self.rows);
            let prev = node(&out[..20]);
            let last = r.last();
            let running = r.act && !last;

            // Queues. Chain tips and FORS roots enter at the tail.
            if f[CPREV] == 1 && last {
                // A digit of 15 leaves the signature value itself as the tip.
                let tip = if r.sh & 2 == 0 { prev } else { x };
                r.ci += 1;
                shift(&mut r.digits, 0);
                shift(&mut r.nodes, tip);
            }
            if f[FEND] == 1 {
                shift(&mut r.digits, 0);
                shift(&mut r.nodes, prev);
            }
            if f[CF] == 1 {
                // High nibble first.
                r.ci = 0;
                r.digits = std::array::from_fn(|k| {
                    let byte = out[k / 2];
                    u64::from(if k.is_multiple_of(2) {
                        byte >> 4
                    } else {
                        byte & 15
                    })
                });
            }
            if f[FLOAD] == 1 {
                // Big-endian 10-bit windows of the message hash select the FORS leaves.
                r.digits = std::array::from_fn(|k| {
                    let bit = |i: usize| u64::from((out[i / 8] >> (7 - i % 8)) & 1);
                    let window = 10 * k..10 * k + 10;
                    if k < FORS_TREES {
                        window.fold(0, |v, i| 2 * v + bit(i))
                    } else {
                        0
                    }
                });
            }

            // Chain activity and the step register.
            r.act = match (f[CF], f[CNEW]) {
                (1, _) => true,
                (_, 1) => r.act && (!last || r.ci < QUEUE as u64),
                _ => false,
            };
            if f[SLD] == 1 {
                r.sh = f[SHB] + dot(&f, SC, &win) + f[SHQ] * 2 * r.digits[0];
            } else if f[SHR] == 1 {
                r.sh >>= 1;
            } else if f[CNEW] == 1 && running {
                r.sh += 2;
            } else if f[CNEW] == 1 && last {
                r.sh = 2 * r.digits[0];
            }

            // Absorbed block.
            let mut block = [0u8; 136];
            if f[PSEL] == 1 {
                block[..20].copy_from_slice(&seed);
            }
            if f[HASP] == 1 {
                block[20..42].copy_from_slice(&address(&f, &win, &r));
            }
            match op {
                Op::KeyHash => block[20..40].copy_from_slice(&root),
                Op::Master => {
                    // Fast: the climbed calendar root, then the fallback key hash of the
                    // envelope. Fallback: the calendar root of the envelope, then the key hash.
                    let other: Node = take(&mut free);
                    let (calendar, key) = if self.fallback {
                        (other, prev)
                    } else {
                        (prev, other)
                    };
                    block[..20].copy_from_slice(MASTER_TAG);
                    block[20..40].copy_from_slice(&calendar);
                    block[40..60].copy_from_slice(&key);
                }
                Op::Message => {
                    block[..20].copy_from_slice(&take::<20>(&mut free));
                    block[20..40].copy_from_slice(&seed);
                    block[40..60].copy_from_slice(&root);
                    block[60..88].copy_from_slice(&MESSAGE_TAG);
                    block[88..120].copy_from_slice(&instance.digest);
                }
                Op::Digit { public, .. } => {
                    let counter = if public {
                        block[42..74].copy_from_slice(&instance.digest);
                        74
                    } else {
                        block[42..62].copy_from_slice(&prev);
                        62
                    };
                    block[counter..counter + 4].copy_from_slice(&take::<4>(&mut free));
                    values = take(&mut free);
                }
                Op::Chain { .. } => {
                    // A chain continues from its previous hash or starts at its signature
                    // value. Idle slots hash zeros.
                    x = if running {
                        prev
                    } else if r.act {
                        let at = 20 * r.ci as usize;
                        node(&values[at..at + 20])
                    } else {
                        [0; 20]
                    };
                    block[42..62].copy_from_slice(&x);
                }
                Op::Compress { block: part, .. } => queued(&mut block, part, &r.nodes),
                Op::ForsRoots { block: part, .. } => {
                    queued(&mut block, part, &r.nodes[QUEUE - FORS_TREES..]);
                }
                Op::Climb { .. } | Op::ForsNode { .. } => {
                    let sibling: Node = take(&mut free);
                    let (left, right) = if r.sh & 1 == 0 {
                        (prev, sibling)
                    } else {
                        (sibling, prev)
                    };
                    block[42..62].copy_from_slice(&left);
                    block[62..82].copy_from_slice(&right);
                }
                Op::ForsLeaf { .. } => block[42..62].copy_from_slice(&take::<20>(&mut free)),
            }
            if let Some(i) = (0..LENS.len()).find(|&i| f[LEN + i] == 1) {
                block[LENS[i]] = 1;
                block[135] = 0x80;
            }

            // Absorption, 24 rounds and the output row.
            debug_assert_eq!(f[FRESH] + f[CONT], 1);
            if f[FRESH] == 1 {
                lanes = [0; 25];
            }
            for (lane, bytes) in lanes.iter_mut().zip(block.as_chunks::<8>().0) {
                *lane ^= u64::from_le_bytes(*bytes);
            }
            r.write(&mut t, first..first + SLOT_ROWS);
            for step in 0..SLOT_ROWS {
                state(&mut t, first + step, &lanes);
                if step < 24 {
                    keccak::round(&mut lanes, step);
                }
            }
            for (bytes, lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(lanes) {
                *bytes = lane.to_le_bytes();
            }
        }
        debug_assert!(free.is_empty());

        // Idle rows keep the registers. Their sponge state is zero.
        r.write(&mut t, self.ops.len() * SLOT_ROWS..self.rows);
        self.inverses(&mut t, seed_words, root_words);
        Ok(t)
    }

    /// Free coefficients of the nonzero checks: the inverse of the first nonzero word.
    fn inverses(&self, t: &mut Columns<Fp>, seed: [u32; 5], root: [u32; 5]) {
        for row in 0..self.ops.len() * SLOT_ROWS {
            let f = self.row(row);
            // Five state words from bit `at`, against the disabled root where selected.
            let sponge = |at: usize| -> [Fp; 5] {
                std::array::from_fn(|w| {
                    let word = t[at + 32 * w..at + 32 * w + 32]
                        .iter()
                        .rev()
                        .fold(0, |v, column| 2 * v + u32::from(column[row] == Fp::ONE));
                    Fp::from(word) - fp(f[ZD] * DISABLED_WORDS[w])
                })
            };
            let values = if f[Z0] == 1 {
                sponge(STATE)
            } else if f[Z160] == 1 {
                sponge(STATE + 160)
            } else if f[ZP] == 1 {
                seed.map(Fp::from)
            } else if f[ZR] == 1 {
                root.map(Fp::from)
            } else {
                continue;
            };
            let inverse = values
                .iter()
                .enumerate()
                .find_map(|(w, v)| Some((w, v.inv()?)));
            if let Some((w, v)) = inverse {
                t[INV + w][row] = v;
            }
        }
    }
}

fn fp(value: u64) -> Fp {
    Fp::from_canonical_checked(value).expect("witness word")
}

fn node(bytes: &[u8]) -> Node {
    bytes.try_into().expect("20-byte node")
}

/// Five little-endian words of a node.
fn words(node: &Node) -> [u32; 5] {
    let mut out = [0; 5];
    for (word, bytes) in out.iter_mut().zip(node.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    out
}

/// Little-endian value of limb `l` of a queued node.
fn limb(node: &Node, l: usize) -> u64 {
    node[LIMB_AT[l]..LIMB_AT[l] + LIMB_LEN[l]]
        .iter()
        .rev()
        .fold(0, |v, &byte| 256 * v + u64::from(byte))
}

/// Next `N` free bytes of the envelope, whose length was checked.
fn take<const N: usize>(free: &mut &[u8]) -> [u8; N] {
    let (head, rest) = free
        .split_first_chunk()
        .expect("envelope length was checked");
    *free = rest;
    *head
}

/// Drops the head of a queue and appends `tail`.
fn shift<T>(queue: &mut [T; QUEUE], tail: T) {
    queue.rotate_left(1);
    queue[QUEUE - 1] = tail;
}

/// Program coefficients at `at` applied to the five index windows.
fn dot(f: &FixedRow, at: usize, win: &[u64; 5]) -> u64 {
    f[at..at + 5].iter().zip(win).map(|(c, w)| c * w).sum()
}

/// Compressed address that the selectors of a setup row prescribe: layer, tree, type,
/// leaf and two words, all big endian.
fn address(f: &FixedRow, win: &[u64; 5], r: &Registers) -> [u8; 22] {
    let mut out = [0; 22];
    out[0] = f[LAYERV] as u8;
    out[9] = f[TYPV] as u8;
    for (at, word) in [
        (1, f[THC] + f[THI] * (win[3] + 32 * win[4])),
        (5, dot(f, TC, win)),
        (10, dot(f, LC, win)),
        (14, f[AV] + f[ACI] * r.ci),
        (18, r.sh >> 1),
    ] {
        out[at..at + 4].copy_from_slice(&(word as u32).to_be_bytes());
    }
    out
}

/// Rate block `index` of `prefix || nodes`. The 42-byte prefix of block zero is in place.
fn queued(block: &mut [u8; 136], index: usize, nodes: &[Node]) {
    let bytes = nodes.as_flattened();
    for (q, byte) in block.iter_mut().enumerate() {
        let at = 136 * index + q;
        if (42..42 + bytes.len()).contains(&at) {
            *byte = bytes[at - 42];
        }
    }
}

/// Little-endian bits of `value` in `width` columns over a row range.
fn put(t: &mut Columns<Fp>, rows: Range<usize>, col: usize, width: usize, value: u64) {
    debug_assert_eq!(value >> width, 0);
    for (i, column) in t[col..col + width].iter_mut().enumerate() {
        if (value >> i) & 1 == 1 {
            column[rows.clone()].fill(Fp::ONE);
        }
    }
}

/// Sponge state of one row with its column parities and theta corrections.
fn state(t: &mut Columns<Fp>, row: usize, lanes: &[u64; 25]) {
    let (parity, delta) = keccak::theta(lanes);
    for (base, words) in [
        (STATE, lanes.as_slice()),
        (PARITY, parity.as_slice()),
        (DELTA, delta.as_slice()),
    ] {
        for (i, column) in t[base..base + 64 * words.len()].iter_mut().enumerate() {
            if (words[i / 64] >> (i % 64)) & 1 == 1 {
                column[row] = Fp::ONE;
            }
        }
    }
}
