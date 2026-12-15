//! Fixed program. Memory supplies have positive fan-out, each read costs one.
use crate::{SLH_L0_ROWS, columns::*, fp, table};
use alloc::vec;
use pq_field::Fp;
use slh_dsa::sha256::K;
use stark_core::Columns;

pub type Fixed = [Fp; PREP_COLS];
pub const PK: usize = 1;
pub const MSG: usize = 17;
pub const RAND: usize = 33;
pub const FORS: usize = 41;
pub const DIGIT: usize = 55; // leaf_0, t_0, ..., t_5
pub const ADRS: usize = 62; // five halves per layer, low to high then leaf
pub const ROOTS: usize = 97;
pub const TIP: usize = 209;
pub const MEMORY: usize = TIP + 7 * 280;

// Codes 0..4 allow the indicated mask of memory ports on ordinary rows.
pub const PUB_INIT: usize = 4;
pub const PUB_CHECK: usize = 5; // + public index
pub const DECODE: usize = 17; // + round
pub const TREE: usize = 32; // + phase
pub const NIBBLE: usize = 35; // + position modulo eight
pub const CHECKSUM: usize = 43; // + position
pub const CHECK_ROOT: usize = 46;
pub const CHAIN_RANGE: usize = 47;

fn mem(p: &mut Fixed, port: usize, addr: usize, count: i32) {
    p[P_MEM0_ADDR + port * 2] = fp(addr);
    p[P_MEM0_MULT + port * 2] = if count < 0 {
        -Fp::ONE
    } else {
        fp(count as usize)
    };
}
fn word(p: &mut Fixed, hi: usize, lo: usize) {
    p[P_WHI_CONST] = Fp::ONE;
    p[P_WLO_CONST] = Fp::ONE;
    p[P_CONST_A] = fp(hi);
    p[P_CONST_B] = fp(lo);
}
fn input(p: &mut Fixed, j: usize, addr: usize) {
    mem(p, j, addr, -1);
    p[[P_WHI_MEM0, P_WLO_MEM1][j]] = Fp::ONE;
}
fn rc(p: &mut Fixed, a: usize, b: usize) {
    p[P_RC0_TAG] = fp(if a == 0 { 49 } else { 32 + a });
    p[P_RC1_TAG] = fp(if b == 0 { 49 } else { 32 + b });
}
fn public(p: &mut Fixed, r: usize) -> usize {
    let i = (r - 16) / 2;
    let base = if i < 6 { PK } else { MSG };
    let start = base + 3 * (i % 6);
    let supply = |p: &mut Fixed, j, addr| {
        mem(
            p,
            j,
            addr,
            if addr < PK + 8 {
                4
            } else if addr < MSG {
                2
            } else {
                1
            },
        )
    };
    if r % 2 == 1 {
        rc(p, 16, 0);
        supply(p, 0, start + if i % 6 == 5 { 0 } else { 2 });
        PUB_CHECK + i
    } else if i % 6 == 5 {
        0
    } else {
        rc(p, 16, 16);
        supply(p, 0, start);
        supply(p, 1, start + 1);
        PUB_INIT
    }
}
fn decode(p: &mut Fixed, r: usize) -> usize {
    if r < 15 {
        let (w0, w1) = [
            (12, 12),
            (8, 4),
            (12, 12),
            (4, 8),
            (12, 12),
            (12, 12),
            (8, 4),
            (12, 12),
            (4, 8),
            (2, 9),
            (9, 4),
            (5, 9),
            (9, 9),
            (7, 9),
            (16, 0),
        ][r];
        rc(p, w0, w1);
        let idx = [0, 0, 1, 1, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7][r];
        p[P_IDX8 + idx] = Fp::ONE;
        if r < 9 {
            let k = FORS + 8 * (r / 5) + [0, 2, 3, 5, 6][r % 5];
            mem(p, 0, k, 1);
            if w0 == 12 {
                mem(p, 1, k + 1, 1)
            }
        } else {
            match r {
                9 => mem(p, 1, DIGIT + 6, 1),
                10 => mem(p, 0, DIGIT + 5, 1),
                11 | 12 => {
                    mem(p, 0, DIGIT + 4 - 2 * (r - 11), 1);
                    mem(p, 1, DIGIT + 3 - 2 * (r - 11), 1)
                }
                13 => mem(p, 1, DIGIT, 1),
                _ => {}
            }
        }
        DECODE + r
    } else {
        let layer = 6 - (r - 15) / 3;
        let base = ADRS + 5 * layer;
        let uses = 511 + if layer == 0 { 183 } else { 0 };
        match r % 3 {
            0 | 1 => {
                let k = base + 2 * (r % 3);
                if r.is_multiple_of(3) {
                    rc(p, 8, 16)
                } else {
                    rc(p, 16, 14)
                }
                mem(p, 0, k, uses + 9);
                mem(p, 1, k + 1, uses + 9)
            }
            _ => {
                mem(p, 0, DIGIT + layer, -1);
                mem(p, 1, base + 4, uses + 1)
            }
        }
        TREE + r % 3
    }
}
fn message(p: &mut Fixed, s: usize, r: usize) {
    match (s, r) {
        (0 | 4095, 0..4) | (1 | 3, 4..8) | (1, 8..12) => {
            let i = if s == 1 || s == 3 { r - 4 } else { r };
            input(p, 0, PK + 2 * i);
            input(p, 1, PK + 2 * i + 1)
        }
        (1 | 3, 0..4) => {
            for j in 0..2 {
                mem(p, j, RAND + 2 * r + j, if s == 1 { 1 } else { -1 });
                p[[P_WHI_MEM0, P_WLO_MEM1][j]] = Fp::ONE;
            }
        }
        (1, 12..16) | (2, 0..5) => {
            let i = if s == 1 { r - 12 } else { r + 4 };
            if i == 0 {
                p[P_WHI_CONST] = Fp::ONE
            } else {
                input(p, 0, MSG + 2 * i - 1)
            }
            if i == 8 {
                p[P_WLO_CONST] = Fp::ONE;
                p[P_CONST_B] = fp(0x8000)
            } else {
                input(p, 1, MSG + 2 * i)
            }
        }
        (2, 15) => word(p, 0, 656),
        (3, 8..16) => {
            p[P_PREV_TO_W] = Fp::ONE;
            p[P_IDX8 + r - 8] = Fp::ONE
        }
        (4, 1) => word(p, 0x8000, 0),
        (4, 15) => word(p, 0, 544),
        _ => word(p, 0, 0),
    }
}
/// FIPS 205 compressed address and padded tail after the seed block.
fn tweak(p: &mut Fixed, s: usize, r: usize, l: usize, k: usize) {
    let (ty, h, block, len): (usize, usize, usize, usize) = match s {
        6..188 => (
            3,
            (s - 6) % 13,
            0,
            if (s - 6).is_multiple_of(13) { 16 } else { 32 },
        ),
        188..192 => (4, 0, s - 188, 224),
        _ if k < 510 => (0, 0, 0, 16),
        _ if k < 520 => (1, 0, k - 510, 560),
        _ => (2, k - 519, 0, 32),
    };
    let base = ADRS + 5 * l;
    if r == 0 {
        if block != 0 || ty == 2 {
            p[P_CLEAR_LEAF] = Fp::ONE
        }
        if ty != 2 && ty != 3 {
            p[P_CLEAR_TREE] = Fp::ONE
        }
    }
    if r == 63 && ((ty == 3 && h < 12) || (ty == 2 && h < 9)) {
        p[P_TREE_STEP] = Fp::ONE
    }
    if r == 16 {
        if ty == 3 && h == 0 {
            p[P_FORS_LEAF_IDX] = Fp::ONE;
            p[P_CONST_A] = fp(4096 * ((s - 6) / 13));
            mem(p, 0, FORS + (s - 6) / 13, -1);
        }
        if ty == 2 && h == 1 {
            p[P_XMSS_LEAF_BIND] = Fp::ONE;
            mem(p, 1, base + 4, -1)
        }
        if (ty == 3 && h == 12) || (ty == 2 && h == 9) {
            p[P_TREE_TOP] = Fp::ONE;
            if ty == 3 {
                p[P_CONST_A] = fp((s - 6) / 13)
            }
        }
    }
    if r == 3 && block == 0 && ty != 2 {
        p[P_LATCH_LEAF] = Fp::ONE;
        mem(p, 1, base + 4, -1)
    }
    if r >= 16 {
        return;
    }
    for j in 0..2 {
        let i = 32 * block + 2 * r + j;
        let constant = |p: &mut Fixed, x| {
            p[[P_WHI_CONST, P_WLO_CONST][j]] = Fp::ONE;
            p[P_CONST_A + j] = fp(x)
        };
        match i {
            0 => constant(p, l << 8),
            1..=3 => input(p, j, base + 4 - i),
            4 => {
                p[P_WHI_ADRS_W2] = Fp::ONE;
                p[P_CONST_A] = fp(ty);
                mem(p, 0, base, -1)
            }
            6 => p[P_WHI_SLOT_LEAF] = Fp::ONE,
            8 if ty == 0 => p[P_WHI_WOTS_CHAIN] = Fp::ONE,
            8 => constant(p, h),
            10 if ty == 0 => p[P_WHI_WOTS_STEP] = Fp::ONE,
            10 if ty == 2 || ty == 3 => p[P_WHI_TREE_IDX] = Fp::ONE,
            5 | 7 | 9 | 10 => constant(p, 0),
            _ if i >= 11 + len / 2 => {
                let bits = (86 + len) * 8;
                constant(
                    p,
                    if i == 11 + len / 2 {
                        0x8000
                    } else if i == (16 + len / 2).next_multiple_of(32) - 1 {
                        bits
                    } else {
                        0
                    },
                );
            }
            _ if ty == 1 || ty == 4 => input(
                p,
                j,
                if ty == 1 {
                    TIP + 280 * l + i - 11
                } else {
                    ROOTS + i - 11
                },
            ),
            _ if ty == 0 || h > 0 => {
                let sub = (i - 11) % 8;
                p[P_IDX8 + sub / 2 + 4 * j] = Fp::ONE;
                if ty == 0 {
                    p[P_WOTS_IN_HI + j] = Fp::ONE;
                    mem(p, j, TIP + 280 * l + sub, 0)
                } else {
                    p[P_AUTH_LEFT_HI + (i - 11) / 8 * 2 + j] = Fp::ONE
                }
            }
            _ => {} // private FORS secret
        }
    }
}

pub fn row(i: usize) -> Fixed {
    let (s, r) = (i / 64, i % 64);
    let mut p = [Fp::ZERO; PREP_COLS];
    p[..4].copy_from_slice(&table::entry(i).map(Fp::from));
    p[P_FIRST_ROW] = fp((i == 0) as usize);
    p[P_R0] = fp((r == 0) as usize);
    p[P_R1] = fp((r == 1) as usize);
    p[P_R16_63] = fp((r >= 16) as usize);
    p[P_R63] = fp((r == 63) as usize);
    p[P_K] = Fp::from(K[r]);
    p[P_LATCH_MID] = fp((i == 64) as usize);
    rc(&mut p, 0, 0);
    let l = s.saturating_sub(192) / 529;
    let k = s.saturating_sub(192) % 529;
    if r == 0 {
        let init = match s {
            0 | 1 | 3 | 4095 => P_INIT_IV,
            2 | 4 | 189..192 => P_INIT_CHAIN,
            192..3895 if (511..520).contains(&k) => P_INIT_CHAIN,
            _ => P_INIT_MID,
        };
        p[init] = Fp::ONE;
    }
    if (6..3895).contains(&s) {
        tweak(&mut p, s, r, l, k)
    } else {
        if r < 16 {
            message(&mut p, s, r)
        }
        p[P_CLEAR_TREE] = Fp::ONE;
        p[P_CLEAR_LEAF] = Fp::ONE;
    }
    if (19..=188).contains(&s) && (s - 19) % 13 == 0 && (20..24).contains(&r) {
        let addr = ROOTS + 8 * ((s - 19) / 13) + 2 * (r - 20);
        p[P_IDX8 + r - 20] = Fp::ONE;
        mem(&mut p, 0, addr, 1);
        mem(&mut p, 1, addr + 1, 1);
    }
    if (192..3895).contains(&s) {
        p[P_WOTS_LAYER] = fp(l);
        if k < 510 {
            p[P_IS_WOTS_POOL] = Fp::ONE;
            if r == 0 && k == 0 {
                p[P_WOTS_POOL_FIRST] = Fp::ONE
            }
            if r == 63 {
                p[if k == 509 {
                    P_WOTS_POOL_LAST
                } else {
                    P_WOTS_POOL_STEP
                }] = Fp::ONE
            }
        }
        if (1..=510).contains(&k) && (20..24).contains(&r) {
            p[P_WOTS_EMIT_PREV] = Fp::ONE;
            p[P_IDX8 + r - 20] = Fp::ONE;
            for j in 0..2 {
                mem(&mut p, j, TIP + 280 * l + 2 * (r - 20) + j, 0)
            }
        }
    }
    let op = match (s, r) {
        (192..3895, 0) if k < 510 => {
            rc(&mut p, 6, 6);
            CHAIN_RANGE
        }
        (0, 16..40) => public(&mut p, r),
        (5, 0..36) => decode(&mut p, r),
        (192..3895, 16..51) if k == 0 => {
            p[P_CONST_B] = fp(64 * l + r - 16);
            p[P_WOTS_DIGIT_EMIT] = Fp::ONE;
            rc(&mut p, 4, 0);
            if r < 48 {
                p[P_IDX8 + (r - 16) / 8] = Fp::ONE;
                NIBBLE + r % 8
            } else {
                CHECKSUM + r - 48
            }
        }
        (3895, 0..4) => {
            p[P_IDX8 + r] = Fp::ONE;
            for j in 0..2 {
                mem(&mut p, j, PK + 8 + 2 * r + j, -1)
            }
            CHECK_ROOT
        }
        (19..=188, 20..24) if (s - 19) % 13 == 0 => CHECK_ROOT,
        _ => usize::from(p[P_MEM0_ADDR] != Fp::ZERO) + 2 * usize::from(p[P_MEM1_ADDR] != Fp::ZERO),
    };
    for b in 0..6 {
        p[P_OP_BIT + b] = fp(op >> b & 1)
    }
    p
}
pub fn fixed() -> Columns<Fp> {
    let mut cols = vec![vec![Fp::ZERO; SLH_L0_ROWS]; PREP_COLS];
    for i in 0..SLH_L0_ROWS {
        for (col, x) in cols.iter_mut().zip(row(i)) {
            col[i] = x
        }
    }
    cols
}
