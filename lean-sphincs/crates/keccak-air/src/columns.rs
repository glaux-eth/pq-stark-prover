//! Main offsets, local fixed offsets and the sparse next-row opening.
pub const BITS: usize = 25 * 64;
pub const LIMBS: usize = BITS / 32;

pub const INPUT: usize = 0;
pub const PARITY: usize = INPUT + BITS;
pub const THETA_RHO_PI: usize = PARITY + 5 * 64;
/// Only lane zero needs a separate chi witness before iota.
pub const CHI_0: usize = THETA_RHO_PI + BITS;
pub const MAIN_COLS: usize = CHI_0 + 64;

pub const ACTIVE: usize = 0;
pub const IS_ROUND_0: usize = 1;
pub const IS_ROUND_23: usize = 2;
pub const IS_CHAINED: usize = 3;
pub const FINAL: usize = 4;
pub const RC_BITS: usize = 5;
/// Rate block on round zero, expected output on nonfinal round 23.
pub const IO: usize = RC_BITS + 64;
pub const PREP_COLS: usize = IO + LIMBS;

pub const NEXT_FIRST: usize = BITS;
pub const NEXT_CHAINED: usize = NEXT_FIRST + 1;
pub const NEXT_IO: usize = NEXT_CHAINED + 1;
pub const NEXT_COLS: [usize; NEXT_IO + LIMBS] = {
    let mut cols = [0; NEXT_IO + LIMBS];
    let mut i = 0;
    while i < BITS {
        cols[i] = INPUT + i;
        i += 1;
    }
    cols[NEXT_FIRST] = MAIN_COLS + IS_ROUND_0;
    cols[NEXT_CHAINED] = MAIN_COLS + IS_CHAINED;
    i = 0;
    while i < LIMBS {
        cols[NEXT_IO + i] = MAIN_COLS + IO + i;
        i += 1;
    }
    cols
};

pub const NUM_CONSTRAINTS: usize = BITS + 2 * 5 * 64 + BITS + 64 + 2 * LIMBS;
