//! Fixed Keccak program: nine SHAKE256 squeezes, then eight Keccak-256 key blocks.
use super::*;

pub(crate) const RHO: [usize; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
pub(crate) const IOTA: [u64; 24] = [
    0x1,
    0x8082,
    0x800000000000808a,
    0x8000000080008000,
    0x808b,
    0x80000001,
    0x8000000080008081,
    0x8000000000008009,
    0x8a,
    0x88,
    0x80008009,
    0x8000000a,
    0x8000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x80000001,
    0x8000000080008008,
];
/// Bit positions used by the round constants.
pub(crate) const POS: [usize; 7] = [0, 1, 3, 7, 15, 31, 63];

pub(crate) const FIRST_LOAD: usize = 25;
pub(crate) const BLOCKS: usize = 9;
pub(crate) const KEY_BLOCKS: usize = 8;
const CLEAR: usize = FIRST_LOAD + WORDS * (BLOCKS - 1) + 1;
pub(crate) const KEY_START: usize = CLEAR + 1;
pub(crate) const KEY_END: usize = KEY_START + 25 * KEY_BLOCKS;
const _: () = assert!(KEY_END < ROWS - 1 && FIRST_LOAD + WORDS * BLOCKS < ROWS - 1);

#[derive(Clone, Copy)]
pub(crate) enum Op {
    Shake,
    Key(usize),
    Round(usize),
    Load,
    Hold,
    Clear,
}

/// The operation maps the state of a row to that of the next one. The last
/// row clears it, so row zero starts from the zero state.
pub(crate) fn program(row: usize) -> Op {
    match row {
        0 => Op::Shake,
        1..FIRST_LOAD => Op::Round(row - 1),
        FIRST_LOAD..CLEAR => match (row - FIRST_LOAD) % WORDS {
            0 => Op::Load,
            r @ 1..=24 => Op::Round(r - 1),
            _ => Op::Hold,
        },
        CLEAR => Op::Clear,
        KEY_START..KEY_END => match (row - KEY_START) % 25 {
            0 => Op::Key((row - KEY_START) / 25),
            r => Op::Round(r - 1),
        },
        _ => Op::Clear,
    }
}

pub(crate) fn sampling(row: usize) -> bool {
    (FIRST_LOAD + 1..=FIRST_LOAD + WORDS * BLOCKS).contains(&row)
}

pub fn fixed() -> Columns<Fp> {
    let mut cols = vec![vec![Fp::ZERO; ROWS]; FIXED_COLS];
    for row in 0..cols[0].len() {
        let mut set = |i: usize| cols[i][row] = Fp::ONE;
        if sampling(row) {
            set(SAMPLE);
        }
        if row == KEY_END {
            set(KEY_OUT);
        }
        if row == ROWS - 1 {
            set(LAST);
        }
        match program(row) {
            Op::Shake => set(SHAKE),
            Op::Key(block) => set(if block + 1 == KEY_BLOCKS {
                KEY_LAST
            } else {
                KEY
            }),
            Op::Round(r) => {
                set(ROUND);
                for (j, p) in POS.iter().enumerate() {
                    if (IOTA[r] >> p) & 1 == 1 {
                        set(RC + j);
                    }
                }
            }
            Op::Load => {
                set(LOAD);
                set(HOLD);
            }
            Op::Hold => set(HOLD),
            Op::Clear => {}
        }
    }
    cols
}
