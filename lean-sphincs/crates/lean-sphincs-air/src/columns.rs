//! Main and fixed offsets are section-local. AUX and ACC are absolute.
pub use keccak_air::columns::{ACTIVE, BITS, IS_CHAINED, IS_ROUND_0, IS_ROUND_23, RC_BITS};
pub const IO: usize = keccak_air::columns::MAIN_COLS;
pub const RATE_WORDS: usize = 34;
pub const MAIN_COLS: usize = IO + RATE_WORDS;
pub const PREP_COLS: usize = 90;
pub const AUX_COLS: usize = 9;
pub const AUX: usize = MAIN_COLS + PREP_COLS;
pub const ACC: usize = AUX + AUX_COLS - 1;

pub const CURSOR: usize = 0;
pub const KEY: usize = 1;
pub const FORS_BITS: usize = 41;
pub const POSITION: usize = 211;
pub const PATH: usize = 241;
pub const DIGITS: usize = 261;
pub const Q: usize = 301;
pub const X: usize = 302;
pub const FIRE: usize = 322;
pub const DIGEST: usize = 323;
pub const PRIVATE: usize = 579;
pub const PUBLIC: usize = 739;
pub const NODES: usize = 1379;
pub const BLOCKS: usize = 2179;

pub const CALL_END: usize = 4;
pub const SLOT: usize = 69;
pub const H_MSG: usize = 70;
pub const FORS_LEAF: usize = 71;
pub const FORS_PARENT: usize = 72;
pub const FORS_ROOTS: usize = 73;
pub const ENCODING: usize = 74;
pub const CANDIDATE: usize = 75;
pub const TIP: usize = 76;
pub const WOTS_PK: usize = 77;
pub const HT_PARENT: usize = 78;
pub const LAYER: usize = 79;
pub const INDEX: usize = 82;
pub const STEP: usize = 83;
pub const START: usize = 84;
pub const FORS_LAST: usize = 85;
pub const LAYER_LAST: usize = 86;
pub const OFFSET_HI: usize = 87;
pub const OFFSET_LO: usize = 88;
pub const SUFFIX: usize = 89;

pub const NEXT_IO: usize = BITS;
pub const NEXT_ACTIVE: usize = NEXT_IO + RATE_WORDS;
pub const NEXT_FIRST: usize = NEXT_ACTIVE + 1;
pub const NEXT_CHAINED: usize = NEXT_FIRST + 1;
pub const NEXT_ACC: usize = NEXT_CHAINED + 1;
pub const NEXT_COLS: [usize; NEXT_ACC + 1] = {
    let mut cols = [0; NEXT_ACC + 1];
    let mut i = 0;
    while i < NEXT_ACTIVE {
        cols[i] = if i < BITS { i } else { IO + i - BITS };
        i += 1;
    }
    cols[NEXT_ACTIVE] = MAIN_COLS + ACTIVE;
    cols[NEXT_FIRST] = MAIN_COLS + IS_ROUND_0;
    cols[NEXT_CHAINED] = MAIN_COLS + IS_CHAINED;
    cols[NEXT_ACC] = ACC;
    cols
};
