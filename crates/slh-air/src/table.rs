//! Tagged spread and range table, indexed without a search during counting.
pub const WIDTHS: [usize; 13] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 16];
const OFFSETS: [usize; 17] = {
    let mut a = [usize::MAX; 17];
    let mut i = 0;
    let mut pos = 0;
    while i < WIDTHS.len() {
        let w = WIDTHS[i];
        a[w] = pos;
        pos += 1 << w;
        i += 1;
    }
    assert!(pos == 89086);
    a
};
pub const ACTIVE_ROWS: usize = 178173;
pub fn spread(x: u16) -> u32 {
    let mut s = x as u32;
    for (k, mask) in [
        (8, 0x00ff00ff),
        (4, 0x0f0f0f0f),
        (2, 0x33333333),
        (1, 0x55555555),
    ] {
        s = (s | s << k) & mask
    }
    s
}
pub fn index(tag: usize, val: usize) -> Option<usize> {
    if tag == 49 && val == 0 {
        return Some(ACTIVE_ROWS - 1);
    }
    let width = tag % 32;
    if tag >= 49 || width > 16 || OFFSETS[width] == usize::MAX || val >= 1 << width {
        return None;
    }
    Some(89086 * (tag / 32) + OFFSETS[width] + val)
}
pub fn entry(row: usize) -> [u32; 4] {
    if row >= ACTIVE_ROWS {
        return [0, 0, 0, 1];
    }
    if row == ACTIVE_ROWS - 1 {
        return [49, 0, 0, 0];
    }
    let i = row % 89086;
    let w = *WIDTHS.iter().rev().find(|&&w| OFFSETS[w] <= i).unwrap();
    let x = (i - OFFSETS[w]) as u32;
    if row < 89086 {
        [w as u32, x, spread(x as u16), 0]
    } else {
        [32 + w as u32, x, 0, 0]
    }
}
