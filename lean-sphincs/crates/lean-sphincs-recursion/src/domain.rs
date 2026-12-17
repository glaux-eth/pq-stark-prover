use super::*;

pub fn query_bits(rows: usize, blowup: usize) -> Result<u8> {
    let size = rows.checked_mul(blowup).ok_or(Error::Parameters)?;
    if !size.is_power_of_two() || size < 2 || size > u32::MAX as usize {
        return Err(Error::Parameters);
    }
    Ok(size.ilog2() as u8)
}

/// A little-endian range-table decomposition. Each side of the index
/// boundary starts a fresh limb, even when the previous limb is partial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draw {
    pub index: u32,
    pub remainder: u32,
    pub limbs: Vec<u16>,
}

pub fn limb_widths(bits: u8) -> Result<Vec<u8>> {
    if !(1..32).contains(&bits) {
        return Err(Error::Parameters);
    }
    Ok(draw_widths(bits)
        .into_iter()
        .take_while(|&n| n > 0)
        .collect())
}

// Two independent partitions of a 32-bit word require at most four limbs.
pub(crate) fn draw_widths(bits: u8) -> [u8; 4] {
    let mut widths = [0; 4];
    let mut i = 0;
    for mut n in [bits, 32 - bits] {
        while n > 0 {
            widths[i] = n.min(13);
            n -= widths[i];
            i += 1;
        }
    }
    widths
}

impl Draw {
    pub fn from_word(word: u32, bits: u8) -> Result<Self> {
        let mut rest = word;
        let limbs = limb_widths(bits)?
            .into_iter()
            .map(|w| {
                let limb = rest & ((1 << w) - 1);
                rest >>= w;
                limb as u16
            })
            .collect();
        Ok(Self {
            index: word & ((1 << bits) - 1),
            remainder: word >> bits,
            limbs,
        })
    }

    pub fn reconstruct(&self, bits: u8) -> Result<u32> {
        let widths = limb_widths(bits)?;
        if self.limbs.len() != widths.len()
            || self.index >= 1 << bits
            || self.remainder >= 1 << (32 - bits)
        {
            return Err(Error::Shape);
        }
        let mut word = 0;
        for (&v, width) in self.limbs.iter().zip(widths).rev() {
            if v >= 1 << width {
                return Err(Error::Witness);
            }
            word = (word << width) | u32::from(v);
        }
        if word != self.index | (self.remainder << bits) {
            return Err(Error::Witness);
        }
        Ok(word)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FriRound {
    pub arity: usize,
    pub depth: usize,
}

/// The last fold can have smaller radix than the preceding ones.
pub fn rounds(mut rows: usize, params: Params) -> Result<Vec<FriRound>> {
    query_bits(rows, params.blowup)?;
    if !matches!(params.arity, 2 | 4 | 8)
        || !params.final_len.is_power_of_two()
        || params.final_len >= rows
    {
        return Err(Error::Parameters);
    }
    let mut folds = Vec::new();
    while rows > params.final_len {
        let arity = params.arity.min(rows / params.final_len);
        rows /= arity;
        folds.push(FriRound {
            arity,
            depth: (rows * params.blowup).ilog2() as usize,
        });
    }
    Ok(folds)
}

pub(crate) fn openings<A: Air>(
    rows: usize,
    period: usize,
    params: Params,
) -> Result<Vec<(usize, usize)>> {
    let b = query_bits(rows, params.blowup)? as usize;
    let mut layout = vec![
        (A::MAIN_COLS, b),
        (A::PREP_COLS, query_bits(period, params.blowup)? as usize),
        (3 * A::AUX_COLS, b),
        (3 * (A::MAX_DEGREE - 1), b),
    ];
    layout.extend(rounds(rows, params)?.iter().map(|f| (3 * f.arity, f.depth)));
    Ok(layout)
}

pub(crate) fn check_shape<H: pq_hash::StarkHasher>(
    p: &stark_core::Proof<H>,
    params: Params,
    ood: usize,
    layout: &[(usize, usize)],
) -> Result<()> {
    let folds = layout.len() - 4;
    if p.ood.len() != ood
        || p.aux.is_none()
        || p.queries.len() != params.queries
        || p.fri.len() != folds
        || p.final_poly.len() != params.final_len
    {
        return Err(Error::Shape);
    }
    for q in &p.queries {
        if q.fixed.is_none() || q.aux.is_none() || q.fri.len() != folds {
            return Err(Error::Shape);
        }
        let actual = core::iter::once(&q.main)
            .chain(&q.fixed)
            .chain(&q.aux)
            .chain([&q.quotient])
            .chain(&q.fri)
            .map(|o| (o.row.len(), o.path.siblings.len()));
        if !actual.eq(layout.iter().copied()) {
            return Err(Error::Shape);
        }
    }
    Ok(())
}
