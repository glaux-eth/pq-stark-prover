use crate::{FalconError, N, PK_LEN, Q, SIG_LEN, stark_cost::Counts};

pub(crate) fn decode_pk(pk: &[u8]) -> Result<[u32; N], FalconError> {
    if pk.len() != PK_LEN || pk[0] != 0x09 {
        return Err(FalconError::PublicEncoding);
    }
    let mut h = [0; N];
    // Four consecutive 14-bit coefficients occupy exactly seven bytes.
    for (bytes, coefficients) in pk[1..]
        .as_chunks::<7>()
        .0
        .iter()
        .zip(h.as_chunks_mut::<4>().0)
    {
        let word = bytes.iter().fold(0u64, |w, &b| (w << 8) | u64::from(b));
        for (x, shift) in coefficients.iter_mut().zip([42, 28, 14, 0]) {
            *x = ((word >> shift) & 0x3fff) as u32;
            if *x >= Q {
                return Err(FalconError::PublicEncoding);
            }
        }
    }
    Ok(h)
}

struct Bits<'a> {
    input: &'a [u8],
    pos: usize,
}

impl Bits<'_> {
    fn bit(&mut self) -> Result<u8, FalconError> {
        let byte = self
            .input
            .get(self.pos / 8)
            .ok_or(FalconError::SignatureEncoding)?;
        let bit = (byte >> (7 - self.pos % 8)) & 1;
        self.pos += 1;
        Ok(bit)
    }
}

pub(crate) fn decode_sig(sig: &[u8], counts: &mut Counts) -> Result<[i32; N], FalconError> {
    if sig.len() != SIG_LEN || sig[0] != 0x39 {
        return Err(FalconError::SignatureEncoding);
    }
    let mut bits = Bits {
        input: &sig[41..],
        pos: 0,
    };
    let mut s2 = [0; N];
    for x in &mut s2 {
        let negative = bits.bit()? != 0;
        let mut magnitude = 0;
        for _ in 0..7 {
            magnitude = 2 * magnitude + i32::from(bits.bit()?);
        }
        while bits.bit()? == 0 {
            magnitude += 128;
            if magnitude > 2047 {
                return Err(FalconError::SignatureEncoding);
            }
        }
        if negative && magnitude == 0 {
            return Err(FalconError::SignatureEncoding);
        }
        *x = if negative { -magnitude } else { magnitude };
        counts.s2_ranges += 1;
    }
    counts.payload_bits = bits.pos;
    while bits.pos < bits.input.len() * 8 {
        if bits.bit()? != 0 {
            return Err(FalconError::SignatureEncoding);
        }
    }
    Ok(s2)
}
