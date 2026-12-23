//! Integer-only Falcon-512 verification, Round-3 padded profile.
//! The caller supplies the exact message bytes, without additional framing.
#![forbid(unsafe_code)]

mod codec;
mod poly;
mod shake;
pub mod stark_cost;

pub use shake::shake256;
use stark_cost::Counts;

pub const N: usize = 512;
pub const Q: u32 = 12_289;
pub const PK_LEN: usize = 897;
pub const SIG_LEN: usize = 666;
pub const NORM_BOUND: u64 = 34_034_726;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FalconError {
    PublicEncoding,
    SignatureEncoding,
    NormExceeded { squared_norm: u64 },
}

fn center(residue: u32) -> i32 {
    if residue > Q / 2 {
        residue as i32 - Q as i32
    } else {
        residue as i32
    }
}

fn check_norm(
    c: &[u32; N],
    product: &[u32; N],
    s2: &[i32; N],
    counts: &mut Counts,
) -> Result<(), FalconError> {
    // Even valid encodings can yield a sum larger than u32::MAX.
    let mut norm = 0u64;
    for i in 0..N {
        let s1 = center((c[i] + Q - product[i]) % Q);
        counts.s1_ranges += 1;
        for value in [s1, s2[i]] {
            norm += (value * value) as u64;
            counts.squares += 1;
            counts.accumulations += 1;
        }
    }
    counts.squared_norm = norm;
    if norm > NORM_BOUND {
        return Err(FalconError::NormExceeded { squared_norm: norm });
    }
    Ok(())
}

/// Verify and return the work performed on this exact transcript.
pub fn verify_counted(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<Counts, FalconError> {
    let mut counts = Counts::default();
    let h = codec::decode_pk(pk)?;
    let s2 = codec::decode_sig(sig, &mut counts)?;
    let c = shake::hash_to_point(&sig[1..41], msg, &mut counts);
    let product = poly::multiply(h, &s2, &mut counts);
    check_norm(&c, &product, &s2, &mut counts)?;
    Ok(counts)
}

/// Verify a canonical 897-byte public key and 666-byte padded signature.
/// The SHAKE256 transcript is the 40-byte signature nonce followed by `msg`.
pub fn verify_padded(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), FalconError> {
    verify_counted(pk, msg, sig).map(|_| ())
}

#[cfg(test)]
#[path = "../tests/components/mod.rs"]
mod components;
