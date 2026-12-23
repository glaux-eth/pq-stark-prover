//! FIPS 204 ML-DSA-65, pure mode. Variable-time reference code for testing
//! and trace sizing. Use fresh, uniformly random seeds for independent keys.
//! This implementation provides no side-channel protection or memory erasure.
#![forbid(unsafe_code)]

mod codec;
mod poly;
mod sample;
pub mod shake;
pub mod stark_cost;

use codec::{decode_hints, encode_hints, pack, unpack, w1_encode};
use poly::{
    Poly, centered, high_bits, inverse, low_bits, make_hint, mat_vec, ntt, pointwise, power2round,
    use_hint,
};
use sample::{expand_a, expand_mask, expand_s, sample_in_ball};
use shake::{hash, shake256};
use stark_cost::Counts;

pub const Q: i32 = 8_380_417;
pub const N: usize = 256;
pub const K: usize = 6;
pub const L: usize = 5;
pub const D: usize = 13;
pub const ETA: i32 = 4;
pub const TAU: usize = 49;
pub const BETA: i32 = ETA * TAU as i32;
pub const GAMMA1: i32 = 1 << 19;
pub const GAMMA2: i32 = (Q - 1) / 32;
pub const OMEGA: usize = 55;
pub const PK_LEN: usize = 1952;
pub const SK_LEN: usize = 4032;
pub const SIG_LEN: usize = 3309;
pub const CHALLENGE_LEN: usize = 48;
const HINT_START: usize = CHALLENGE_LEN + L * 640;
pub type PublicKey = [u8; PK_LEN];
pub type Signature = [u8; SIG_LEN];

pub struct SecretKey {
    rho: [u8; 32],
    key: [u8; 32],
    tr: [u8; 64],
    s1: [Poly; L],
    s2: [Poly; K],
    t0: [Poly; K],
}

impl SecretKey {
    /// FIPS 204 skEncode.
    pub fn to_bytes(&self) -> [u8; SK_LEN] {
        let mut out = [0; SK_LEN];
        out[..32].copy_from_slice(&self.rho);
        out[32..64].copy_from_slice(&self.key);
        out[64..128].copy_from_slice(&self.tr);
        let (small, low) = out[128..].split_at_mut((L + K) * 128);
        for (p, chunk) in self
            .s1
            .iter()
            .chain(&self.s2)
            .zip(small.as_chunks_mut::<128>().0.iter_mut())
        {
            pack(p, 4, Some(ETA), chunk);
        }
        for (p, chunk) in self.t0.iter().zip(low.as_chunks_mut::<416>().0.iter_mut()) {
            pack(p, D, Some(1 << (D - 1)), chunk);
        }
        out
    }

    /// Decode a trusted key, rejecting noncanonical small coefficients.
    /// The caller is responsible for key integrity.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SK_LEN {
            return None;
        }
        let (small, low) = bytes[128..].split_at((L + K) * 128);
        let mut polys = small
            .as_chunks::<128>()
            .0
            .iter()
            .map(|p| unpack(p, 4, Some(ETA)));
        let s1: [Poly; L] = std::array::from_fn(|_| polys.next().unwrap());
        let s2: [Poly; K] = std::array::from_fn(|_| polys.next().unwrap());
        if s1.iter().chain(&s2).flatten().any(|v| v.abs() > ETA) {
            return None;
        }
        let t0 =
            std::array::from_fn(|i| unpack(&low[i * 416..(i + 1) * 416], D, Some(1 << (D - 1))));
        Some(Self {
            rho: bytes[..32].try_into().ok()?,
            key: bytes[32..64].try_into().ok()?,
            tr: bytes[64..128].try_into().ok()?,
            s1,
            s2,
            t0,
        })
    }
}

/// KeyGen with caller-supplied randomness.
pub fn keygen(seed: &[u8; 32]) -> (PublicKey, SecretKey) {
    keygen_internal(seed)
}

/// FIPS 204 Algorithm 6.
pub fn keygen_internal(xi: &[u8; 32]) -> (PublicKey, SecretKey) {
    let expanded = hash::<128>(&[xi, &[K as u8, L as u8]], &mut 0);
    let rho = expanded[..32].try_into().unwrap();
    let key = expanded[96..].try_into().unwrap();
    let (s1, s2) = expand_s(expanded[32..96].try_into().unwrap());
    let mut ops = Counts::default();
    let a = expand_a(&rho, &mut ops);
    let az = mat_vec(&a, s1, &mut ops);
    let mut pk = [0; PK_LEN];
    pk[..32].copy_from_slice(&rho);
    let mut t0 = [[0; N]; K];
    for (i, chunk) in pk[32..].as_chunks_mut::<320>().0.iter_mut().enumerate() {
        let t = inverse(az[i], &mut ops);
        let t1 = std::array::from_fn(|j| {
            let (hi, lo) = power2round((t[j] + s2[i][j]).rem_euclid(Q));
            t0[i][j] = lo;
            hi
        });
        pack(&t1, 10, None, chunk);
    }
    let tr = shake256(&pk);
    (
        pk,
        SecretKey {
            rho,
            key,
            tr,
            s1,
            s2,
            t0,
        },
    )
}

fn digest(tr: &[u8; 64], message: &[u8], ctx: &[u8], ops: &mut Counts) -> Option<[u8; 64]> {
    let len = u8::try_from(ctx.len()).ok()?;
    Some(hash(&[tr, &[0, len], ctx, message], &mut ops.mu))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    ContextTooLong,
    NonceExhausted,
}

/// Deterministic pure ML-DSA.Sign, with rnd = 0^32.
pub fn sign(sk: &SecretKey, message: &[u8], ctx: &[u8]) -> Result<Signature, SignError> {
    let mut ops = Counts::default();
    let mu = digest(&sk.tr, message, ctx, &mut ops).ok_or(SignError::ContextTooLong)?;
    let seed = hash::<64>(&[&sk.key, &[0; 32], &mu], &mut 0);
    let a = expand_a(&sk.rho, &mut ops);
    let s1 = sk.s1.map(|p| ntt(p, &mut ops));
    let s2 = sk.s2.map(|p| ntt(p, &mut ops));
    let t0 = sk.t0.map(|p| ntt(p, &mut ops));

    // Each attempt consumes L consecutive two-byte counters, without wraparound.
    'attempt: for nonce in (0..=u16::MAX - (L - 1) as u16).step_by(L) {
        let y = expand_mask(&seed, nonce);
        let w = mat_vec(&a, y, &mut ops).map(|p| inverse(p, &mut ops));
        let high = w.map(|p| p.map(high_bits));
        let challenge = hash(&[&mu, &w1_encode(&high)], &mut 0);
        let c = ntt(sample_in_ball(&challenge, &mut ops), &mut ops);
        let mut product = |p: &Poly| inverse(pointwise(&c, p, &mut ops), &mut ops);
        let mut sig = [0; SIG_LEN];
        sig[..CHALLENGE_LEN].copy_from_slice(&challenge);
        for (i, chunk) in sig[CHALLENGE_LEN..HINT_START]
            .as_chunks_mut::<640>()
            .0
            .iter_mut()
            .enumerate()
        {
            let cs1 = product(&s1[i]);
            let z: Poly = std::array::from_fn(|j| centered(y[i][j] + cs1[j]));
            if z.iter().any(|x| x.abs() >= GAMMA1 - BETA) {
                continue 'attempt;
            }
            pack(&z, 20, Some(GAMMA1), chunk);
        }
        let mut hints = [[false; N]; K];
        let mut weight = 0;
        for i in 0..K {
            let cs2 = product(&s2[i]);
            let ct0 = product(&t0[i]);
            for j in 0..N {
                let r = w[i][j] - cs2[j];
                let t = centered(ct0[j]);
                if low_bits(r).abs() >= GAMMA2 - BETA || t.abs() >= GAMMA2 {
                    continue 'attempt;
                }
                hints[i][j] = make_hint(-t, r + t);
                weight += usize::from(hints[i][j]);
            }
        }
        if weight <= OMEGA {
            encode_hints(&hints, &mut sig[HINT_START..]);
            return Ok(sig);
        }
    }
    Err(SignError::NonceExhausted)
}

/// Pure ML-DSA.Verify. Returns false on malformed inputs.
pub fn verify(pk: &[u8], message: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    verify_counted(pk, message, ctx, sig).is_some()
}

fn decode_response(sig: &[u8], ops: &mut Counts) -> Option<[Poly; L]> {
    let z = std::array::from_fn(|i| {
        let start = CHALLENGE_LEN + i * 640;
        unpack(&sig[start..start + 640], 20, Some(GAMMA1))
    });
    for x in z.iter().flatten() {
        ops.range_checks += 1;
        if x.abs() >= GAMMA1 - BETA {
            return None;
        }
    }
    Some(z)
}

/// Return counters only when verification succeeds.
pub fn verify_counted(pk: &[u8], message: &[u8], ctx: &[u8], sig: &[u8]) -> Option<Counts> {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN || ctx.len() > 255 {
        return None;
    }
    let mut ops = Counts::default();
    let hints = decode_hints(&sig[HINT_START..])?;
    let z = decode_response(sig, &mut ops)?;
    let tr = hash(&[pk], &mut ops.tr);
    let mu = digest(&tr, message, ctx, &mut ops)?;
    let challenge = sig[..CHALLENGE_LEN].try_into().ok()?;
    let c = ntt(sample_in_ball(challenge, &mut ops), &mut ops);
    let matrix = expand_a(pk[..32].try_into().ok()?, &mut ops);
    let az = mat_vec(&matrix, z, &mut ops);
    let mut w1 = [[0; N]; K];
    for (i, chunk) in pk[32..].as_chunks::<320>().0.iter().enumerate() {
        let scaled = unpack(chunk, 10, None).map(|x| {
            ops.t1_scales += 1;
            x << D
        });
        let t = ntt(scaled, &mut ops);
        let ct = pointwise(&c, &t, &mut ops);
        let diff = std::array::from_fn(|j| {
            ops.subtractions += 1;
            (az[i][j] - ct[j]).rem_euclid(Q)
        });
        let w = inverse(diff, &mut ops);
        w1[i] = std::array::from_fn(|j| {
            ops.use_hint += 1;
            ops.hint_weight += usize::from(hints[i][j]);
            use_hint(hints[i][j], w[j])
        });
    }
    let expected = hash::<CHALLENGE_LEN>(&[&mu, &w1_encode(&w1)], &mut ops.c_tilde);
    (expected == *challenge).then_some(ops)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_bound_before_challenge_check() {
        let mut sig = [0; SIG_LEN];
        for sign in [-1, 1] {
            for delta in [-1, 0, 1] {
                let z = sign * (GAMMA1 - BETA + delta);
                for chunk in sig[CHALLENGE_LEN..HINT_START].as_chunks_mut::<640>().0 {
                    pack(&[z; N], 20, Some(GAMMA1), chunk);
                }
                assert_eq!(
                    decode_response(&sig, &mut Counts::default()).is_some(),
                    delta < 0
                );
            }
        }
    }

    #[test]
    fn full_hint_budget_and_per_polynomial_order() {
        let mut bytes = [0; OMEGA + K];
        // Index zero can recur across polynomials. Exactly omega entries are valid.
        bytes[OMEGA..].fill(OMEGA as u8);
        bytes[OMEGA] = 1;
        for (i, byte) in bytes[1..OMEGA].iter_mut().enumerate() {
            *byte = i as u8;
        }
        let hints = decode_hints(&bytes).unwrap();
        assert_eq!(hints.iter().flatten().filter(|&&b| b).count(), OMEGA);
        let mut encoded = [0; OMEGA + K];
        encode_hints(&hints, &mut encoded);
        assert_eq!(encoded, bytes);
        bytes[2] = 0;
        assert!(decode_hints(&bytes).is_none());
    }
}
