//! Distinct verifying triples over one caller-chosen message, for tests only.
//!
//! There is no Falcon signer in this repository. Sampling short `s1`, `s2` and
//! solving `h = (c - s1) / s2` gives a pair that `falcon_512::verify_padded`
//! accepts, but `h` depends on the message and has no NTRU trapdoor. Such a key
//! signs nothing else and must never be enrolled in a real roster.
use super::*;

const ROOT: u32 = 49;

fn power(mut x: u32, mut e: u32) -> u32 {
    let mut y = 1;
    while e > 0 {
        if e & 1 == 1 {
            y = y * x % Q;
        }
        x = x * x % Q;
        e >>= 1;
    }
    y
}

/// Evaluate at the odd powers of a 1024th root of unity, in natural order.
fn evaluate(a: &[u32; N]) -> [u32; N] {
    core::array::from_fn(|j| {
        let x = power(ROOT, 2 * j as u32 + 1);
        a.iter().rev().fold(0, |v, &c| (v * x + c) % Q)
    })
}

fn interpolate(values: &[u32; N]) -> [u32; N] {
    let scale = power(N as u32, Q - 2);
    core::array::from_fn(|i| {
        let step = power(ROOT, (1024 - 2 * i as u32) % 1024);
        let first = power(ROOT, (1024 - i as u32) % 1024);
        // sum_j v_j root^(-(2j + 1) i)
        values.iter().rev().fold(0, |v, &x| (v * step + x) % Q) * first % Q * scale % Q
    })
}

fn stream(input: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    falcon_512::shake256(input, &mut out);
    out
}

fn pack(bits: impl Iterator<Item = bool>, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    for (i, bit) in bits.enumerate() {
        out[i / 8] |= u8::from(bit) << (7 - i % 8);
    }
    out
}

/// Return the packed public key and the 666-byte padded signature.
pub fn sign(seed: u64, message: &Word) -> (Vec<u8>, Vec<u8>) {
    for attempt in 0u32.. {
        let mut input = b"falcon-512-recursion synthetic fixture".to_vec();
        input.extend(seed.to_be_bytes());
        input.extend(attempt.to_be_bytes());
        input.extend(message);
        let random = stream(&input, 40 + 2 * N);
        let (salt, short) = random.split_at(40);
        // Magnitudes below 64 keep the norm and the 4,608-bit payload in bounds.
        let short: Vec<i32> = short.iter().map(|&b| i32::from(b & 127) - 63).collect();
        let residue = |x: i32| x.rem_euclid(Q as i32) as u32;
        let s2: [u32; N] = core::array::from_fn(|i| residue(short[N + i]));
        let divisor = evaluate(&s2);
        if divisor.contains(&0) {
            continue;
        }
        let mut draws = stream(&[salt, message].concat(), 136 * schedule::BLOCKS)
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&b| u32::from(u16::from_be_bytes(b)))
            .filter(|&v| v < 5 * Q)
            .collect::<Vec<_>>()
            .into_iter();
        let target: [u32; N] =
            core::array::from_fn(|i| (draws.next().unwrap() % Q + residue(-short[i])) % Q);
        let mut quotient = evaluate(&target);
        for (x, d) in quotient.iter_mut().zip(divisor) {
            *x = *x * power(d, Q - 2) % Q;
        }
        let h = interpolate(&quotient);

        let mut pk = vec![9];
        pk.extend(pack(
            h.iter()
                .flat_map(|&x| (0..14).rev().map(move |i| (x >> i) & 1 == 1)),
            PK_LEN - 1,
        ));
        let mut sig = vec![0x39];
        sig.extend(salt);
        sig.extend(pack(
            short[N..].iter().flat_map(|&x| {
                let magnitude = x.unsigned_abs();
                core::iter::once(x < 0)
                    .chain((0..7).rev().map(move |i| (magnitude >> i) & 1 == 1))
                    .chain([true])
            }),
            SIG_LEN - 41,
        ));
        return (pk, sig);
    }
    unreachable!()
}
