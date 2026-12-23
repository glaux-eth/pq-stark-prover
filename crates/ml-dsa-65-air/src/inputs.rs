//! Deterministic verifier preprocessing. No products of A with z or c with t1
//! and no signature validity oracle are used to construct the verifier key.
use super::*;
use ml_dsa_65::{
    CHALLENGE_LEN, D, GAMMA1, K, L, N, OMEGA, Q, SIG_LEN, TAU,
    shake::{shake128, shake256},
};
use stark_core::Error;

type Poly = [i32; N];

// The reference crate exposes fixed-length XOFs. Restart with a doubled
// prefix on exhaustion so rejection sampling never silently truncates.
fn sample<T>(
    seed: &[u8],
    matrix: bool,
    mut parse: impl FnMut(&mut dyn Iterator<Item = u8>) -> Option<T>,
) -> T {
    let mut bytes = if matrix {
        shake128::<840>(seed).to_vec()
    } else {
        shake256::<136>(seed).to_vec()
    };
    loop {
        if let Some(result) = parse(&mut bytes.iter().copied()) {
            return result;
        }
        // Public rejection streams can in principle exceed any fixed prefix.
        bytes = sponge::xof(seed, if matrix { 168 } else { 136 }, bytes.len() * 2);
    }
}

fn expand_a(rho: &[u8], row: usize, col: usize) -> Poly {
    let seed = [rho, &[col as u8, row as u8]].concat();
    let mut a = sample(&seed, true, |bytes| {
        let mut p = [0; N];
        for v in &mut p {
            loop {
                let x = i32::from_le_bytes([bytes.next()?, bytes.next()?, bytes.next()? & 127, 0]);
                if x < Q {
                    *v = x;
                    break;
                }
            }
        }
        Some(p)
    });
    // ExpandA returns NTT coordinates. Convert to coefficient order once.
    let mut index = N;
    for stage in 0..8 {
        let half = 1 << stage;
        for block in a.chunks_exact_mut(2 * half) {
            index -= 1;
            let exponent = (index as u8).reverse_bits();
            let mut zeta = 1i64;
            for _ in 0..exponent {
                zeta = zeta * 1753 % i64::from(Q);
            }
            let (left, right) = block.split_at_mut(half);
            for (x, y) in left.iter_mut().zip(right) {
                let diff = *y - *x;
                *x = (*x + *y) % Q;
                *y = (zeta * i64::from(diff)).rem_euclid(i64::from(Q)) as i32;
            }
        }
    }
    a.map(|v| (i64::from(v) * 8_347_681 % i64::from(Q)) as i32)
}

fn ball(seed: &[u8]) -> Poly {
    sample(seed, false, |bytes| {
        let mut signs = [0; 8];
        for b in &mut signs {
            *b = bytes.next()?;
        }
        let signs = u64::from_le_bytes(signs);
        let mut c = [0; N];
        for (bit, i) in (N - TAU..N).enumerate() {
            let j = loop {
                let x = usize::from(bytes.next()?);
                if x <= i {
                    break x;
                }
            };
            c[i] = c[j];
            c[j] = 1 - 2 * ((signs >> bit) & 1) as i32;
        }
        Some(c)
    })
}

fn unpack(input: &[u8], width: usize) -> Poly {
    std::array::from_fn(|i| {
        (0..width).fold(0, |v, j| {
            let bit = width * i + j;
            v | (i32::from(input[bit / 8] >> (bit % 8) & 1) << j)
        })
    })
}

fn hints(sig: &Signature) -> Result<[[bool; N]; K]> {
    let data = &sig[SIG_LEN - OMEGA - K..];
    let mut h = [[false; N]; K];
    let mut start = 0;
    for (row, &end) in h.iter_mut().zip(&data[OMEGA..]) {
        let end = usize::from(end);
        if end < start || end > OMEGA || data[start..end].windows(2).any(|p| p[0] >= p[1]) {
            return Err(Error::Witness);
        }
        for &idx in &data[start..end] {
            row[usize::from(idx)] = true;
        }
        start = end;
    }
    if data[start..OMEGA].iter().any(|&v| v != 0) {
        return Err(Error::Witness);
    }
    Ok(h)
}

pub(super) fn expand(statement: &Statement<'_>) -> Result<Verification> {
    let sig = statement.signature;
    let pk = statement.pk;
    let ctx = statement.context;
    let len = u8::try_from(ctx.len()).map_err(|_| Error::Shape)?;
    let h = hints(sig)?;
    let tr = shake256::<64>(pk);
    let formatted = [tr.as_slice(), &[0, len], ctx, statement.message].concat();
    let mu = shake256::<64>(&formatted);
    let challenge = &sig[..CHALLENGE_LEN];
    let acceptance =
        shake256::<32>(&[b"ml-dsa-65-air.accept.v1".as_slice(), &tr, &mu, sig, &[1]].concat());
    let mut public: Vec<_> = [tr.as_slice(), &mu, challenge, &acceptance]
        .concat()
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&w| Fp::from(u32::from_le_bytes(w)))
        .collect();
    public.push(Fp::ONE);
    let (mut fixed, start) = sponge::schedule(pk, &formatted);
    fixed[ONE].fill(Fp::ONE);
    for (col, &v) in fixed[PUBLIC..PUBLIC + PUBLIC_LEN].iter_mut().zip(&public) {
        col.fill(v);
    }

    let mut rhs = [[0; N]; L + 1];
    for (poly, chunk) in rhs
        .iter_mut()
        .zip(sig[CHALLENGE_LEN..].as_chunks::<640>().0)
    {
        *poly = unpack(chunk, 20).map(|v| GAMMA1 - v);
    }
    rhs[L] = ball(challenge);
    for (i, hints) in h.iter().enumerate() {
        let lhs = std::array::from_fn(|j| {
            if j < L {
                expand_a(&pk[..32], i, j)
            } else {
                let offset = 32 + i * 320;
                unpack(&pk[offset..offset + 320], 10).map(|v| -(v << D))
            }
        });
        arithmetic::set_poly(&mut fixed, start, i, &lhs, &rhs, hints);
    }
    Ok(Verification {
        fixed,
        public,
        start,
    })
}
