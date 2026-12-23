use super::{
    ETA, GAMMA1, K, L, N, Q, TAU,
    codec::unpack,
    poly::{Matrix, Poly},
    shake::Xof,
    stark_cost::Counts,
};

pub fn expand_a(rho: &[u8; 32], ops: &mut Counts) -> Matrix {
    std::array::from_fn(|row| {
        std::array::from_fn(|col| {
            let mut x = Xof::<168>::new(&[rho, &[col as u8, row as u8]]);
            let poly = std::array::from_fn(|_| {
                loop {
                    let [a, b, c] = x.read();
                    let v = i32::from_le_bytes([a, b, c & 127, 0]);
                    ops.matrix_candidates += 1;
                    if v < Q {
                        break v;
                    }
                }
            });
            ops.expand_a += x.permutations;
            poly
        })
    })
}

pub fn expand_s(seed: &[u8; 64]) -> ([Poly; L], [Poly; K]) {
    let sample = |i: usize| {
        let mut x = Xof::<136>::new(&[seed, &(i as u16).to_le_bytes()]);
        let mut p = [0; N];
        let mut pos = 0;
        loop {
            let b = x.byte();
            for v in [b & 15, b >> 4] {
                if v <= 8 {
                    p[pos] = ETA - i32::from(v);
                    pos += 1;
                    if pos == N {
                        return p;
                    }
                }
            }
        }
    };
    (
        std::array::from_fn(sample),
        std::array::from_fn(|i| sample(L + i)),
    )
}

pub fn expand_mask(seed: &[u8; 64], nonce: u16) -> [Poly; L] {
    std::array::from_fn(|i| {
        let mut x = Xof::<136>::new(&[seed, &(nonce + i as u16).to_le_bytes()]);
        unpack(&x.read::<640>(), 20, Some(GAMMA1))
    })
}

pub fn sample_in_ball(seed: &[u8; 48], ops: &mut Counts) -> Poly {
    let mut x = Xof::<136>::new(&[seed]);
    let signs = u64::from_le_bytes(x.read());
    let mut c = [0; N];
    for (bit, i) in (N - TAU..N).enumerate() {
        let j = loop {
            let j = x.byte() as usize;
            ops.ball_candidates += 1;
            if j <= i {
                break j;
            }
        };
        c[i] = c[j];
        c[j] = if (signs >> bit) & 1 == 0 { 1 } else { -1 };
    }
    ops.sample_in_ball += x.permutations;
    c
}
