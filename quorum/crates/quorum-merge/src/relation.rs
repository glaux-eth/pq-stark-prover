use super::*;

/// Residuals emitted by [`eval`]. The L2 wrap replaces exactly this block.
pub const COUNT: usize = 243;

/// A slot hashes the prior chaining value and the exact same public blocks
/// consumed by the verifier. Carry resets only at the cyclic trace boundary.
pub fn eval<F: Field>(depth: u8, f: &Frame<'_, F>, s: &[F], p: &[F], emit: &mut impl FnMut(F)) {
    let c = f.current;
    let v = &c[130..136];
    let a = &c[CARRY..BITS];
    let n = &f.next[29..NEXT_AUX];
    let k = |v| F::lift(fp(v));
    let one = k(1);
    let slot = c[174];
    let first = (one - slot) * (k(2) - slot) * (k(3) - slot) * F::lift(fp(6).inv().unwrap());
    let last = slot * (slot - one) * (slot - k(2)) * F::lift(fp(6).inv().unwrap());
    let reset = last * s[END];
    let block = &s[PUBLIC..];
    let base = k(u64::from(depth == 1));
    // A half-full base has two canonical zero slots. Higher levels always
    // verify four nonempty proofs, even for odd binary roster depths.
    let half = base * (k(4) - p[19]) * F::lift(fp(2).inv().unwrap());
    let second = slot * (slot - k(2)) * (slot - k(3)) * F::lift(fp(2).inv().unwrap());
    let active = one - half * (one - first - second);
    let endpoint = last + half * (second - last);
    emit(half * (one - half));
    emit(p[22]);
    emit(p[23]);
    for &bit in &c[BITS..MAIN_WIDTH] {
        emit(bit * (bit - one))
    }
    for i in 0..6 {
        emit(s[START] * (c[i] - a[i]));
        emit(s[START] * (c[6 + i] - k(if i == 0 { TAG.into() } else { 0 })));
        emit(n[i] - a[i] - s[FINISH] * (c[118 + i] - a[i]) + reset * a[i]);
        emit(first * s[START] * a[i]);
        emit(last * s[FINISH] * (c[118 + i] - p[96 + i]));
        emit(base * block[16] * v[i]);
        for j in 0..3 {
            emit(block[j] * (v[i] - p[6 * j + i]))
        }
    }
    let meta = block[3];
    emit(meta * (v[0] - p[18]));
    emit(meta * (v[3] + one - p[21]));
    emit(meta * (v[3] - k(u64::from(depth - 1))));
    emit(meta * v[4]);
    emit(meta * v[5]);
    emit(meta * base * (v[1] - active));
    emit(meta * base * (v[2] - pack(&c[BITS..BITS + 32])));
    emit(meta * base * (v[2] * c[173] - active));
    emit(meta * (one - active) * v[2]);
    for j in 0..2 {
        emit(first * s[START] * a[18 + j]);
        emit(n[18 + j] - a[18 + j] - meta * v[1 + j] + reset * a[18 + j]);
        emit(reset * (a[18 + j] - p[19 + j]));
    }
    // Subtract previous.max and an initial one, starting with the low limb.
    // A final borrow means overlap (including equality). In the first slot
    // this also rules out the all-zero ID. A base record is a singleton.
    let mut limb = F::default();
    let mut previous = F::default();
    for j in 0..12 {
        let flag = block[4 + j];
        let old = a[6 + j];
        limb = limb + flag;
        previous = previous + flag * old;
        emit(first * s[START] * old);
        emit(n[6 + j] - old - flag * (v[1] - old) + reset * old);
        emit(first * flag * (v[0] - p[24 + 6 * j]));
        emit(endpoint * flag * (v[1] - p[25 + 6 * j]));
        for i in 2..6 {
            emit(flag * p[24 + 6 * j + i])
        }
    }
    for &x in &v[2..] {
        emit(limb * x)
    }
    emit(limb * (v[0] - pack(&c[BITS..BITS + 32])));
    emit(limb * (one - active) * v[0]);
    emit(limb * base * (v[0] - v[1]));
    emit(
        limb * (v[0] - a[20] + k(1 << 32) * c[169] - pack(&c[BITS + 32..MAIN_WIDTH]))
            - active * previous,
    );
    emit(c[169] * (one - c[169]));
    emit(n[20] - a[20] - limb * (c[169] - a[20]) - meta * (active - a[20]));
    emit(block[15] * c[169]);
}
