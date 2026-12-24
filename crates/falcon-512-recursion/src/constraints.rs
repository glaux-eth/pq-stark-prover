use super::*;
use schedule::{POS, RHO};

// Theta columns, boolean rate bits, state, draw queue.
const SPONGE: usize = 640 + RATE + 1600 + WORDS;
// Canonical key words, both paddings, message and commitment limbs.
const BINDING: usize = 2 * WORDS + (WORDS - TAIL) + 12;
// Three flags, two range pairs, division, rejection and consumption, signed magnitude, quotient.
const DRAW: usize = 3 + 2 * (1 + 28) + 2 + 2 + 11 + 21;
// Three counters with terminal targets, their slack bits and the ring accumulators.
pub(crate) const TOTAL: usize = SPONGE + BINDING + DRAW + 2 * 3 + 26 + 9 + AUX_COLS + 1;

/// Exclusive or of two values already constrained to be boolean. The square
/// takes half the operations of `a + b - 2ab` in the recursive verifier.
fn xor<F: Field>(a: F, b: F) -> F {
    let d = a - b;
    d * d
}

/// Most significant bit first.
fn pack<F: Field>(bits: impl IntoIterator<Item = F>) -> F {
    bits.into_iter().reduce(|v, b| v + v + b).unwrap()
}

fn little<F: Field>(bits: &[F]) -> F {
    pack(bits.iter().rev().copied())
}

/// State bits of one big-endian 16-bit word, most significant first.
fn word_bits(word: usize) -> [usize; 16] {
    core::array::from_fn(|k| 16 * word + if k < 8 { 7 - k } else { 23 - k })
}

/// Difference of two states read as a big-endian word. Returns the top four
/// bits, the low twelve bits and the word.
fn absorbed<F: Field>(a: &[F], n: &[F], word: usize) -> ([F; 4], F, F) {
    let bits = word_bits(word).map(|i| xor(n[i], a[i]));
    let high = core::array::from_fn(|i| bits[i]);
    let low = pack(bits[4..].iter().copied());
    (high, low, pack(high) * F::lift(fp(4096)) + low)
}

fn limb<F: Field>(words: &[F], i: usize) -> F {
    if i == 5 {
        return words[15];
    }
    words[3 * i] * F::lift(fp(1 << 32)) + words[3 * i + 1] * F::lift(fp(1 << 16)) + words[3 * i + 2]
}

/// Evaluate the key accumulator after 36 and after 68 absorbed words.
pub(crate) fn absorb_key<F: Field>(a: &[F], n: &[F], acc: F, tau: F) -> [F; 2] {
    let mut value = acc;
    let mut tail = acc;
    for word in 0..WORDS {
        value = value * tau + absorbed(a, n, word).2;
        if word + 1 == TAIL {
            tail = value;
        }
    }
    [tail, value]
}

/// Values carried by one draw.
pub(crate) struct Draw<F> {
    pub c: F,
    pub s1: F,
    pub s2: F,
    /// Integer coefficient of `s2 h` reduced modulo `X^512 + 1`.
    pub product: F,
}

impl<F: Field> Draw<F> {
    pub fn new(d: &[F]) -> Self {
        let k = |v| F::lift(fp(v));
        let c = little(&d[C_BITS..C_SLACK]);
        let s1 = little(&d[S1_BITS..S1_SLACK]) - k(u64::from(S1_BOUND));
        let s2 = little(&d[MAG..QUOTIENT]) * (k(1) - d[SIGN] - d[SIGN]);
        let quotient = little(&d[QUOTIENT..CARRY]) - k(1 << 20);
        Self {
            c,
            s1,
            s2,
            product: c - s1 + k(u64::from(Q)) * quotient,
        }
    }

    /// Reversed, `X s2* h* = X^512 p* + (X^512 + 1) u*` where `u` is the high
    /// half of the integer product. The identity itself forces `u_511 = 0`.
    pub fn rhs(&self, carry: F, tau512: F) -> F {
        tau512 * (self.product + carry) + carry
    }
}

pub fn eval_symbolic<F: Field>(
    a: &[F],
    n: &[F],
    public: &[F; PUBLIC],
    [tau, _]: [F; 2],
    mut emit: impl FnMut(F),
) {
    let k = |v| F::lift(fp(v));
    let one = k(1);
    let fixed = &a[MAIN_COLS..MAIN_COLS + FIXED_COLS];
    let acc = &a[MAIN_COLS + FIXED_COLS..];

    // Theta. Rate bits are free only while absorbing and are always boolean.
    // The remaining bits follow from the zero state at the first row.
    let mut b = [F::default(); 1600];
    for x in 0..5 {
        for z in 0..64 {
            let i = 64 * x + z;
            let at = |y: usize| a[i + 320 * y];
            let parity = xor(xor(xor(at(0), at(1)), xor(at(2), at(3))), at(4));
            emit(a[PARITY + i] - parity);
            let left = a[PARITY + 64 * ((x + 4) % 5) + z];
            let right = a[PARITY + 64 * ((x + 1) % 5) + (z + 63) % 64];
            emit(a[DELTA + i] - xor(left, right));
            for y in 0..5 {
                let src = x + 5 * y;
                let dest = y + 5 * ((2 * x + 3 * y) % 5);
                b[64 * dest + (z + RHO[src]) % 64] = xor(a[64 * src + z], a[DELTA + i]);
            }
        }
    }
    for &bit in &a[..RATE] {
        emit(bit * (bit - one));
    }
    let key = fixed[KEY] + fixed[KEY_LAST];
    let free = key + fixed[SHAKE];
    let settled = one - free;
    let capacity = fixed[HOLD] + free;
    for i in 0..1600 {
        let at = |lane: usize| b[i / 320 * 320 + (i + 64 * lane) % 320];
        let chi = at(0) + (one - at(1)) * at(2) * (one - at(0) - at(0));
        let mut out = fixed[ROUND] * chi;
        if let Some(j) = POS.iter().position(|&p| p == i) {
            out = out + fixed[RC + j] * (one - chi - chi);
        }
        emit(if i < RATE {
            settled * n[i] - out - fixed[HOLD] * a[i]
        } else {
            n[i] - out - capacity * a[i]
        });
    }

    let state: [F; WORDS] = core::array::from_fn(|t| pack(word_bits(t).map(|i| a[i])));
    for (i, &word) in state.iter().enumerate() {
        emit(if i + 1 == WORDS {
            n[QUEUE + i] - fixed[LOAD] * word
        } else {
            let shifted = a[QUEUE + i + 1];
            n[QUEUE + i] - shifted - fixed[LOAD] * (word - shifted)
        });
    }

    // Absorbed words. A coefficient is below q = 0x3001 exactly when its top
    // two bits vanish and bits 13 and 12 are not both set beside a low bit.
    let mut words = [F::default(); WORDS];
    let mut key_acc = acc[ACC_KEY];
    let mut key_tail = key_acc;
    for (t, word) in words.iter_mut().enumerate() {
        let (high, low, value) = absorbed(a, n, t);
        let gate = if t < TAIL { key } else { fixed[KEY] };
        emit(gate * (high[0] + high[1]));
        emit(gate * high[2] * high[3] * low);
        key_acc = key_acc * tau + value;
        if t + 1 == TAIL {
            key_tail = key_acc;
        }
        *word = value;
    }
    let padded = fixed[SHAKE] + fixed[KEY_LAST];
    for (t, &word) in words.iter().enumerate().skip(TAIL) {
        emit(match t {
            TAIL => fixed[SHAKE] * (word - k(0x1f00)) + fixed[KEY_LAST] * (word - k(0x0100)),
            _ if t + 1 == WORDS => padded * (word - k(0x0080)),
            _ => padded * word,
        });
    }
    for i in 0..6 {
        emit(fixed[KEY_OUT] * (limb(&state, i) - public[i]));
        emit(fixed[SHAKE] * (limb(&words[MESSAGE..TAIL], i) - public[6 + i]));
    }

    // Rejection sampling. The raw draw is a 16-bit word, so c < q and a
    // quotient in 0..=5 determine both. A quotient of five is rejected.
    let d = &a[LANE..LANE + LANE_COLS];
    let (take, reject) = (d[TAKE], d[REJECT]);
    for &bit in d[TAKE..C_BITS].iter().chain(&d[C_BITS..CARRY]) {
        emit(bit * (bit - one));
    }
    let draw = Draw::new(d);
    let span = k(u64::from(Q - 1));
    emit(draw.c + little(&d[C_SLACK..S1_BITS]) - span);
    emit(draw.s1 + k(u64::from(S1_BOUND)) + little(&d[S1_SLACK..MAG]) - span);
    let quotient = (a[QUEUE] - draw.c) * F::lift(fp(u64::from(Q)).inv().unwrap());
    emit(reject * (quotient - k(5)));
    emit((1..5).fold((one - reject) * quotient, |v, i| v * (quotient - k(i))));
    // An accepted draw must be consumed until the count reaches N. The
    // terminal equality then prevents further increments.
    let target = k(N as u64);
    emit(take * (one - fixed[SAMPLE] + reject));
    emit((fixed[SAMPLE] * (one - reject) - take) * (target - a[COUNT]));

    let open = one - fixed[LAST];
    let unary = little(&d[MAG + 7..QUOTIENT]);
    for (col, step, goal) in [
        (COUNT, take, target),
        (
            NORM,
            take * (draw.s1 * draw.s1 + draw.s2 * draw.s2),
            k(NORM_BOUND) - little(&a[NORM_SLACK..LEN_SLACK]),
        ),
        (
            LENGTH,
            take * (k(9) + unary),
            k(MAX_PAYLOAD_BITS) - little(&a[LEN_SLACK..MAIN_COLS]),
        ),
    ] {
        emit(n[col] - open * (a[col] + step));
        emit(fixed[LAST] * (a[col] - goal));
    }
    for &bit in &a[NORM_SLACK..MAIN_COLS] {
        emit(bit * (bit - one));
    }

    let tau512 = (0..9).fold(tau, |v, _| v * v);
    let push = |j: usize, value: F| acc[j] + take * (acc[j] * tau + value - acc[j]);
    let absorbed_key = acc[ACC_KEY]
        + fixed[KEY] * (key_acc - acc[ACC_KEY])
        + fixed[KEY_LAST] * (key_tail - acc[ACC_KEY]);
    for (j, value) in [
        push(ACC_S2, draw.s2),
        absorbed_key,
        push(ACC_RHS, draw.rhs(d[CARRY], tau512)),
    ]
    .into_iter()
    .enumerate()
    {
        emit(n[SHIFTED + j] - open * value);
    }
    emit(fixed[LAST] * (tau * acc[ACC_S2] * acc[ACC_KEY] - acc[ACC_RHS]));
}
