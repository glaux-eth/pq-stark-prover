use super::*;
use constraints::{external, rounds};

const Z: Fp = Fp::ZERO;
const ONE: Fp = Fp::ONE;
type State = [Fp; 8];

/// Convenience entry point for validated witnesses.
pub fn build_batch_trace(slots: &[SignatureWitness]) -> Trace {
    try_build_batch_trace(slots).expect("nonempty batch of valid signatures")
}
pub fn try_build_batch_trace(slots: &[SignatureWitness]) -> Option<Trace> {
    let last = slots.last()?;
    let mut trace = Trace {
        rows: Vec::with_capacity(SLOT.checked_mul(slots.len().next_power_of_two())?),
    };
    let cfg = AirConfig::default();
    let rc = core::array::from_fn(|i| cfg.constants(TWO_ADIC_GENERATORS[5].pow(i as u64)));
    for i in 0..slots.len().next_power_of_two() {
        let slot = slots.get(i).unwrap_or(last);
        let (pk, msg) = &slot.public;
        let inputs = pq_sig::verification_inputs(pk, msg, &slot.signature).ok()?;
        let mut r = [Z; WIDTH];
        r[8..20].copy_from_slice(&public_words(&slot.public));
        Writer {
            rows: &mut trace.rows,
            rc: &rc,
            r,
        }
        .slot(&inputs);
    }
    Some(trace)
}
struct Writer<'a> {
    rows: &'a mut Vec<Row<Fp>>,
    rc: &'a [[Fp; 9]; 32],
    r: Row<Fp>,
}
fn inverse(hi: Fp) -> Fp {
    (hi - fp(0xffff_ffff)).inv().unwrap_or(Z)
}

/// Poseidon input, intermediate states and output in AIR row order.
pub fn permutation_rows(input: State, rc: &[[Fp; 9]; 32]) -> [State; 32] {
    let mut result = [[Z; 8]; 32];
    result[0] = input;
    result[1] = external(input);
    for j in 1..31 {
        let (full, partial) = rounds(result[j], &rc[j]);
        result[j + 1] = if (5..=26).contains(&j) { partial } else { full };
    }
    result
}
impl Writer<'_> {
    fn block(&mut self, s: State) -> State {
        let states = permutation_rows(s, self.rc);
        for state in &states {
            self.r[..8].copy_from_slice(state);
            self.rows.push(self.r);
        }
        states[31]
    }
    fn decode(&mut self, out: State) {
        let words = out.map(Fp::as_u64);
        let tree = (words[2] >> 48 & 4095) | ((words[3] & ((1 << 42) - 1)) << 12);
        let key = (words[3] >> 42) & 511;
        let packed = [
            words[0] & ((1 << 60) - 1),
            words[1] & ((1 << 60) - 1),
            words[2] & ((1 << 36) - 1),
        ];
        let offset = self.rows.len() - 32;
        for (k, r) in self.rows[offset..].iter_mut().enumerate() {
            let bits = 2 * k + 2;
            let mask = u64::MAX >> (64 - bits);
            for (i, &word) in words[..4].iter().enumerate() {
                r[37 + 2 * i] = fp((word >> (bits - 2)) & 1);
                r[38 + 2 * i] = fp((word >> (bits - 1)) & 1);
                r[45 + i] = fp(word & mask & 0xffff_ffff);
                r[49 + i] = fp((word & mask) >> 32);
                if k == 31 {
                    r[58 + i] = inverse(r[49 + i]);
                }
            }
            for i in 0..3 {
                r[53 + i] = fp(packed[i] & mask);
            }
            r[56] =
                fp(((words[2] & mask) >> 48 & 4095) | ((words[3] & mask & ((1 << 42) - 1)) << 12));
            r[57] = fp(((words[3] & mask) >> 42) & 511);
        }
        self.r[20] = fp(tree);
        self.r[21] = fp(key);
        self.r[24..27].copy_from_slice(&packed.map(fp));
    }
    fn sponge(&mut self, tag: u64) {
        self.r[29..33].fill(Z);
        self.r.copy_within(8..10, 33);
        self.r[35] = fp(tag + (self.r[21].as_u64() << 32));
        self.r[36] = self.r[20];
    }
    fn path(&mut self, path: &[State]) -> State {
        let mut out = [Z; 8];
        for &s in path {
            let j = self.r[22].as_u64();
            self.r[23] = fp(j & 1);
            self.r[22] = fp(j >> 1);
            out = self.block(s);
        }
        out
    }
    fn slot(&mut self, v: &[State]) {
        for &s in &v[..3] {
            self.block(s);
        }
        let out = self.block(v[3]);
        self.decode(out);
        self.sponge(4 << 56);
        for t in 0..13 {
            let q = &mut self.r[24 + t / 5];
            let j = q.as_u64();
            *q = fp(j >> 12);
            self.r[22] = fp(j & 4095);
            let start = 4 + 13 * t;
            self.block(v[start]);
            let root = self.path(&v[start + 1..start + 13]);
            if t % 2 == 0 && t != 12 {
                self.r[27..29].copy_from_slice(&root[..2]);
            } else {
                let next = self.block(v[173 + t / 2]);
                self.r[29..37].copy_from_slice(&next);
            }
        }
        for (l, layer) in v[180..].as_chunks::<266>().0.iter().enumerate() {
            if l != 0 {
                let tree = self.r[20].as_u64();
                self.r[21] = fp(tree & 511);
                self.r[20] = fp(tree >> 9);
            }
            let digest = self.block(layer[0]);
            self.sponge((1 << 56) | ((l as u64) << 48));
            self.r[37..].fill(Z);
            self.r[57..59].copy_from_slice(&digest[..2]);
            let mut cursor = 1;
            for pair in 0..16 {
                let byte = (digest[pair / 8].as_u64() >> (56 - 8 * (pair % 8))) & 255;
                let digits = [byte >> 4, byte & 15];
                let t = layer[241 + pair];
                self.r[47] = fp((pair & 1) as u64);
                self.r[48] = fp(((pair >> 1) & 1) as u64);
                self.r[49..53].fill(Z);
                self.r[49 + pair / 4] = ONE;
                for (i, &d) in digits.iter().enumerate() {
                    self.r[40 + 2 * i] = fp(d & 3);
                    self.r[41 + 2 * i] = fp(d >> 2);
                }
                // Also handles an empty first chain.
                for (i, &x) in t[..2].iter().enumerate() {
                    self.r[27 + i] = x - self.r[29 + i];
                }
                for (i, &d) in digits.iter().enumerate() {
                    self.r[37..40].fill(Z);
                    self.r[37 + i] = ONE;
                    for step in d..15 {
                        self.r[44] = fp(step & 3);
                        self.r[45] = fp(step >> 2);
                        self.r[46] = (fp(step) - fp(15)).inv().unwrap();
                        self.block(layer[cursor]);
                        cursor += 1;
                    }
                }
                self.r[37..40].copy_from_slice(&[Z, Z, ONE]);
                let acc = &mut self.r[53 + pair / 4];
                *acc = *acc * fp(256) + fp(byte);
                self.r[59] += fp(digits[0] + digits[1]);
                if pair == 15 {
                    self.r[60] = inverse(self.r[53]);
                    self.r[61] = inverse(self.r[55]);
                }
                let next = self.block(t);
                self.r[29..37].copy_from_slice(&next);
            }
            assert_eq!(cursor, 241);
            self.r[22] = self.r[21];
            self.path(&layer[257..]);
        }
        self.r[..8].fill(Z);
        self.rows.extend(core::iter::repeat_n(
            self.r,
            SLOT - 32 * VERIFY_PERMUTATIONS,
        ));
    }
}

#[test]
fn reference_trace() {
    let kp = pq_sig::keygen_from_seed([0x42; 32]);
    let msg = [0xab; 32];
    let public = (kp.public_key, msg);
    let trace = build_batch_trace(&[SignatureWitness {
        public,
        signature: kp.sign(&msg),
    }]);
    verify_trace_constraints(&trace, &[public]).unwrap();
}
