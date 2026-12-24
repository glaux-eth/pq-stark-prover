//! Two rows per Poseidon2 permutation. Draws, branch directions and linear
//! DEEP/FRI weights are public functions of the replayed L1b transcript.
//! Reconstruct them locally on both sides, never accept them from the prover.
use super::*;
use crate::recursion::p2w12_chip::half;
use pq_field::W;
use pq_hash::{K320, K384, Transcript};
use quorum_zk::stark::{check_identity, ood_len_ext};
use stark_core::{Fft, root};

pub const ROWS: usize = 32768;
const SLOTS: usize = ROWS / 2;
const STRIDE: usize = quorum_zk::Budget::L2_QUERY_STRIDE;
const SCHEDULE: L1bSchedule = L1bSchedule::FP4_V060;
const OOD: usize = ood_len_ext::<QuorumL1bAir<4>, Fp4>();
const FINAL: usize = 42 + 4 * OOD;
pub const CONTEXT: usize = FINAL + 4 * SCHEDULE.params.final_len;
pub const CONTEXT_BYTES: usize = 8 * (CONTEXT + 1);
pub const HEADER_BYTES: usize = 5 * 48 + 32 * (ood_len_ext::<QuorumWrapAir<4>, Fp4>() + 65) + 8;

pub fn l2_key() -> Key<K384> {
    Key {
        n: ROWS,
        period: ROWS,
        params: Layer::L2.params_ext::<Fp4>(),
        root: None,
    }
}

fn quartics(xs: &[Fp]) -> Vec<Fp4> {
    xs.as_chunks::<4>().0.iter().copied().map(Fp4).collect()
}

pub struct L1Transcript<const M: usize> {
    roots: Vec<Digest>,
    ood: Vec<Fp4>,
    z: Fp4,
    rho: Fp4,
    linear: Fp4,
    eta: Fp4,
    beta: Vec<Fp4>,
    poly: Vec<Fp4>,
    draws: Vec<usize>,
    public: [Fp; 12],
}
impl<const M: usize> L1Transcript<M> {
    /// Includes the L1b OOD identity. Only opening and fold checks remain.
    pub fn replay(p: &[Fp; CONTEXT], nonce: u64, statement: &Statement) -> Result<Self> {
        let cap = Capacity::from_m(M)?;
        if Capacity::from_policy(
            Policy::from_bytes(&statement.policy_word).map_err(|_| Error::Shape)?,
        ) != cap
            || (M == 4 && p[36..42] != [Fp::ZERO; 6])
        {
            return Err(Error::Shape);
        }
        let key = l1b_key::<M>()?;
        let mut t = key.prefix_ext::<QuorumL1bAir<M>, Fp4>()?;
        let words = statement.checked_words()?;
        t.absorb_fp_slice(&words);
        let mut roots = p[..42].as_chunks::<6>().0.to_vec();
        roots.insert(1, key.root.ok_or(Error::Parameters)?);
        t.absorb_digest(roots[0]);
        let challenges = [t.squeeze_fp4(), t.squeeze_fp4()];
        t.absorb_digest(roots[2]);
        let alpha = t.squeeze_fp4();
        t.absorb_digest(roots[3]);
        let z = t.squeeze_fp4();
        if z.0[3] == Fp::ZERO {
            return Err(Error::Shape);
        }
        let ood = quartics(&p[42..FINAL]);
        t.absorb_fp4_slice(&ood);
        let rho = t.squeeze_fp4();
        let linear = t.squeeze_fp4();
        let eta = t.squeeze_fp4();
        quorum_zk::Eta::new(eta).map_err(|_| Error::Shape)?;
        let folds = Layer::L1b(cap.zk_capacity()).folds();
        let beta = roots[4..4 + folds.len()]
            .iter()
            .map(|&d| {
                t.absorb_digest(d);
                t.squeeze_fp4()
            })
            .collect();
        let poly = quartics(&p[FINAL..]);
        t.absorb_fp4_slice(&poly);
        if !t.valid_nonce(nonce, key.params.grinding) {
            return Err(Error::Grinding);
        }
        t.absorb_bytes(&nonce.to_be_bytes());
        let state = t.state();
        let public = core::array::from_fn(|i| {
            Fp::from(u32::from_be_bytes(
                state[4 * i..4 * i + 4].try_into().unwrap(),
            ))
        });
        let bits = (key.n * key.params.blowup).ilog2() as u8;
        let draws = (0..key.params.queries)
            .map(|_| t.squeeze_bits(bits) as usize)
            .collect();
        check_identity(
            &QuorumL1bAir::<M>::new()?,
            key.n,
            &words,
            challenges,
            alpha,
            z,
            &ood,
        )?;
        Ok(Self {
            roots,
            ood,
            z,
            rho,
            linear,
            eta,
            beta,
            poly,
            draws,
            public,
        })
    }
    pub fn public(&self) -> &[Fp; 12] {
        &self.public
    }

    // Convert the DEEP expression to an affine form in authenticated
    // columns, including the independent mask at the end of the joint leaf.
    fn deep(&self, x: Fp) -> (Fp4, Vec<Fp4>) {
        let x = Fp4::from_base(x);
        let scale = self.eta * (x + self.linear);
        let a = scale * (x - self.z).inv().unwrap();
        let b = scale * (x - self.z.mul_base(root(M * L1B_PERIOD))).inv().unwrap();
        let shifted = QuorumL1bAir::<M>::NEXT_COLS;
        let split = OOD - shifted.len();
        let mut weights = vec![Fp4::ZERO; split];
        let mut power = Fp4::ONE;
        let mut offset = Fp4::ZERO;
        for (i, &v) in self.ood.iter().enumerate() {
            let (col, factor) = if i < split {
                (i, a)
            } else {
                (shifted[i - split], b)
            };
            weights[col] += power * factor;
            offset -= v * power * factor;
            power *= self.rho;
        }
        weights.push(Fp4::ONE);
        (offset, weights)
    }
    pub fn outer_air(&self, hash: Word) -> Result<QuorumWrapAir<M>> {
        let cap = Capacity::from_m(M)?;
        let layout = SCHEDULE.layout(cap);
        let mut table = vec![[Fp::ZERO; Q]; SLOTS];
        let domain = M * L1B_PERIOD * SCHEDULE.params.blowup;
        let basis: [Fp4; 4] =
            core::array::from_fn(|i| Fp4(core::array::from_fn(|j| fp((i == j) as u64))));
        for (j, &draw) in self.draws.iter().enumerate() {
            let mut r = j * STRIDE;
            let mut x = W * root(domain).pow(draw as u64);
            let (offset, weights) = self.deep(x);
            table[r][RESET] = Fp::ONE;
            table[r][BIAS..BIAS + 4].copy_from_slice(&offset.0);
            let mut col = 0;
            for (tree, &(len, depth)) in layout.iter().enumerate() {
                let id = position(draw, tree, depth);
                if tree != 1 {
                    let q = &mut table[r];
                    q[HEAD] = Fp::ONE;
                    q[TAG] = Fp::from(
                        crate::leaf_domain_ext::<Fp4>(Layer::L1b(cap.zk_capacity()), tree)?.tag(),
                    );
                    q[MASK..MASK + 2].fill(Fp::ONE);
                    q[VALUE] = fp(id as u64);
                    q[VALUE + 1] = fp(len as u64);
                    r += 1;
                } else {
                    r += 1;
                } // fixed opening starts after the main root check
                let mut lane = 0;
                let mut fold = Vec::new();
                if tree >= 4 {
                    let arity = len / 4;
                    lane = (draw >> depth) % arity;
                    let base = x * root(arity).inv().unwrap().pow(lane as u64);
                    fold = fold_weights(arity, self.beta[tree - 4].mul_base(base.inv().unwrap()));
                    x = x.pow(arity as u64);
                }
                for start in (0..=len).step_by(6) {
                    let q = &mut table[r];
                    if tree == 1 && start == 0 {
                        q[HEAD] = Fp::ONE;
                        q[TAG] = Fp::ONE;
                    } else {
                        q[CONT] = Fp::ONE;
                    }
                    for k in 0..6 {
                        let i = start + k;
                        if i >= len {
                            q[MASK + k] = Fp::ONE;
                            q[VALUE + k] = fp((i == len) as u64);
                            continue;
                        }
                        let (weight, selected) = if tree < 2 {
                            (weights[col + i], Fp4::ZERO)
                        } else if tree < 4 {
                            (weights[col + i / 4] * basis[i % 4], Fp4::ZERO)
                        } else {
                            (
                                fold[i / 4] * basis[i % 4],
                                if i / 4 == lane {
                                    basis[i % 4]
                                } else {
                                    Fp4::ZERO
                                },
                            )
                        };
                        q[SUM + 4 * k..SUM + 4 * k + 4].copy_from_slice(&weight.0);
                        q[SELECT + 4 * k..SELECT + 4 * k + 4].copy_from_slice(&selected.0);
                    }
                    r += 1;
                }
                col += if tree < 2 { len } else { len / 4 };
                for h in 0..depth {
                    table[r][PATH] = Fp::ONE;
                    table[r][SIDE] = fp(((id >> h) & 1) as u64);
                    table[r][FEED] = fp((h > 0) as u64);
                    r += 1;
                }
                let q = &mut table[r];
                q[CHECK] = Fp::ONE;
                q[DIGEST..DIGEST + 6].copy_from_slice(&self.roots[tree]);
                if tree >= 3 {
                    q[TRANSFER] = Fp::ONE
                }
                if tree >= 4 {
                    q[COMPARE] = Fp::ONE
                }
                if tree + 1 == layout.len() {
                    q[LAST] = Fp::ONE;
                    let value = self
                        .poly
                        .iter()
                        .rev()
                        .fold(Fp4::ZERO, |a, &v| a.mul_base(x) + v);
                    q[FINAL_VALUE..FINAL_VALUE + 4].copy_from_slice(&value.0);
                }
            }
            if r + 1 - j * STRIDE != SCHEDULE.slots(cap) || r >= (j + 1) * STRIDE {
                return Err(Error::Parameters);
            }
        }
        Ok(QuorumWrapAir {
            hash,
            table,
            cache: Vec::new(),
            index: Vec::new(),
        })
    }
}
fn position(draw: usize, tree: usize, depth: usize) -> usize {
    let mask = (1 << depth) - 1;
    let low = draw & mask;
    if tree < 4 {
        ((low >> 6) | (low << (depth - 6))) & mask
    } else {
        low
    }
}

// Evaluation at beta/base after the inverse DFT, one coefficient per lane.
fn fold_weights(arity: usize, ratio: Fp4) -> Vec<Fp4> {
    let inv = fp(arity as u64).inv().unwrap();
    let g = root(arity).inv().unwrap();
    (0..arity)
        .map(|i| {
            let z = ratio.mul_base(g.pow(i as u64));
            (0..arity)
                .fold(Fp4::ZERO, |a, _| a * z + Fp4::ONE)
                .mul_base(inv)
        })
        .collect()
}

// Each slot routes the current permutation output into the next input.
// Column offsets are shared by the table builder and symbolic evaluator.
const HEAD: usize = 0;
const CONT: usize = 1;
const PATH: usize = 2;
const SIDE: usize = 3;
const FEED: usize = 4;
const CHECK: usize = 5;
const TAG: usize = 6;
const RESET: usize = 7;
const TRANSFER: usize = 8;
const COMPARE: usize = 9;
const LAST: usize = 10;
const MASK: usize = 11;
const VALUE: usize = 17;
const DIGEST: usize = 23;
const BIAS: usize = 29;
const FINAL_VALUE: usize = 33;
const SUM: usize = 37;
const SELECT: usize = 61;
pub const Q: usize = 85;
const WIDTH: usize = 85;
const NEXT: &[usize] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84,
];
pub struct QuorumWrapAir<const M: usize> {
    hash: Word,
    table: Vec<[Fp; Q]>,
    cache: Vec<[Fp; Q]>,
    index: Vec<(u64, usize)>,
}

fn update<F: Field>(q: &[F; Q], data: [F; 6], old: &[F]) -> [F; 8] {
    let one = F::lift(Fp::ONE);
    core::array::from_fn(|i| {
        let base = if i < 4 { SUM } else { SELECT };
        let contribution = data.iter().enumerate().fold(F::default(), |acc, (j, &v)| {
            acc + v * q[base + 4 * j + i % 4]
        });
        let value = if i < 4 {
            q[BIAS + i]
        } else {
            (q[LAST] - q[TRANSFER]) * old[i - 4]
        };
        (one - q[RESET] - q[TRANSFER]) * old[i] + value + contribution
    })
}
impl<const M: usize> QuorumWrapAir<M> {
    /// The binding consists of the odd-row selector and the public slot polynomials.
    pub fn eval_bound<F: Field>(frame: &Frame<'_, F>, odd: F, q: &[F; Q], mut emit: impl FnMut(F)) {
        let one = F::lift(Fp::ONE);
        let even = one - odd;
        let c = frame.current;
        let n = frame.next;
        let input = c[..12].try_into().unwrap();
        let mut residuals = [F::default(); 59];
        let mid = half(input, false, |i, v| {
            residuals[i - 12] = even * (c[i] - v);
            c[i]
        });
        let out = half(input, true, |i, v| {
            residuals[i - 12] = residuals[i - 12] + odd * (c[i] - v);
            c[i]
        });
        for r in residuals {
            emit(r)
        }
        for i in 0..12 {
            emit(even * (n[i] - mid[i]))
        }
        let data = core::array::from_fn(|i| n[i] - q[CONT] * out[i]);
        for i in 0..6 {
            emit(even * (c[71 + i] - c[i]));
            emit(even * (n[12 + i] - c[71 + i]));
            emit(odd * (q[MASK + i] * data[i] - q[VALUE + i]));
            let tag = if i == 0 { q[TAG] } else { F::default() };
            emit(odd * (q[HEAD] * (n[6 + i] - tag) + q[CONT] * (n[6 + i] - out[6 + i])));
            emit(
                odd * q[PATH] * (n[i] + q[SIDE] * (n[6 + i] - n[i]) - out[i] - q[FEED] * c[71 + i]),
            );
            emit(odd * (q[CHECK] * (out[i] + c[71 + i]) - q[DIGEST + i]));
        }
        let regs = &c[77..85];
        let new = update(q, data, regs);
        for i in 0..8 {
            emit(n[18 + i] - regs[i] - odd * (new[i] - regs[i]))
        }
        for i in 0..4 {
            emit(odd * q[COMPARE] * regs[4 + i]);
            emit(odd * (q[LAST] * regs[i] - q[FINAL_VALUE + i]));
        }
    }

    fn coefficients(&self, j: usize) -> Vec<Fp> {
        let mut v = self.table.iter().map(|row| row[j]).collect::<Vec<_>>();
        Fft::new(SLOTS, true).apply(&mut v);
        v
    }

    // Public selectors live on the odd rows. Extend them to exactly the
    // 16 quotient cosets using the inverse shift of one trace generator.
    fn cache(&mut self) {
        let size = 16 * ROWS;
        let shift = W * root(ROWS).inv().unwrap();
        let fft = Fft::new(size, false);
        self.cache = vec![[Fp::ZERO; Q]; size];
        for j in 0..Q {
            let mut v = self.coefficients(j);
            let mut power = Fp::ONE;
            for x in &mut v {
                *x *= power;
                power *= shift
            }
            v.resize(size, Fp::ZERO);
            fft.apply(&mut v);
            for (row, x) in self.cache.iter_mut().zip(v) {
                row[j] = x
            }
        }
        let mut x = W;
        let g = root(size);
        for i in 0..size {
            self.index.push((x.as_u64(), i));
            x *= g
        }
        self.index.sort_unstable();
    }
    fn binding<F: Field>(&self, x: F) -> (F, [F; Q]) {
        let mut u = x;
        for _ in 0..SLOTS.ilog2() {
            u = u * u
        }
        let odd = (F::lift(Fp::ONE) - u) * F::lift(fp(2).inv().unwrap());
        if let Some(v) = x.as_base()
            && let Ok(i) = self.index.binary_search_by_key(&v.as_u64(), |a| a.0)
        {
            return (odd, self.cache[self.index[i].1].map(F::lift));
        }
        let point = x * F::lift(root(ROWS).inv().unwrap());
        (
            odd,
            core::array::from_fn(|i| {
                self.coefficients(i)
                    .iter()
                    .rev()
                    .fold(F::default(), |a, &v| a * point + F::lift(v))
            }),
        )
    }
}
impl<const M: usize> Air<Fp4> for QuorumWrapAir<M> {
    const DOMAIN: &'static [u8] = b"glaux.quorum.wrap.l2.v2.fp4";
    const MAIN_COLS: usize = WIDTH;
    const PREP_COLS: usize = 0;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = NEXT;
    const NUM_CONSTRAINTS: usize = 123;
    const MAX_DEGREE: usize = 8;
    const PUBLIC_INPUTS_LEN: usize = 12;
    fn public_inputs_hash(&self) -> Option<Word> {
        Some(self.hash)
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        let (odd, q) = self.binding(f.x);
        Self::eval_bound(&f, odd, &q, emit)
    }
}

impl<const M: usize> QuorumWrapAir<M> {
    fn witness(&self, proof: &L1Proof) -> Result<Columns<Fp>> {
        let mut blocks = vec![[Fp::ZERO; 6]; SLOTS];
        for (j, query) in proof.queries.iter().enumerate() {
            let mut r = j * STRIDE;
            for (tree, o) in core::iter::once(&query.main)
                .chain(&query.fixed)
                .chain(&query.aux)
                .chain([&query.quotient])
                .chain(&query.fri)
                .enumerate()
            {
                if tree != 1 {
                    let salt = o.salt.ok_or(Error::Shape)?;
                    blocks[r][..2].copy_from_slice(&self.table[r][VALUE..VALUE + 2]);
                    for (dst, &v) in blocks[r][2..].iter_mut().zip(salt.as_chunks::<8>().0) {
                        *dst = Fp::from_be_bytes_checked(v).ok_or(Error::Shape)?;
                    }
                }
                r += 1;
                for i in 0..=o.row.len() {
                    blocks[r + i / 6][i % 6] = o.row.get(i).copied().unwrap_or(Fp::ONE);
                }
                r += 1 + o.row.len() / 6;
                for &sibling in &o.path.siblings {
                    blocks[r] = sibling;
                    r += 1
                }
            }
        }
        let mut rows = vec![[Fp::ZERO; WIDTH]; ROWS];
        let mut input = [Fp::ZERO; 12];
        let mut regs = [Fp::ZERO; 8];
        for (j, (&data, q)) in blocks.iter().zip(&self.table).enumerate() {
            let mut out = input;
            for phase in 0..2 {
                let row = &mut rows[2 * j + phase];
                row[..12].copy_from_slice(&out);
                row[71..77].copy_from_slice(&input[..6]);
                row[77..].copy_from_slice(&regs);
                out = half(out, phase == 1, |i, v| {
                    row[i] = v;
                    v
                });
            }
            let prev = input;
            input = [Fp::ZERO; 12];
            if q[HEAD] == Fp::ONE {
                input[..6].copy_from_slice(&data);
                input[6] = q[TAG];
            } else if q[CONT] == Fp::ONE {
                input = out;
                for i in 0..6 {
                    input[i] += data[i]
                }
            } else if q[PATH] == Fp::ONE {
                let side = 6 * q[SIDE].as_u64() as usize;
                for i in 0..6 {
                    input[side + i] = out[i] + q[FEED] * prev[i];
                    input[6 - side + i] = data[i];
                }
            }
            regs = update(q, data, &regs);
        }
        self.check_rows(&rows)?;
        Ok((0..WIDTH)
            .map(|i| rows.iter().map(|r| r[i]).collect())
            .collect())
    }

    fn check_rows(&self, rows: &[[Fp; WIDTH]]) -> Result<()> {
        for (i, c) in rows.iter().enumerate() {
            let next = NEXT
                .iter()
                .map(|&j| rows[(i + 1) % ROWS][j])
                .collect::<Vec<_>>();
            let frame = Frame {
                x: Fp::ZERO,
                current: c,
                next: &next,
                public: &[],
                public_eval: Fp::ZERO,
                challenges: [Fp::ZERO; 2],
            };
            let mut count = 0;
            let mut valid = true;
            Self::eval_bound(&frame, fp((i % 2) as u64), &self.table[i / 2], |x| {
                count += 1;
                valid &= x == Fp::ZERO
            });
            if !valid || count != Self::NUM_CONSTRAINTS {
                return Err(Error::Constraint);
            }
        }
        Ok(())
    }
}

pub fn prove_wrap<const M: usize>(
    statement: &Statement,
    hash: Word,
    proof: &L1Proof,
) -> Result<Vec<u8>> {
    prove_with::<M, K384>(statement, hash, proof, l2_key())
}

pub fn compact_key() -> Key<K320> {
    Key {
        n: ROWS,
        period: ROWS,
        params: Layer::Fp4Compact128.params_ext::<Fp4>(),
        root: None,
    }
}

pub fn prove_compact<const M: usize>(
    statement: &Statement,
    hash: Word,
    proof: &L1Proof,
) -> Result<Vec<u8>> {
    prove_with::<M, K320>(statement, hash, proof, compact_key())
}

pub fn compact_v2_key() -> Key<K320> {
    Key {
        params: Layer::Fp4Compact128V2.params_ext::<Fp4>(),
        ..compact_key()
    }
}

pub fn prove_compact_v2<const M: usize>(
    statement: &Statement,
    hash: Word,
    proof: &L1Proof,
) -> Result<Vec<u8>> {
    if !matches!(M, 16 | 32) {
        return Err(Error::Parameters);
    }
    prove_with::<M, K320>(statement, hash, proof, compact_v2_key())
}

fn prove_with<const M: usize, H: quorum_zk::stark::OuterHasher>(
    statement: &Statement,
    hash: Word,
    proof: &L1Proof,
    key: Key<H>,
) -> Result<Vec<u8>>
where
    H::Transcript: stark_core::ExtTranscript<Fp4>,
{
    verify_l1b::<M>(statement, proof)?;
    let context = proof_context(proof)?;
    let inner = L1Transcript::<M>::replay(&context, proof.nonce, statement)?;
    let mut air = inner.outer_air(hash)?;
    let trace = air.witness(proof)?;
    air.cache();

    let cache =
        PreprocessedCommit::<H>::new_ext::<QuorumWrapAir<M>, Fp4>(ROWS, key.params, vec![])?;
    let outer = prove_blinded_ext(&air, &cache, inner.public(), trace)?;
    let mut bytes = context
        .iter()
        .flat_map(|x| x.to_be_bytes())
        .collect::<Vec<_>>();
    bytes.extend(proof.nonce.to_be_bytes());
    bytes.extend(outer.to_multiproof_bytes(&air, &key, inner.public())?);
    Ok(bytes)
}

fn proof_context(proof: &L1Proof) -> Result<[Fp; CONTEXT]> {
    let mut context = [Fp::ZERO; CONTEXT];
    context[..6].copy_from_slice(&proof.main);
    context[6..12].copy_from_slice(&proof.aux.ok_or(Error::Shape)?);
    context[12..18].copy_from_slice(&proof.quotient);
    context[18..18 + proof.fri.len() * 6].copy_from_slice(proof.fri.as_flattened());
    for (dst, v) in context[42..]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(proof.ood.iter().chain(&proof.final_poly))
    {
        *dst = v.0;
    }
    Ok(context)
}

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "fixtures"))]
// Only this distinct test domain accepts the reduced LDE. All trace rows,
// AIR constraints, masking, queries and wire encoding are unchanged.
struct Fixture(QuorumWrapAir<4>);
#[cfg(any(test, feature = "fixtures"))]
impl Air<Fp4> for Fixture {
    const DOMAIN: &'static [u8] = b"glaux.test.fp4.wrap";
    const MAIN_COLS: usize = WIDTH;
    const PREP_COLS: usize = 0;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = NEXT;
    const NUM_CONSTRAINTS: usize = QuorumWrapAir::<4>::NUM_CONSTRAINTS;
    const MAX_DEGREE: usize = 8;
    const PUBLIC_INPUTS_LEN: usize = 12;
    fn public_inputs_hash(&self) -> Option<Word> {
        self.0.public_inputs_hash()
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        self.0.eval_constraints(f, emit)
    }
}

/// Produce the reduced-domain C16 Solidity test vector after verifying L1b.
#[cfg(feature = "fixtures")]
pub fn fixture_wrap(
    statement: &Statement,
    hash: Word,
    proof: &L1Proof,
) -> Result<(Vec<u8>, [u8; 48])> {
    verify_l1b::<4>(statement, proof)?;
    let context = proof_context(proof)?;
    let inner = L1Transcript::<4>::replay(&context, proof.nonce, statement)?;
    let mut air = Fixture(inner.outer_air(hash)?);
    let trace = air.0.witness(proof)?;
    air.0.cache();
    let cache = PreprocessedCommit::<K384>::new_ext::<Fixture, Fp4>(
        ROWS,
        quorum_zk::stark::fixture_params(),
        vec![],
    )?;
    let key = cache.key();
    let outer = prove_blinded_ext(&air, &cache, inner.public(), trace)?;
    verify_blinded_ext(&air, &key, inner.public(), &outer)?;
    let mut bytes = context
        .iter()
        .flat_map(|x| x.to_be_bytes())
        .collect::<Vec<_>>();
    bytes.extend(proof.nonce.to_be_bytes());
    bytes.extend(outer.to_multiproof_bytes(&air, &key, inner.public())?);
    Ok((bytes, key.prefix_ext::<Fixture, Fp4>()?.state()))
}
