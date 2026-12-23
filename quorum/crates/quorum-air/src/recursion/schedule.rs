//! One static verifier slot. A row computes a permutation and can also
//! prepare the next input. The first leaf block travels through the retired
//! transcript register while the bus is occupied with the preceding root.
use super::*;
use crate::fold::Port;

pub const START: usize = 0;
pub const END: usize = 1;
pub const PAD5: usize = 2;
pub const HEAD: usize = 3;
pub const UPDATE: usize = 4;
pub const CONT: usize = 5;
pub const ABS: usize = 6;
pub const PAD0: usize = 7;
pub const PAD2: usize = 8;
pub const PAD3: usize = 9;
pub const CHALLENGE: usize = 10;
pub const Z: usize = 11;
pub const HIGH: usize = 12;
pub const POW: usize = 13;
pub const NONCE: usize = 14;
pub const POW_END: usize = 15;
pub const DRAW: usize = 16;
pub const INDEX: usize = 17;
pub const LEAF: usize = 18;
pub const PATH: usize = 19;
pub const DM: usize = 20;
pub const FIRST: usize = 21;
pub const MAIN: usize = 22;
pub const LO: usize = 23;
pub const HI: usize = 24;
pub const POINT: usize = 25;
pub const ROOT: usize = 26;
pub const FIXED: usize = 27;
pub const FREE: usize = 28;
pub const SHORT: usize = 29;
pub const ZERO_INDEX: usize = 30;
pub const FLAGS: usize = 31;
pub const WEIGHT: usize = FLAGS;
pub const OFFSET: usize = FLAGS + 1;
pub const CONTROLS: usize = FLAGS + 2;

#[derive(Default, Clone)]
pub struct Step {
    pub flags: u64,
    pub eta: bool,
    pub constant: Fp,
    pub weight: Fp,
    pub offset: Fp,
    pub links: [usize; 2],
    pub data: Option<Block>,
    pub quorum: Option<Port>,
    pub bit: Option<(usize, usize)>,
}
#[derive(Clone, Copy)]
pub enum Block {
    Public(usize),
    Main,
    Aux,
    Quotient,
    Fri(usize),
    Ood(usize),
    Poly(usize),
    Prefix(usize, usize),
    Leaf(usize, usize, usize),
    Sibling(usize, usize, usize),
}
impl Step {
    pub fn has(&self, k: usize) -> bool {
        self.flags & (1 << k) != 0
    }
    pub fn set(&mut self, k: usize) {
        self.flags |= 1 << k;
    }
    fn absorb(&mut self, data: Block) {
        self.data = Some(data);
        self.set(ABS);
    }
}
#[derive(Default)]
pub struct Inputs {
    pub public: Vec<usize>,
    pub challenges: [usize; 2],
    pub alpha: usize,
    pub z: usize,
    pub rho: usize,
    pub linear: usize,
    pub eta: usize,
    pub ood: Vec<usize>,
    pub betas: Vec<usize>,
    pub poly: Vec<usize>,
    pub queries: Vec<Query>,
}
#[derive(Default)]
pub struct Query {
    pub bits: [usize; 23],
    pub main: Vec<usize>,
    pub fixed: Vec<usize>,
    pub aux: Vec<usize>,
    pub quotient: Vec<usize>,
    pub x: usize,
    pub fri: Vec<Fold>,
}
pub struct Fold {
    pub group: Vec<usize>,
    pub inverse: usize,
    pub depth: usize,
}
pub fn port(period: usize, r: usize, j: usize) -> usize {
    2 * period + 1 + 2 * r + j
}

fn duplex(
    s: &mut [Step],
    r: &mut usize,
    tag: u64,
    n: usize,
    data: impl Fn(usize) -> Block,
) -> Vec<usize> {
    let mut ids = Vec::new();
    s[*r].set(HEAD);
    s[*r].constant = fp(tag);
    for i in 0..=n / 6 {
        let j = *r;
        s[j].set(CONT);
        if i * 6 < n {
            s[j].absorb(data(i * 6));
            ids.push(port(s.len(), j, 0));
            if i * 6 + 3 < n {
                ids.push(port(s.len(), j, 1));
            }
        }
        if i == n / 6 {
            s[j].set(match n % 6 {
                0 => PAD0,
                2 => PAD2,
                _ => PAD3,
            });
        }
        *r += 1;
    }
    s[*r].set(UPDATE);
    *r += 1;
    ids
}
fn challenge<E: ExtField>(s: &mut [Step], r: &mut usize) -> usize {
    duplex(
        s,
        r,
        if E::LIMBS == 4 { 15 } else { 8 },
        0,
        |_| unreachable!(),
    );
    s[*r - 1].set(CHALLENGE);
    port(s.len(), *r - 1, 0)
}

pub fn schedule<S: ChildSpec<E>, E: ExtField>() -> Result<(Vec<Step>, Inputs, usize)> {
    let port = |r, j| self::port(S::PERIOD, r, j);
    let ports = |r| [port(r, 0), port(r, 1)];
    let mut s = vec![Step::default(); S::PERIOD];
    let public = S::Child::PUBLIC_INPUTS_LEN;
    let fri_start = 4;
    let rotation = S::PARAMS.blowup.ilog2() as usize;
    let mut t = Inputs::default();
    s[0].set(START);
    s[S::PERIOD - 1].set(END);
    for i in 0..public / 6 {
        s[2 + i].absorb(Block::Public(6 * i));
        t.public.extend(ports(2 + i));
    }
    let absorb_start = 2 + public / 6;
    let mut r = absorb_start;
    duplex(&mut s, &mut r, 11, public, Block::Public);
    for i in 0..public / 6 {
        s[absorb_start + i].links = ports(2 + i);
    }
    let mut roots = vec![duplex(&mut s, &mut r, 6, 6, |_| Block::Main), vec![]];
    t.challenges = core::array::from_fn(|_| challenge::<E>(&mut s, &mut r));
    roots.push(duplex(&mut s, &mut r, 6, 6, |_| Block::Aux));
    t.alpha = challenge::<E>(&mut s, &mut r);
    roots.push(duplex(&mut s, &mut r, 6, 6, |_| Block::Quotient));
    t.z = challenge::<E>(&mut s, &mut r);
    s[r - 1].set(Z);
    t.ood = duplex(
        &mut s,
        &mut r,
        if E::LIMBS == 4 { 14 } else { 12 },
        quorum_zk::stark::ood_len_ext::<S::Child, E>() * E::LIMBS,
        Block::Ood,
    );
    t.rho = challenge::<E>(&mut s, &mut r);
    t.linear = challenge::<E>(&mut s, &mut r);
    t.eta = challenge::<E>(&mut s, &mut r);
    s[r - 1].eta = true;
    for j in 0..S::OPENINGS.len() - 4 {
        roots.push(duplex(&mut s, &mut r, 6, 6, |_| Block::Fri(j)));
        t.betas.push(challenge::<E>(&mut s, &mut r));
    }
    t.poly = duplex(
        &mut s,
        &mut r,
        if E::LIMBS == 4 { 14 } else { 12 },
        S::PARAMS.final_len * E::LIMBS,
        Block::Poly,
    );
    let high = r - 1;
    s[high].set(HIGH);
    s[r].set(POW);
    s[r + 1].set(HEAD);
    s[r + 1].constant = fp(3);
    s[r + 1].set(NONCE);
    s[r + 1].set(CONT);
    s[r + 2].set(POW_END);
    s[r + 2].set(UPDATE);
    r += 3;
    let first_index = r + 1;
    for _ in 0..S::PARAMS.queries {
        s[r].set(HEAD);
        s[r].constant = fp(9);
        s[r].set(CONT);
        s[r].set(DRAW);
        s[r + 1].set(UPDATE);
        s[r + 1].set(INDEX);
        r += 2;
    }
    let end_draws = r;
    for j in 0..S::PARAMS.queries {
        let mut q = Query::default();
        for (tree, (len, depth)) in S::OPENINGS.iter().copied().enumerate() {
            if r + len / 6 + depth + 1 + usize::from(tree != 1) > S::QUORUM_START {
                return Err(Error::Parameters);
            }
            s[r - 1].set(LEAF);
            let head = &mut s[r - 1];
            let mut group = vec![];
            let first = if tree == 1 {
                head.constant = Fp::ONE;
                head.data = Some(Block::Leaf(j, tree, 0));
                group.resize(2, 0);
                1
            } else {
                let layer = if S::SINGLE {
                    quorum_zk::Layer::L1b(quorum_zk::Capacity::C16)
                } else if S::HORNER_PUBLIC {
                    quorum_zk::Layer::L1a
                } else {
                    quorum_zk::Layer::L0
                };
                head.constant = Fp::from(crate::leaf_domain_ext::<E>(layer, tree)?.tag());
                head.offset = fp(len as u64);
                head.weight = Fp::ONE;
                head.data = Some(Block::Prefix(j, tree));
                0
            };
            for k in first..=len / 6 {
                s[r].set(CONT);
                if 6 * k < len {
                    s[r].absorb(Block::Leaf(j, tree, k * 6));
                    group.push(port(r, 0));
                    if 6 * k + 3 < len {
                        group.push(port(r, 1));
                    }
                }
                if k == len / 6 {
                    let pad = match len % 6 {
                        0 => PAD0,
                        1 => {
                            s[r].offset = Fp::ONE;
                            PAD3
                        }
                        4 => PAD3,
                        2 => PAD2,
                        3 => PAD3,
                        5 => PAD5,
                        _ => return Err(Error::Parameters),
                    };
                    s[r].set(pad);
                }
                r += 1;
            }
            let size = if tree < fri_start {
                S::BITS
            } else {
                depth + (len / E::LIMBS).ilog2() as usize
            };
            let g = if tree < fri_start {
                root(1 << size)
            } else {
                root(1 << size).inv().unwrap()
            };
            for h in 0..depth {
                // Trace trees commit in coset order, rotating the low
                // bits to the top. FRI commits the unrotated base index.
                let bit = if tree < fri_start {
                    (h + rotation) % depth
                } else {
                    h
                };
                let step = &mut s[r];
                step.set(PATH);
                step.data = Some(Block::Sibling(j, tree, h));
                step.bit = Some((j, bit));
                step.weight = fp(1 << bit);
                step.constant = g.pow(1 << bit);
                if h == 0 {
                    step.set(FIRST);
                    // Fixed leaves retain their first payload block for LO and HI.
                    if tree == 1 {
                        step.set(ZERO_INDEX);
                    }
                    step.offset = if tree < fri_start {
                        W
                    } else {
                        W.inv().unwrap().pow(1 << (3 * (tree - fri_start)))
                    };
                    if tree == 0 {
                        step.set(MAIN);
                        step.links[1] = port(first_index + 2 * j, 0);
                    }
                } else {
                    step.offset = fp(1 << h);
                    step.set(DM);
                }
                if tree == 0 {
                    q.bits[bit] = port(r, 0);
                } else {
                    step.links[0] = q.bits[bit];
                }
                if tree == 1 && (h == 1 || h == 2) {
                    step.set(if h == 1 { LO } else { HI });
                    group[h - 1] = port(r, 1);
                }
                if h == depth - 1 && (tree == 0 || tree >= fri_start) {
                    step.set(POINT);
                }
                r += 1;
            }
            s[r].set(ROOT);
            if tree == 0 {
                s[r].set(ZERO_INDEX);
            }
            if tree == 1 {
                s[r].set(FIXED);
            } else {
                s[r].links = roots[tree][..].try_into().unwrap();
            }
            match tree {
                0 => {
                    q.main = group;
                    q.x = port(r - 1, 1);
                }
                1 => q.fixed = group,
                2 => q.aux = group,
                t if t == fri_start - 1 => q.quotient = group,
                _ => q.fri.push(Fold {
                    group,
                    inverse: port(r - 1, 1),
                    depth,
                }),
            }
            r += 1;
        }
        t.queries.push(q);
    }
    for step in &mut s[end_draws - 1..r] {
        step.set(FREE);
    }
    s[high + 3].links[0] = port(high + 1, 0);
    // Check the scaled copy as well as the original limb. Scaling alone
    // would allow modular division by a power of two.
    let verifier_end = r + end_draws - high;
    if verifier_end > S::QUORUM_START {
        return Err(Error::Parameters);
    }
    for i in high..end_draws {
        let tail = &mut s[r + i - high];
        tail.set(SHORT);
        tail.links[1] = port(i, 1);
    }
    Ok((s, t, verifier_end))
}

pub fn eval<const M: usize, const D: usize, S: ChildSpec<E>, F: Field, E: ExtField>(
    vk: &Digest,
    child_root: &Digest,
    f: &Frame<'_, F>,
    s: &[F],
    emit: &mut impl FnMut(F),
) {
    let c = f.current;
    let n = f.next;
    let k = |v| F::lift(fp(v));
    let one = k(1);
    let [first, last] = boundaries::<M, S, _, E>(f);
    emit((f.x - one) * first);
    emit((f.x - F::lift(root(M * S::PERIOD).inv().unwrap())) * last);
    emit(first * c[174]);
    emit(n[26] - c[174] - s[END] + last * k(M as u64));
    let out = &c[118..130];
    let absorb = &c[130..136];
    let state = &c[139..145];

    let bit = c[136];
    let digest = p2w12_chip::digest(c, s[DM]);
    let fixed = child_root.map(F::lift);
    let delta = |i: usize, j: usize| if i == j { one } else { F::default() };
    for i in 0..6 {
        emit(s[START] * (state[i] - F::lift(vk[i])));
        emit(
            (one - s[END]) * (n[14 + i] - state[i])
                - s[UPDATE] * (one - s[FREE]) * (out[i] - state[i])
                - s[LEAF] * (absorb[i] - state[i])
                + delta(i, 0) * (s[FIRST] * (one - s[ZERO_INDEX]) + s[DM] * s[OFFSET]) * bit,
        );
        emit((s[HEAD] + s[POW]) * (c[i] - state[i]));
        emit(s[HEAD] * (c[6 + i] - delta(i, 0) * c[S::WIDTH + CONSTANT]));
        emit(
            s[POW]
                * (c[6 + i]
                    - delta(i, 0) * k(10)
                    - delta(i, 1) * c[137]
                    - delta(i, 2) * (c[170] + k(8192) * c[171]) * k(256)
                    - delta(i, 2) * c[172]),
        );
        emit(s[LEAF] * (n[i] - absorb[i]));
        emit(s[LEAF] * (n[6 + i] - delta(i, 0) * c[S::WIDTH + CONSTANT]));
        let pad = |j| {
            if i >= j {
                absorb[i] - delta(i, j)
            } else {
                F::default()
            }
        };
        let base = s[PAD0] * (absorb[i] - delta(i, 0)) + s[PAD2] * pad(2);
        // Keep the cubic expression order: it determines the compiled parent key.
        emit(if E::LIMBS == 4 {
            // PAD3 selects a one- or four-word tail. PAD5 is
            // available for the doubled parent's range table.
            let tail = base + s[PAD3] * (s[OFFSET] * pad(1) + (one - s[OFFSET]) * pad(4));
            if S::SINGLE {
                tail + c[S::WIDTH + outer(true) + 1] * pad(5)
            } else {
                tail
            }
        } else {
            base + s[PAD5]
                * (if i == 5 {
                    absorb[i] - one
                } else {
                    F::default()
                })
                + s[PAD3] * pad(3)
        });
        emit(s[DRAW] * (absorb[i] - delta(i, 0) * k(S::BITS as u64) - delta(i, 1)));
        emit(s[NONCE] * (absorb[i] - delta(i, 0) * c[137] - delta(i, 1) * c[138] - delta(i, 2)));
        emit(s[PATH] * (n[i] - digest[i] - bit * (absorb[i] - digest[i])));
        emit(s[PATH] * (n[6 + i] - absorb[i] - bit * (digest[i] - absorb[i])));
        emit(s[FIXED] * (out[i] + c[i] - fixed[i]));
    }
    for i in 0..12 {
        let value = if i < 6 { absorb[i] } else { F::default() };
        emit(s[CONT] * (n[i] - out[i] - value));
    }
    // The retired sponge register carries the prefix position. Debit
    // unrotated path weights, using the same linked bits as the path.
    emit(s[LEAF] * s[WEIGHT] * (absorb[1] - s[OFFSET]));
    emit((s[ROOT] - s[FIXED]) * state[0]);
    let beta = f.challenges[1];
    let beta3 = beta * beta * beta;
    let block = absorb
        .iter()
        .fold(F::default(), |acc, &word| acc * beta + word);
    let acc = c[S::WIDTH + D + 6];
    emit(first * acc);
    emit(
        n[(NEXT_AUX + 2 * (E::LIMBS - 3)) + 2]
            - acc
            - c[S::WIDTH + outer(S::HORNER_PUBLIC)] * ((beta3 * beta3 - one) * acc + block)
            + s[END] * f.public_eval,
    );
    emit(bit * (one - bit));
    // The main path consumes the sampled index, ending at zero.
    emit(s[ZERO_INDEX] * c[137]);
    emit(s[PATH] * (n[12] - c[137] + s[WEIGHT] * bit));
    emit((s[FIRST] - s[MAIN]) * c[137]);
    emit(s[FIRST] * (c[138] - s[OFFSET]));
    emit(s[PATH] * (n[13] - c[138] * (one + bit * (c[S::WIDTH + CONSTANT] - one))));
    emit(s[Z] * (out[E::LIMBS - 1] * c[173] - one));
    let top = logup::top(c);
    emit(s[HIGH] * (n[12] - top));
    // Byte transcript uses one sentinel per seven bytes and one per final byte.
    emit(s[POW] * (n[12] - k(1 << 56) - k(1 << 24) * c[137] - c[170] - k(8192) * c[171]));
    emit(s[POW] * (n[13] - k(256) - c[172]));
    emit(s[NONCE] * (n[12] - c[170]));
    emit(s[DRAW] * (n[12] - c[170] - k(8192) * c[171]));
    emit(s[DRAW] * (n[13] - c[172]));
    emit(s[INDEX] * (out[0] - c[137] - k(1 << S::BITS) * c[138] - k(1 << 32) * top));
    emit((s[INDEX] + s[POW_END]) * ((top - k(0xffff_ffff)) * c[173] - one));
}

pub fn boundaries<const M: usize, S: ChildSpec<E>, F: Field, E: ExtField>(
    f: &Frame<'_, F>,
) -> [F; 2] {
    let one = F::lift(Fp::ONE);
    let last_x = F::lift(root(M * S::PERIOD).inv().unwrap());
    [
        one - (f.x - one) * f.current[175],
        one - (f.x - last_x) * f.current[176],
    ]
}
