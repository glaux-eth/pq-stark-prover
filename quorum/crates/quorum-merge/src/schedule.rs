//! One static verifier slot. A row computes a permutation and can also
//! prepare the next input. The first leaf block travels through the retired
//! transcript register while the bus is occupied with the preceding root.
use super::*;
pub const START: usize = 0;
pub const END: usize = 1;
pub const HEAD: usize = 2;
pub const UPDATE: usize = 3;
pub const CONT: usize = 4;
pub const ABS: usize = 5;
pub const CHALLENGE: usize = 6;
pub const Z: usize = 7;
pub const NONCE: usize = 8;
pub const DRAW: usize = 9;
pub const INDEX: usize = 10;
pub const LEAF: usize = 11;
pub const PATH: usize = 12;
pub const DM: usize = 13;
pub const FIRST: usize = 14;
pub const MAIN: usize = 15;
pub const LO: usize = 16;
pub const HI: usize = 17;
pub const POINT: usize = 18;
pub const ROOT: usize = 19;
pub const FIXED: usize = 20;
pub const FREE: usize = 21;
pub const MAIN_END: usize = 22;
pub const WEIGHT: usize = 23;
pub const OFFSET: usize = 24;
pub const FINISH: usize = 25;
pub const PAD: usize = 26;
pub const PUBLIC: usize = PAD + 6;
pub const CONTROLS: usize = PUBLIC + BLOCKS;

#[derive(Default, Clone)]
pub struct Step {
    pub flags: u64,
    pub constant: Fp,
    pub weight: Fp,
    pub offset: Fp,
    pub links: [usize; 2],
    pub data: Option<Block>,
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
    Leaf(usize, usize, usize),
    Sibling(usize, usize, usize),
}
impl Step {
    pub fn has(&self, k: usize) -> bool {
        self.flags & (1 << k) != 0
    }
    fn set(&mut self, k: usize) {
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
    pub ood: Vec<usize>,
    pub betas: Vec<usize>,
    pub poly: Vec<usize>,
    pub queries: Vec<Query>,
}
#[derive(Default)]
pub struct Query {
    pub bits: [usize; 32],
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
            s[j].set(PAD + n % 6);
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

pub fn slots(period: usize) -> (Vec<Step>, Inputs) {
    let mut s = vec![Step::default(); period];
    let mut t = Inputs::default();
    s[0].set(START);
    s[period - 1].set(END);
    for (i, step) in s.iter_mut().take(BLOCKS).enumerate() {
        step.set(PUBLIC + i);
        step.set(CONT);
        step.absorb(Block::Public(6 * i));
        t.public.extend([port(period, i, 0), port(period, i, 1)]);
    }
    s[BLOCKS].set(CONT);
    s[BLOCKS].set(PAD);
    s[BLOCKS + 1].set(FINISH);
    (s, t)
}

/// All trace trees use coset ordering. The child fixed table has one
/// quarter the period of the other commitments.
pub fn opening_shape<E: ExtField>(params: Params, bits: usize) -> Vec<(usize, usize)> {
    let mut openings = vec![
        (MAIN_WIDTH, bits),
        (FIXED_WIDTH, bits - 2),
        (Merge4Air::<E>::AUX_COLS * E::LIMBS, bits),
        ((Merge4Air::<E>::MAX_DEGREE - 1) * E::LIMBS, bits),
    ];
    let mut degree = (1 << bits) / params.blowup;
    while degree > params.final_len {
        let arity = params.arity.min(degree / params.final_len);
        degree /= arity;
        openings.push((arity * E::LIMBS, (degree * params.blowup).ilog2() as usize));
    }
    openings
}

pub fn schedule<E: ExtField>(
    period: usize,
    key: stark_core::Key<Poseidon2W12>,
    child: &Merge4Air<E>,
) -> Result<(Vec<Step>, Program)> {
    let (mut s, mut t) = slots(period);
    let params = key.params;
    let bits = (key.n * params.blowup).ilog2() as usize;
    let rotation = params.blowup.ilog2() as usize;
    let fri_start = 4;
    let openings = opening_shape::<E>(params, bits);
    let port = |r, j| self::port(period, r, j);
    let ports = |r| [port(r, 0), port(r, 1)];
    let public = WORDS;
    let absorb_start = BLOCKS + 2;
    let mut r = absorb_start;
    duplex(&mut s, &mut r, 11, public, Block::Public);
    for i in 0..public / 6 {
        s[absorb_start + i].links = ports(i);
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
        stark_core::ood_len_ext::<Merge4Air<E>, E>() * E::LIMBS,
        Block::Ood,
    );
    t.rho = challenge::<E>(&mut s, &mut r);
    t.linear = challenge::<E>(&mut s, &mut r);
    for j in 0..openings.len() - 4 {
        roots.push(duplex(&mut s, &mut r, 6, 6, |_| Block::Fri(j)));
        t.betas.push(challenge::<E>(&mut s, &mut r));
    }
    t.poly = duplex(
        &mut s,
        &mut r,
        if E::LIMBS == 4 { 14 } else { 12 },
        params.final_len * E::LIMBS,
        Block::Poly,
    );
    s[r].set(HEAD);
    s[r].constant = fp(3);
    s[r].set(NONCE);
    s[r].set(CONT);
    s[r + 1].set(UPDATE);
    r += 2;
    let first_index = r + 1;
    for _ in 0..params.queries {
        s[r].set(HEAD);
        s[r].constant = fp(9);
        s[r].set(CONT);
        s[r].set(DRAW);
        s[r + 1].set(UPDATE);
        s[r + 1].set(INDEX);
        r += 2;
    }
    let end_draws = r;
    for j in 0..params.queries {
        let mut q = Query::default();
        for (tree, (len, depth)) in openings.iter().copied().enumerate() {
            if r + len / 6 + depth + 1 >= period {
                return Err(Error::Parameters);
            }
            s[r - 1].set(LEAF);
            s[r - 1].data = Some(Block::Leaf(j, tree, 0));
            let mut group = vec![0, 0];
            for k in 1..=len / 6 {
                s[r].set(CONT);
                if 6 * k < len {
                    s[r].absorb(Block::Leaf(j, tree, k * 6));
                    group.push(port(r, 0));
                    if 6 * k + 3 < len {
                        group.push(port(r, 1));
                    }
                }
                if k == len / 6 {
                    s[r].set(PAD + len % 6);
                }
                r += 1;
            }
            let size = if tree < fri_start {
                bits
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
                    step.set(DM);
                }
                if tree == 0 {
                    q.bits[bit] = port(r, 0);
                } else {
                    step.links[0] = q.bits[bit];
                }
                if h == 1 || h == 2 {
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
                s[r].set(MAIN_END);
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
    Ok((s, Program::compile(&mut t, child, params, &openings)))
}

/// Keep packing at its original position in the child compiler's instruction stream.
/// Solidity can provide this value in a register to share code across profiles.
pub enum LowBits<F> {
    Pack(usize),
    Register(F),
}

/// Geometry-dependent values for native replay and the shared Solidity program.
pub struct Geometry<F> {
    pub last_x: F,
    pub slots: F,
    pub child_bits: F,
    pub low: LowBits<F>,
}
impl<F: Field> Geometry<F> {
    pub fn new<E: ExtField>(air: &Merge4Air<E>) -> Self {
        Self {
            last_x: F::lift(root(air.slots * air.steps.len()).inv().unwrap()),
            slots: F::lift(fp(air.slots as u64)),
            child_bits: F::lift(fp(air.child_bits as u64)),
            low: LowBits::Pack(air.child_bits),
        }
    }
}

pub fn eval<E: ExtField, F: Field>(
    geometry: Geometry<F>,
    vk: &[F; 6],
    child_root: &[F; 6],
    f: &Frame<'_, F>,
    s: &[F],
    emit: &mut impl FnMut(F),
) {
    let c = f.current;
    let n = f.next;
    let k = |v| F::lift(fp(v));
    let one = k(1);
    let a = f.x - one;
    let b = f.x - geometry.last_x;
    let first = one - a * c[175];
    let last = one - b * c[176];
    emit(a * first);
    emit(b * last);
    emit(first * c[174]);
    emit(n[26] - c[174] - s[END] + last * geometry.slots);
    let out = &c[118..130];
    let absorb = &c[130..136];
    let state = &c[139..145];

    let bit = c[136];
    let digest = p2w12_chip::digest(c, s[DM]);
    let fixed = child_root;
    let delta = |i: usize, j: usize| if i == j { one } else { F::default() };
    for i in 0..6 {
        emit(s[START] * (state[i] - vk[i]));
        emit(
            (one - s[END]) * (n[14 + i] - state[i])
                - s[UPDATE] * (one - s[FREE]) * (out[i] - state[i])
                - s[LEAF] * (absorb[i] - state[i]),
        );
        emit(s[HEAD] * (c[i] - state[i]));
        emit(s[HEAD] * (c[6 + i] - delta(i, 0) * c[MAIN_WIDTH + CONSTANT]));
        emit(s[LEAF] * (n[i] - absorb[i]));
        emit(s[LEAF] * (n[6 + i] - delta(i, 0)));
        let mut padding = F::default();
        for j in 0..=i {
            padding = padding + s[PAD + j] * (absorb[i] - delta(i, j));
        }
        emit(padding);
        emit(s[DRAW] * (absorb[i] - delta(i, 0) * geometry.child_bits - delta(i, 1)));
        emit(
            s[NONCE] * (absorb[i] - delta(i, 0) * k(1 << 56) - delta(i, 1) * k(256) - delta(i, 2)),
        );
        emit(s[PATH] * (n[i] - digest[i] - bit * (absorb[i] - digest[i])));
        emit(s[PATH] * (n[6 + i] - absorb[i] - bit * (digest[i] - absorb[i])));
        emit(s[FIXED] * (out[i] + c[i] - fixed[i]));
    }
    for i in 0..12 {
        let value = if i < 6 { absorb[i] } else { F::default() };
        emit(s[CONT] * (n[i] - out[i] - value));
    }
    emit(bit * (one - bit));
    // The main path consumes the sampled index, ending at zero.
    emit(s[MAIN_END] * c[137]);
    emit(s[PATH] * (n[12] - c[137] + s[WEIGHT] * bit));
    emit((s[FIRST] - s[MAIN]) * c[137]);
    emit(s[FIRST] * (c[138] - s[OFFSET]));
    emit(s[PATH] * (n[13] - c[138] * (one + bit * (c[MAIN_WIDTH + CONSTANT] - one))));
    emit(s[Z] * (out[E::LIMBS - 1] * c[173] - one));
    // Reject the incomplete final interval of the Goldilocks sampler.
    let low = match geometry.low {
        LowBits::Pack(width) => pack(&c[BITS..BITS + width]),
        LowBits::Register(value) => value,
    };
    let high = pack(&c[BITS + 32..BITS + 64]);
    emit(s[INDEX] * (out[0] - pack(&c[BITS..BITS + 64])));
    emit(s[INDEX] * (c[137] - low));
    emit(s[INDEX] * ((high - k(0xffff_ffff)) * c[173] - one));
}

pub fn pack<F: Field>(bits: &[F]) -> F {
    bits.iter().rev().fold(F::default(), |a, &b| a + a + b)
}
