//! One static verifier slot. A row computes a permutation and can also
//! prepare the next input. The first leaf block travels through the retired
//! transcript register while the bus is occupied with the preceding root.
use super::*;
pub const START: usize = 0;
pub const END: usize = 1;
pub const PUBLIC: usize = 2;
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
pub const MAIN_END: usize = 30;
// The L2 child has a 55-word fixed leaf. Its selector follows the opcodes.
pub const PAD1: usize = 31;
// The last block of a 2,590-column leaf has four field elements.
pub const PAD4: usize = 32;
pub const FLAGS: usize = 31;
pub const WEIGHT: usize = FLAGS;
pub const OFFSET: usize = FLAGS + 1;
pub const CONTROLS: usize = FLAGS + 2;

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
    pub bits: Vec<usize>,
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
                3 => PAD3,
                _ => unreachable!(),
            });
        }
        *r += 1;
    }
    s[*r].set(UPDATE);
    *r += 1;
    ids
}
fn challenge(s: &mut [Step], r: &mut usize) -> usize {
    duplex(s, r, 8, 0, |_| unreachable!());
    s[*r - 1].set(CHALLENGE);
    port(s.len(), *r - 1, 0)
}

pub fn schedule<S: Spec>(layout: &[(usize, usize)]) -> Result<(Vec<Step>, Inputs, usize)> {
    let folds = rounds(S::ROWS, S::PARAMS)?;
    let bits = query_bits(S::ROWS, S::PARAMS.blowup)? as usize;
    let public = S::Child::PUBLIC_INPUTS_LEN;
    let aux = S::Child::AUX_COLS != 0;
    let fri_start = 3 + usize::from(aux);
    if public % 6 != 2 || layout.len() != fri_start + folds.len() {
        return Err(Error::Parameters);
    }
    // Reserve the entire schedule, including one SHORT copy per range row.
    let queries = S::PARAMS.queries;
    let links = public.div_ceil(6);
    let duplex_rows = |n: usize| n / 6 + 2;
    let before_nonce = 2
        + links
        + duplex_rows(public)
        + (2 + usize::from(aux)) * duplex_rows(6)
        + (4 + 2 * usize::from(aux)) * duplex_rows(0)
        + duplex_rows(stark_core::ood_len::<S::Child>() * 3)
        + folds.len() * (duplex_rows(6) + duplex_rows(0))
        + duplex_rows(S::PARAMS.final_len * 3);
    let opening_rows: usize = layout
        .iter()
        .map(|(width, depth)| width / 6 + 1 + depth)
        .sum();
    let active = before_nonce + 3 + 2 * queries + queries * opening_rows + 4 + 2 * queries;
    if active > S::PERIOD {
        return Err(Error::Parameters);
    }

    let port = |r, j| self::port(S::PERIOD, r, j);
    let ports = |r| [port(r, 0), port(r, 1)];
    let mut s = vec![Step::default(); S::PERIOD];
    let rotation = S::PARAMS.blowup.ilog2() as usize;
    let mut t = Inputs::default();
    s[0].set(START);
    s[S::PERIOD - 1].set(END);
    for i in 0..links {
        s[2 + i].set(PUBLIC);
        s[2 + i].absorb(Block::Public(6 * i));
        t.public.push(port(2 + i, 0));
        if i + 1 == links {
            s[2 + i].set(PAD2);
        } else {
            t.public.push(port(2 + i, 1));
        }
    }
    let absorb_start = 2 + links;
    let mut r = absorb_start;
    duplex(&mut s, &mut r, 11, public, Block::Public);
    for i in 0..links {
        s[absorb_start + i].links = if i + 1 == links {
            [port(2 + i, 0), 0]
        } else {
            ports(2 + i)
        };
    }
    let mut roots = vec![duplex(&mut s, &mut r, 6, 6, |_| Block::Main), vec![]];
    if aux {
        t.challenges = core::array::from_fn(|_| challenge(&mut s, &mut r));
        roots.push(duplex(&mut s, &mut r, 6, 6, |_| Block::Aux));
    }
    t.alpha = challenge(&mut s, &mut r);
    roots.push(duplex(&mut s, &mut r, 6, 6, |_| Block::Quotient));
    t.z = challenge(&mut s, &mut r);
    s[r - 1].set(Z);
    t.ood = duplex(
        &mut s,
        &mut r,
        12,
        stark_core::ood_len::<S::Child>() * 3,
        Block::Ood,
    );
    t.rho = challenge(&mut s, &mut r);
    t.linear = challenge(&mut s, &mut r);
    for j in 0..folds.len() {
        roots.push(duplex(&mut s, &mut r, 6, 6, |_| Block::Fri(j)));
        t.betas.push(challenge(&mut s, &mut r));
    }
    t.poly = duplex(&mut s, &mut r, 12, S::PARAMS.final_len * 3, Block::Poly);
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
        let mut q = Query {
            bits: vec![0; bits],
            ..Query::default()
        };
        for (tree, (len, depth)) in layout.iter().copied().enumerate() {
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
                    s[r].set(match len % 6 {
                        0 => PAD0,
                        1 if S::SINGLE_L2 => PAD1,
                        2 => PAD2,
                        3 => PAD3,
                        4 if S::PERIOD > 8192 => PAD4,
                        rem => unreachable!("unsupported leaf width mod 6: {rem}"),
                    });
                }
                r += 1;
            }
            let size = if tree < fri_start {
                bits
            } else {
                depth + (len / 3).ilog2() as usize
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
                        W.inv().unwrap().pow(1 << (bits - size))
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
                2 if aux => q.aux = group,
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
    if S::PARAMS.grinding != 0 {
        s[high + 3].links[0] = port(high + 1, 0);
    }
    // Check the scaled copy as well as the original limb. Scaling alone
    // would allow modular division by a power of two.
    for i in high..end_draws {
        let tail = &mut s[r + i - high];
        tail.set(SHORT);
        tail.links[1] = port(i, 1);
    }
    if r + end_draws - high != active {
        return Err(Error::Shape);
    }
    Ok((s, t, active))
}

pub fn eval<const M: usize, S: Spec, F: Field>(
    fixed_root: &[F; 6],
    vk: &[F; 6],
    f: &Frame<'_, F>,
    s: &[F],
    emit: &mut impl FnMut(F),
) {
    let c = f.current;
    let n = f.next;
    let k = |v| F::lift(fp(v));
    let one = k(1);
    let a = f.x - one;
    let b = f.x - F::lift(root(M * S::PERIOD).inv().unwrap());
    let first = one - a * c[175];
    let last = one - b * c[176];
    emit(a * first);
    emit(b * last);
    emit(first * c[174]);
    emit(n[26] - c[174] - s[END] + last * k(M as u64));
    let out = &c[118..130];
    let absorb = &c[130..136];
    let state = &c[139..145];

    let bit = c[136];
    let digest = p2w12_chip::digest(c, s[DM]);
    let fixed = fixed_root;
    let delta = |i: usize, j: usize| if i == j { one } else { F::default() };
    for i in 0..6 {
        emit(s[START] * (state[i] - vk[i]));
        emit(
            (one - s[END]) * (n[14 + i] - state[i])
                - s[UPDATE] * (one - s[FREE]) * (out[i] - state[i])
                - s[LEAF] * (absorb[i] - state[i]),
        );
        emit((s[HEAD] + s[POW]) * (c[i] - state[i]));
        emit(s[HEAD] * (c[6 + i] - delta(i, 0) * c[MAIN_WIDTH + CONSTANT]));
        emit(
            s[POW]
                * (c[6 + i]
                    - delta(i, 0) * k(10)
                    - delta(i, 1) * c[137]
                    - delta(i, 2) * (c[170] + k(8192) * c[171]) * k(256)
                    - delta(i, 2) * c[172]),
        );
        emit(s[LEAF] * (n[i] - absorb[i]));
        emit(s[LEAF] * (n[6 + i] - delta(i, 0)));
        // Only constrain the sentinel and the unused tail of each partial block.
        let mut padding = s[PAD0] * (absorb[i] - delta(i, 0));
        if S::PERIOD > 8192 && i >= 4 {
            padding = padding + c[S::AUX_START - 1] * (absorb[i] - delta(i, 4));
        }
        if S::SINGLE_L2 && i >= 1 {
            padding = padding + c[S::AUX_START - 1] * (absorb[i] - delta(i, 1));
        }
        emit(
            padding
                + s[PAD2]
                    * (if i >= 2 {
                        absorb[i] - delta(i, 2)
                    } else {
                        F::default()
                    })
                + s[PAD3]
                    * (if i >= 3 {
                        absorb[i] - delta(i, 3)
                    } else {
                        F::default()
                    }),
        );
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
    // The main commitment binds the six words of each public block before beta.
    // The last row is never PUBLIC, so the cyclic transition checks the total.
    let beta = f.challenges[1];
    let b3 = beta * beta * beta;
    let block = absorb.iter().fold(F::default(), |acc, &x| acc * beta + x);
    let pair = absorb[0] * beta + absorb[1];
    let acc = c[S::AUX_START + 6];
    emit(first * acc);
    // The sentinel at offset two belongs only to the sponge.
    let full = b3 * b3 * acc + block;
    let partial = beta * beta * acc + pair;
    emit(
        n[29] - acc - s[PUBLIC] * (full - acc + s[PAD2] * (partial - full)) + last * f.public_eval,
    );
    emit(bit * (one - bit));
    // The main path consumes the sampled index, ending at zero.
    emit(s[MAIN_END] * c[137]);
    emit(s[PATH] * (n[12] - c[137] + s[WEIGHT] * bit));
    emit((s[FIRST] - s[MAIN]) * c[137]);
    emit(s[FIRST] * (c[138] - s[OFFSET]));
    emit(s[PATH] * (n[13] - c[138] * (one + bit * (c[MAIN_WIDTH + CONSTANT] - one))));
    emit(s[Z] * (out[2] * c[173] - one));
    let top = logup::top(c);
    emit(s[HIGH] * (n[12] - top));
    // Byte transcript uses one sentinel per seven bytes and one per final byte.
    emit(s[POW] * (n[12] - k(1 << 56) - k(1 << 24) * c[137] - c[170] - k(8192) * c[171]));
    emit(s[POW] * (n[13] - k(256) - c[172]));
    emit(s[NONCE] * (n[12] - c[170]));
    let mut parts = [F::default(); 2];
    let mut offset = 0;
    for (i, width) in draw_widths(S::BITS as u8).into_iter().enumerate() {
        if width == 0 {
            break;
        }
        let side = usize::from(offset >= S::BITS);
        parts[side] = parts[side] + c[170 + i] * k(1 << (offset - side * S::BITS));
        offset += width as usize;
    }
    emit(s[DRAW] * (n[12] - parts[0]));
    emit(s[DRAW] * (n[13] - parts[1]));
    emit(s[INDEX] * (out[0] - c[137] - k(1 << S::BITS) * c[138] - k(1 << 32) * top));
    emit((s[INDEX] + s[POW_END]) * ((top - k(0xffff_ffff)) * c[173] - one));
}
