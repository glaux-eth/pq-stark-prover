//! Static verifier row schedule for one `Poseidon2W12` + `Fp4` child proof slot.
//!
//! Handles arbitrary `n % 6` sponge padding (`PAD0..=PAD5`), `15`-word (`15 = 6 + 6 + 3`) or
//! `240`-word (`240 = 40 * 6`) public-input Horner accumulation (`PUBLIC6` + `PUBLIC3`),
//! general FRI arities (`4` in L0, `8` and final `4` in L1), and `grinding = 0` (`NONCE` +
//! 3-row `DRAW` / `INDEX` / `REM` bit-width decomposition for any `S::BITS` in `14..=25`).

use crate::{
    engine::{CONSTANT, MAIN_WIDTH, Spec},
    fp, logup, p2w12_chip,
};
use air::Field;
use pq_field::{Fp, Fp4, W};
use pq_hash::poseidon2_w12::Digest;
use stark_core::{Air, Frame, ood_len_ext, root};

pub const START: usize = 0;
pub const END: usize = 1;
pub const PUBLIC6: usize = 2;
pub const PUBLIC3: usize = 3;
pub const HEAD: usize = 4;
pub const UPDATE: usize = 5;
pub const CONT: usize = 6;
pub const ABS: usize = 7;
pub const PAD0: usize = 8;
// Flags 8..14 are reserved for `PAD0 + (n % 6)` (`0..6` sponge tail remainder).
const PAD_SLOTS: usize = 6;
pub const CHALLENGE: usize = PAD0 + PAD_SLOTS;
pub const Z: usize = 15;
pub const NONCE: usize = 16;
pub const DRAW: usize = 17;
pub const INDEX: usize = 18;
pub const REM: usize = 19;
pub const LEAF: usize = 20;
pub const PATH: usize = 21;
pub const DM: usize = 22;
pub const FIRST: usize = 23;
pub const MAIN: usize = 24;
pub const LO: usize = 25;
pub const HI: usize = 26;
pub const POINT: usize = 27;
pub const ROOT: usize = 28;
pub const FIXED: usize = 29;
pub const FREE: usize = 30;
pub const SHORT: usize = 31;
pub const MAIN_END: usize = 32;
pub const FLAGS: usize = 33;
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
            s[j].set(PAD0 + (n % 6));
        }
        *r += 1;
    }
    s[*r].set(UPDATE);
    *r += 1;
    ids
}

fn challenge(s: &mut [Step], r: &mut usize) -> usize {
    duplex(s, r, 15, 0, |_| unreachable!());
    s[*r - 1].set(CHALLENGE);
    port(s.len(), *r - 1, 0)
}

pub fn schedule<S: Spec>() -> (Vec<Step>, Inputs) {
    const {
        assert!(S::PARAMS.grinding == 0);
        assert!(S::BITS >= 14 && S::BITS <= 23);
        assert!(S::Child::PUBLIC_INPUTS_LEN % 6 == 0 || S::Child::PUBLIC_INPUTS_LEN % 6 == 3);
    }
    let port = |r, j| self::port(S::PERIOD, r, j);
    let ports = |r| [port(r, 0), port(r, 1)];
    let mut s = vec![Step::default(); S::PERIOD];
    let public = S::Child::PUBLIC_INPUTS_LEN;
    let full_blocks = public / 6;
    let has_tail3 = public % 6 == 3;
    let public_rows = full_blocks + usize::from(has_tail3);
    let fri_start = 3 + usize::from(S::AUX);
    let rotation = S::PARAMS.blowup.ilog2() as usize;

    let mut t = Inputs::default();
    s[0].set(START);
    s[S::PERIOD - 1].set(END);

    for i in 0..full_blocks {
        s[2 + i].set(PUBLIC6);
        s[2 + i].absorb(Block::Public(6 * i));
        t.public.extend(ports(2 + i));
    }
    if has_tail3 {
        let row = 2 + full_blocks;
        s[row].set(PUBLIC3);
        s[row].absorb(Block::Public(6 * full_blocks));
        t.public.push(port(row, 0));
    }

    let absorb_start = 2 + public_rows;
    let mut r = absorb_start;
    duplex(&mut s, &mut r, 11, public, Block::Public);
    for i in 0..full_blocks {
        s[absorb_start + i].links = ports(2 + i);
    }
    if has_tail3 {
        s[absorb_start + full_blocks].links[0] = port(2 + full_blocks, 0);
    }

    let mut roots = vec![duplex(&mut s, &mut r, 6, 6, |_| Block::Main), vec![]];
    if S::AUX {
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
        14,
        ood_len_ext::<S::Child, Fp4>() * 4,
        Block::Ood,
    );
    t.rho = challenge(&mut s, &mut r);
    t.linear = challenge(&mut s, &mut r);

    for j in 0..S::FRI_ROUNDS {
        roots.push(duplex(&mut s, &mut r, 6, 6, |_| Block::Fri(j)));
        t.betas.push(challenge(&mut s, &mut r));
    }
    t.poly = duplex(&mut s, &mut r, 14, S::PARAMS.final_len * 4, Block::Poly);

    // grinding == 0: absorb 0u64.to_be_bytes() under tag 3 in two rows.
    s[r].set(HEAD);
    s[r].constant = fp(3);
    s[r].set(NONCE);
    s[r].set(CONT);
    s[r + 1].set(UPDATE);
    r += 2;

    let draw_start = r;
    let first_index = r + 1;
    for _ in 0..S::PARAMS.queries {
        s[r].set(HEAD);
        s[r].constant = fp(9);
        s[r].set(CONT);
        s[r].set(DRAW);
        s[r + 1].set(UPDATE);
        s[r + 1].set(INDEX);
        s[r + 2].set(REM);
        r += 3;
    }
    let end_draws = r;

    for j in 0..S::PARAMS.queries {
        let mut q = Query::default();
        for (tree, (len, depth)) in S::OPENINGS.iter().copied().enumerate() {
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
                    s[r].set(PAD0 + (len % 6));
                }
                r += 1;
            }
            if len < 4 {
                group.truncate(1);
            }
            let size = if tree < fri_start {
                S::BITS
            } else {
                depth + (len / 4).ilog2() as usize
            };
            let g = if tree < fri_start {
                root(1 << size)
            } else {
                root(1 << size).inv().unwrap()
            };
            for h in 0..depth {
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
                        W.inv().unwrap().pow(1u64 << (S::BITS - size))
                    };
                    if tree == 0 {
                        step.set(MAIN);
                        step.links[1] = port(first_index + 3 * j, 0);
                    }
                } else {
                    step.set(DM);
                }
                if tree == 0 {
                    q.bits[bit] = port(r, 0);
                } else {
                    step.links[0] = q.bits[bit];
                }
                if h == 1 || (h == 2 && group.len() > 1) {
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
                2 if S::AUX => q.aux = group,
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
    let short_count = end_draws - draw_start;
    assert!(
        r + short_count < S::PERIOD,
        "schedule length {} exceeds period {}",
        r + short_count,
        S::PERIOD
    );
    for i in draw_start..end_draws {
        let tail = &mut s[r + i - draw_start];
        tail.set(SHORT);
        tail.links[1] = port(i, 1);
    }
    (s, t)
}

pub fn eval<const M: usize, S: Spec, F: Field>(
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
    let fixed = child_root.map(F::lift);
    let delta = |i: usize, j: usize| if i == j { one } else { F::default() };

    for i in 0..6 {
        emit(s[START] * (state[i] - F::lift(vk[i])));
        emit(
            (one - s[END]) * (n[14 + i] - state[i])
                - s[UPDATE] * (one - s[FREE]) * (out[i] - state[i])
                - s[LEAF] * (absorb[i] - state[i]),
        );
        emit(s[HEAD] * (c[i] - state[i]));
        emit(s[HEAD] * (c[6 + i] - delta(i, 0) * c[MAIN_WIDTH + CONSTANT]));
        emit(s[LEAF] * (n[i] - absorb[i]));
        emit(s[LEAF] * (n[6 + i] - delta(i, 0)));
        let mut pad = if i >= 3 {
            s[PUBLIC3] * absorb[i]
        } else {
            F::default()
        };
        for j in 0..=i {
            pad = pad + s[PAD0 + j] * (absorb[i] - delta(i, j));
        }
        emit(pad);
        emit(s[DRAW] * (absorb[i] - delta(i, 0) * k(S::BITS as u64) - delta(i, 1)));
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

    let beta = f.challenges[1];
    let b3 = beta * beta * beta;
    let b6 = b3 * b3;
    let block6 = absorb.iter().fold(F::default(), |acc, &x| acc * beta + x);
    let block3 = absorb[..3]
        .iter()
        .fold(F::default(), |acc, &x| acc * beta + x);
    let acc = c[S::AUX_START + 6];
    emit(first * acc);
    emit(
        n[31]
            - acc
            - s[PUBLIC6] * (b6 * acc + block6 - acc)
            - s[PUBLIC3] * (b3 * acc + block3 - acc)
            + last * f.public_eval,
    );

    emit(bit * (one - bit));
    emit(s[MAIN_END] * c[137]);
    emit(s[PATH] * (n[12] - c[137] + s[WEIGHT] * bit));
    emit((s[FIRST] - s[MAIN]) * c[137]);
    emit(s[FIRST] * (c[138] - s[OFFSET]));
    emit(s[PATH] * (n[13] - c[138] * (one + bit * (c[MAIN_WIDTH + CONSTANT] - one))));
    emit(s[Z] * (out[3] * c[173] - one));

    let top = logup::top(c);
    let rem_hi_bits = (32 - S::BITS).saturating_sub(13);
    emit(s[DRAW] * (n[12] - c[170] - k(8192) * c[171]));
    emit(s[INDEX] * (out[0] - c[137] - k(1 << S::BITS) * c[138] - k(1 << 32) * top));
    emit(s[INDEX] * (n[13] - c[138]));
    emit(s[INDEX] * ((top - k(0xffff_ffff)) * c[173] - one));
    emit(s[REM] * (c[138] - c[170] - k(if rem_hi_bits > 0 { 8192 } else { 0 }) * c[171]));
}
