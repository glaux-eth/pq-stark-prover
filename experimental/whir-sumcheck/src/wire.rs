use super::*;
use pq_hash::{K384, K384Tag as Tag, keccak256};

pub type Digest = Vec<u8>;
pub fn hash(h: usize, tag: Tag, data: &[u8]) -> Digest {
    if h == 32 {
        keccak256(&[&[0x80, tag as u8], data].concat()).to_vec()
    } else {
        K384::hash(tag, data)[..h].to_vec()
    }
}
pub struct Transcript(pub Digest);
impl Transcript {
    pub fn new(h: usize, statement: &[u8]) -> Self {
        Self(hash(h, Tag::TranscriptInit, statement))
    }
    pub fn absorb(&mut self, msg: &[u8]) {
        self.0 = hash(
            self.0.len(),
            Tag::TranscriptAbsorb,
            &[&self.0[..], msg].concat(),
        );
    }
    pub fn draw(&mut self, ood: bool) -> F {
        loop {
            self.0 = hash(self.0.len(), Tag::TranscriptSqueeze, &self.0);
            if let Some(x) = F::from_be_bytes_checked(self.0[..32].try_into().unwrap())
                && (!ood || x.0[3] != Fp::ZERO)
            {
                return x;
            }
        }
    }
    pub fn grind(&self, nonce: u64) -> Digest {
        hash(
            self.0.len(),
            Tag::TranscriptPow,
            &[&self.0[..], &nonce.to_be_bytes()].concat(),
        )
    }
    pub fn queries(&self, l: Layer) -> Vec<usize> {
        let mut ids = Vec::new();
        for i in 0..l.queries.div_ceil(8) {
            let block = hash(
                32,
                Tag::TranscriptQuery,
                &[&self.0[..], &(i as u32).to_be_bytes()].concat(),
            );
            for word in block.as_chunks::<4>().0 {
                ids.push(u32::from_be_bytes(*word) as usize & (l.rows - 1));
            }
        }
        ids.truncate(l.queries);
        ids.sort_unstable();
        ids.dedup();
        ids
    }
}

pub struct Tree {
    pub leaves: Vec<Vec<u8>>,
    nodes: Vec<Digest>,
}
impl Tree {
    pub fn new(h: usize, l: Layer, f: &[F]) -> Self {
        let mut leaves: Vec<_> = (0..l.rows)
            .map(|_| Vec::with_capacity(l.width * l.limb_bytes))
            .collect();
        for j in 0..l.width {
            let mut column = vec![F::ZERO; l.rows];
            for (dst, src) in column.iter_mut().zip(f.chunks_exact(l.width)) {
                *dst = src[j];
            }
            fft(&mut column);
            for (row, x) in leaves.iter_mut().zip(column) {
                row.extend(&x.to_be_bytes()[..l.limb_bytes]);
            }
        }
        let mut nodes = vec![vec![]; 2 * l.rows];
        for (dst, row) in nodes[l.rows..].iter_mut().zip(&leaves) {
            *dst = hash(h, Tag::Leaf, row);
        }
        for i in (1..l.rows).rev() {
            nodes[i] = hash(h, Tag::Inner, &nodes[2 * i..2 * i + 2].concat());
        }
        Self { leaves, nodes }
    }
    pub fn root(&self) -> &[u8] {
        &self.nodes[1]
    }
    pub fn open(&self, ids: &[usize], out: &mut Vec<u8>) {
        for &i in ids {
            out.extend(&self.leaves[i]);
        }
        let mut active: Vec<_> = ids.iter().map(|i| i + self.leaves.len()).collect();
        while active[0] > 1 {
            for &i in &active {
                if active.binary_search(&(i ^ 1)).is_err() {
                    out.extend(&self.nodes[i ^ 1]);
                }
            }
            active.iter_mut().for_each(|i| *i /= 2);
            active.dedup();
        }
    }
}

pub fn take<'a>(src: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    src.split_off(..n)
}
pub fn field(src: &mut &[u8]) -> Option<F> {
    F::from_be_bytes_checked(take(src, 32)?.try_into().ok()?)
}

pub fn authenticate(
    src: &mut &[u8],
    l: Layer,
    root: &[u8],
    ids: &[usize],
    r: &[F],
) -> Option<Vec<(F, F)>> {
    let h = root.len();
    let mut active = Vec::new();
    let mut values = Vec::new();
    let omega = TWO_ADIC_GENERATORS[l.rows.ilog2() as usize];
    for &id in ids {
        let row = take(src, l.width * l.limb_bytes)?;
        active.push((id, hash(h, Tag::Leaf, row)));
        let v = row
            .chunks_exact(l.limb_bytes)
            .map(|w| {
                let mut word = [0; 32];
                word[..w.len()].copy_from_slice(w);
                F::from_be_bytes_checked(word)
            })
            .collect::<Option<Vec<_>>>()?;
        values.push((F::from(omega.pow(id as u64)), evaluate(v, r)));
    }
    for _ in 0..l.rows.ilog2() {
        let mut parents = vec![];
        let mut it = active.into_iter().peekable();
        while let Some((id, d)) = it.next() {
            let pair = if id & 1 == 1 {
                [take(src, h)?, &d].concat()
            } else if it.peek().is_some_and(|x| x.0 == id + 1) {
                [d, it.next()?.1].concat()
            } else {
                [&d[..], take(src, h)?].concat()
            };
            parents.push((id / 2, hash(h, Tag::Inner, &pair)));
        }
        active = parents;
    }
    (active[0].1 == root).then_some(values)
}

fn fft(a: &mut [F]) {
    let log = a.len().ilog2();
    for i in 0..a.len() {
        let j = i.reverse_bits() >> (usize::BITS - log);
        if i < j {
            a.swap(i, j);
        }
    }
    for level in 1..=log {
        let w = TWO_ADIC_GENERATORS[level as usize];
        for row in a.chunks_exact_mut(1 << level) {
            let (lo, hi) = row.split_at_mut(row.len() / 2);
            let mut x = Fp::ONE;
            for (u, v) in lo.iter_mut().zip(hi) {
                let t = v.mul_base(x);
                (*u, *v) = (*u + t, *u - t);
                x *= w;
            }
        }
    }
}
