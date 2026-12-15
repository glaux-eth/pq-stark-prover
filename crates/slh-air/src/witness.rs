//! Expand the native verification transcript into one SHA-256 round per row.
use crate::{SLH_L0_ROWS, SLH_SLOTS, columns::*, fp, logup, schedule::*, serial, table};
use alloc::{vec, vec::Vec};
use pq_field::Fp;
use slh_dsa::{
    LayerTrace, PublicKey, Signature, SlhVerifyTrace,
    adrs::AdrsC,
    sha256::{IV, K, seed_block},
    trace_verify_pure,
};
use stark_core::{Columns, Error, Result};

type Row = [Fp; MAIN_COLS];
type State = [u32; 8];
fn split(c: &mut Row, i: usize, x: u32) {
    c[i] = Fp::from(x & 65535);
    c[i + 1] = Fp::from(x >> 16)
}
fn chunks(c: &mut Row, i: usize, mut x: u32, widths: &[usize]) {
    for (j, &w) in widths.iter().enumerate() {
        let v = x & ((1 << w) - 1);
        x >>= w;
        c[i + j] = Fp::from(v);
        c[i + widths.len() + j] = Fp::from(table::spread(v as u16))
    }
}
fn decode(c: &mut Row, i: usize, x: u32, y: u32, z: u32) -> (u32, u32) {
    let even = x ^ y ^ z;
    let odd = (x & y) | (x & z) | (y & z);
    split(c, i, even);
    split(c, i + 2, odd);
    for j in 0..4 {
        c[i + 4 + j] = Fp::from(table::spread(c[i + j].as_u64() as u16))
    }
    (even, odd)
}
struct Compression {
    state: State,
    init: State,
    window: [u32; 16],
    block: [u8; 64],
}
impl Compression {
    fn new(init: State, block: [u8; 64]) -> Self {
        Self {
            state: init,
            init,
            window: [0; 16],
            block,
        }
    }
    fn round(&mut self, c: &mut Row, r: usize, p: &Fixed) {
        let [a, b, x, d, e, f, g, h] = self.state;
        chunks(c, A_CHUNK, a, &A_WIDTH);
        chunks(c, E_CHUNK, e, &E_WIDTH);
        for (i, v) in [(B, b), (C, x), (F_WORD, f), (G, g)] {
            chunks(c, i, v, &[16, 16])
        }
        split(c, D, d);
        split(c, H, h);
        let (big0, _) = decode(
            c,
            SIG0,
            a.rotate_right(2),
            a.rotate_right(13),
            a.rotate_right(22),
        );
        let (big1, _) = decode(
            c,
            SIG1,
            e.rotate_right(6),
            e.rotate_right(11),
            e.rotate_right(25),
        );
        let (_, maj) = decode(c, MAJ, a, b, x);
        let (_, ef) = decode(c, EF, e, f, 0);
        let (_, neg) = decode(c, NEG, !e, g, 0);
        c[WIN..U].copy_from_slice(&self.window.map(Fp::from));
        let w = if r < 16 {
            let copies = logup::copies(c, p);
            c[U..INIT].copy_from_slice(&copies);
            u32::from_be_bytes(self.block.as_chunks::<4>().0[r])
        } else {
            let u = self.window[1];
            let v = self.window[14];
            chunks(c, U, u, &U_WIDTH);
            chunks(c, V, v, &V_WIDTH);
            let (s0, _) = decode(c, S0, u.rotate_right(7), u.rotate_right(18), u >> 3);
            let (s1, _) = decode(c, S1, v.rotate_right(17), v.rotate_right(19), v >> 10);
            let wide = s0 as u64 + s1 as u64 + self.window[9] as u64 + self.window[0] as u64;
            c[CARRY_W] = Fp::from((wide >> 32) as u32);
            wide as u32
        };
        split(c, W_LO, w);
        self.window.rotate_left(1);
        self.window[15] = w;
        let t = h as u64 + big1 as u64 + (ef | neg) as u64 + K[r] as u64 + w as u64;
        let mut next = [
            t + big0 as u64 + maj as u64,
            a as u64,
            b as u64,
            x as u64,
            t + d as u64,
            e as u64,
            f as u64,
            g as u64,
        ];
        if r == 63 {
            for (v, init) in next.iter_mut().zip(self.init) {
                *v += init as u64
            }
            for (j, i) in [1, 2, 3, 5, 6, 7].into_iter().enumerate() {
                c[DM + j] = Fp::from((next[i] >> 32) as u32)
            }
        }
        c[CARRY_A] = Fp::from((next[0] >> 32) as u32);
        c[CARRY_E] = Fp::from((next[4] >> 32) as u32);
        self.state = next.map(|x| x as u32)
    }
}

#[derive(Default, Copy, Clone)]
struct Step {
    chain: usize,
    step: usize,
    start: bool,
    active: bool,
}
impl Step {
    fn registers(self, c: &mut Row, previous: Self) {
        let zero = self.active && self.step == 15;
        let end = self.active && self.step == 14;
        let emit = previous.active && previous.step == 14;
        c[ACTIVE..INV15].copy_from_slice(
            &[
                self.active as usize,
                self.start as usize,
                self.chain,
                self.step,
                zero as usize,
                end as usize,
                (zero || end) as usize,
                emit as usize,
                if emit { previous.chain } else { 0 },
            ]
            .map(fp),
        );
    }
    fn block(self, l: usize, layer: &LayerTrace, prev: State) -> [u8; 64] {
        let mut addr = AdrsC::new(l, layer.tree, 0, layer.leaf);
        addr.set_chain(self.chain as u32);
        addr.set_hash(self.step as u32);
        let mut block = [0; 64];
        block[..22].copy_from_slice(&addr.0);
        if self.start {
            block[22..38].copy_from_slice(&layer.chains[self.chain])
        } else if self.active {
            block[22..38].copy_from_slice(&prev.map(u32::to_be_bytes).as_flattened()[..16])
        }
        block[38] = 128;
        block[62..].copy_from_slice(&816u16.to_be_bytes());
        block
    }
}
fn pool(digits: &[u8; 35]) -> [Step; 510] {
    let mut out = [Step::default(); 510];
    let mut k = 0;
    for (chain, &d) in digits.iter().enumerate() {
        for step in d..=14.max(d) {
            out[k] = Step {
                chain,
                step: step as usize,
                start: step == d,
                active: true,
            };
            k += 1;
        }
    }
    out
}
fn halves(mem: &mut [Fp], addr: usize, data: &[u8]) {
    for (v, &b) in mem[addr..].iter_mut().zip(data.as_chunks::<2>().0) {
        *v = fp(u16::from_be_bytes(b) as usize)
    }
}
fn memory(trace: &SlhVerifyTrace, pk: &[u8; 32], msg: &[u8; 32]) -> Vec<Fp> {
    let mut mem = vec![Fp::ZERO; MEMORY];
    halves(&mut mem, PK, pk);
    halves(&mut mem, MSG, msg);
    halves(&mut mem, RAND, &trace.blocks[1][..16]);
    mem[FORS..DIGIT].copy_from_slice(&trace.indices.map(fp));
    for (l, layer) in trace.layers.iter().enumerate() {
        let t = layer.tree;
        mem[DIGIT + l] = fp(layer.leaf);
        let j = ADRS + l * 5;
        mem[j..j + 5].copy_from_slice(
            &[
                t & 255,
                t >> 8 & 65535,
                t >> 24 & 65535,
                t >> 40,
                layer.leaf as u64,
            ]
            .map(|x| fp(x as usize)),
        );
        halves(&mut mem, TIP + 280 * l, layer.tips.as_flattened());
    }
    mem
}
fn registers(c: &mut Row, s: usize, trace: &SlhVerifyTrace) {
    match s {
        6..188 => {
            let i = (s - 6) / 13;
            let h = (s - 6) % 13;
            let idx = (i << 12) + trace.indices[i];
            c[LEAF] = fp(trace.layers[0].leaf);
            c[TREE_IDX] = fp(idx >> h);
            if h > 0 {
                c[DIR] = fp(idx >> (h - 1) & 1)
            }
        }
        188 => c[LEAF] = fp(trace.layers[0].leaf),
        192..3895 => {
            let k = (s - 192) % 529;
            let leaf = trace.layers[(s - 192) / 529].leaf;
            if k <= 510 {
                c[LEAF] = fp(leaf)
            }
            if k >= 520 {
                c[TREE_IDX] = fp(leaf >> (k - 519));
                c[DIR] = fp(leaf >> (k - 520) & 1)
            }
        }
        _ => {}
    }
}

#[derive(Default)]
struct Serial {
    nib: Fp,
    sum: Fp,
    bit: usize,
}
impl Serial {
    fn fill(&mut self, c: &mut Row, p: &Fixed, mem: &mut [Fp], prev: State, digits: &[u8; 35]) {
        let op = (0..6).fold(0, |v, b| v + ((p[P_OP_BIT + b].as_u64() as usize) << b));
        c[NIB] = self.nib;
        c[CSUM] = self.sum;
        for j in 0..2 {
            let mut addr = p[P_MEM0_ADDR + 2 * j].as_u64() as usize;
            if p[P_WOTS_IN_HI + j] == Fp::ONE {
                addr = if c[ZERO_STEP] == Fp::ONE {
                    addr + 8 * c[CHAIN].as_u64() as usize
                } else {
                    0
                };
            }
            if p[P_WOTS_EMIT_PREV] == Fp::ONE {
                addr = if c[EMIT_TIP] == Fp::ONE {
                    addr + 8 * c[TIP_CHAIN].as_u64() as usize
                } else {
                    0
                };
            }
            if (ROOTS..TIP).contains(&addr) && p[P_MEM0_MULT + 2 * j] == Fp::ONE {
                mem[addr] = fp((prev[(addr - ROOTS) % 8 / 2] >> (16 * (1 - j)) & 65535) as usize)
            }
            c[MEM0 + j] = mem[addr];
        }
        match op {
            PUB_INIT..DECODE | TREE | 33 => {
                c[RC0] = c[MEM0];
                c[RC1] = c[MEM1]
            }
            DECODE..TREE => {
                for j in 0..2 {
                    let tag = p[P_RC0_TAG + j].as_u64() as usize;
                    if tag != 49 {
                        let w = tag - 32;
                        let shift = 32 - self.bit % 32 - w;
                        c[RC0 + j] = fp((prev[self.bit / 32] as usize >> shift) & ((1 << w) - 1));
                        self.bit += w;
                    }
                }
            }
            NIBBLE..CHECK_ROOT => c[RC0] = fp(digits[p[P_CONST_B].as_u64() as usize % 64] as usize),
            CHECK_ROOT => {}
            CHAIN_RANGE => {
                c[RC0] = c[CHAIN];
                c[RC1] = fp(34) - c[CHAIN]
            }
            _ => {}
        }
        // The register updates depend only on the inputs, never the equality residuals.
        let out = serial::instruction(op, c, &[Fp::ZERO; 12], Fp::ZERO, Fp::ZERO);
        self.nib = out[0];
        self.sum = out[1]
    }
}

pub fn build_slh_trace(pk: &[u8; 32], msg: &[u8; 32], sig: &Signature) -> Result<Columns<Fp>> {
    let trace = trace_verify_pure(&PublicKey::from_bytes(pk), msg, sig).ok_or(Error::Witness)?;
    let mut mem = memory(&trace, pk, msg);
    let mut blocks = trace.blocks.iter().copied();
    let mut cols = vec![vec![Fp::ZERO; SLH_L0_ROWS]; MAIN_COLS];
    let mut counts = vec![0u32; table::ACTIVE_ROWS];
    let mut prev = trace.midstate;
    let mut serial = Serial::default();
    let mut previous = Step::default();
    let pools: Vec<_> = trace
        .layers
        .iter()
        .map(|layer| pool(&layer.digits))
        .collect();
    for s in 0..SLH_SLOTS {
        let l = (s.saturating_sub(192) / 529).min(6);
        let layer = &trace.layers[l];
        let k = s.saturating_sub(192) % 529;
        let mut step = Step::default();
        let block = match s {
            5 | 3895..4095 => [0; 64],
            4095 => seed_block(&pk[..16].try_into().unwrap()),
            192..3895 if k < 510 => {
                step = pools[l][k];
                let b = step.block(l, layer, prev);
                if step.active && step.step < 15 && blocks.next() != Some(b) {
                    return Err(Error::Witness);
                }
                b
            }
            _ => blocks.next().ok_or(Error::Witness)?,
        };
        let first = row(s * 64);
        let init = if first[P_INIT_IV] == Fp::ONE {
            IV
        } else if first[P_INIT_CHAIN] == Fp::ONE {
            prev
        } else {
            trace.midstate
        };
        let mut sha = Compression::new(init, block);
        let mut base = [Fp::ZERO; MAIN_COLS];
        base[INIT..PREV_LO].copy_from_slice(&init.map(Fp::from));
        base[MID..LEAF].copy_from_slice(&trace.midstate.map(Fp::from));
        for (j, x) in prev.into_iter().enumerate() {
            base[PREV_LO + j] = Fp::from(x & 65535);
            base[PREV_HI + j] = Fp::from(x >> 16)
        }
        registers(&mut base, s, &trace);
        step.registers(&mut base, previous);
        for r in 0..64 {
            let i = s * 64 + r;
            let p = row(i);
            let mut c = base;
            if r == 0 && step.active {
                c[INV15] = (c[STEP] - fp(15)).inv().unwrap_or_default();
                c[INV14] = (c[STEP] - fp(14)).inv().unwrap_or_default();
            }
            sha.round(&mut c, r, &p);
            serial.fill(&mut c, &p, &mut mem, prev, &layer.digits);
            let mut valid = true;
            logup::queries(&c, &p, |tag, x, _| {
                if let Some(idx) = table::index(tag.as_u64() as usize, x.as_u64() as usize) {
                    counts[idx] += 1
                } else {
                    valid = false
                }
            });
            if !valid {
                return Err(Error::Witness);
            }
            for (col, x) in cols.iter_mut().zip(c) {
                col[i] = x
            }
        }
        previous = step;
        prev = sha.state;
    }
    if blocks.next().is_some() || prev != trace.midstate {
        return Err(Error::Witness);
    }
    for (v, count) in cols[MULT].iter_mut().zip(counts) {
        *v = Fp::from(count)
    }
    Ok(cols)
}

#[cfg(test)]
mod edges;
