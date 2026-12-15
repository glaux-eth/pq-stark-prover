//! Open the layer at its input and output boundaries to test prescribed
//! messages without requiring a preimage of a FORS root.
use super::*;
use crate::SlhAir;
use slh_dsa::{
    sha256::{compress, pk_seed_midstate},
    wots::digits,
};
use stark_core::{Air, Frame};

fn check(message: [u8; 16]) -> (usize, usize) {
    let digits = digits(message);
    let mid = pk_seed_midstate(&[7; 16]);
    let mut layer = LayerTrace {
        tree: 0,
        leaf: 0,
        message,
        digits,
        chains: core::array::from_fn(|i| [i as u8; 16]),
        tips: [[0; 16]; 35],
        auth: [[0; 16]; 9],
    };
    let steps = pool(&digits);
    let active = steps.iter().filter(|s| s.active).count();
    let bypass = steps.iter().filter(|s| s.step == 15).count();

    // Compute the reference tips independently, including direct bypasses.
    let mut pk = [0u8; 640];
    pk[..22].copy_from_slice(&AdrsC::new(0, 0, 1, 0).0);
    for (i, &digit) in digits.iter().enumerate() {
        let mut tip = layer.chains[i];
        for step in digit..15 {
            let mut b = [0; 64];
            b[17] = i as u8;
            b[21] = step;
            b[22..38].copy_from_slice(&tip);
            b[38] = 128;
            b[62..].copy_from_slice(&816u16.to_be_bytes());
            let mut state = mid;
            compress(&mut state, &b);
            tip.copy_from_slice(&state.map(u32::to_be_bytes).as_flattened()[..16])
        }
        layer.tips[i] = tip;
        pk[22 + 16 * i..38 + 16 * i].copy_from_slice(&tip);
    }
    pk[582] = 128;
    pk[638..].copy_from_slice(&5168u16.to_be_bytes());
    let mut mem = vec![Fp::ZERO; MEMORY];
    halves(&mut mem, TIP, layer.tips.as_flattened());
    let mut prev = [0; 8];
    for (v, b) in prev.iter_mut().zip(message.as_chunks::<4>().0) {
        *v = u32::from_be_bytes(*b)
    }
    let mut previous = Step::default();
    let mut serial = Serial::default();
    let mut rows = Vec::with_capacity(520 * 64 + 1);
    for k in 0..520 {
        let step = steps.get(k).copied().unwrap_or_default();
        let block = if k < 510 {
            step.block(0, &layer, prev)
        } else {
            pk.as_chunks::<64>().0[k - 510]
        };
        let init = if k <= 510 { mid } else { prev };
        let mut sha = Compression::new(init, block);
        let mut base = [Fp::ZERO; MAIN_COLS];
        base[INIT..PREV_LO].copy_from_slice(&init.map(Fp::from));
        base[MID..LEAF].copy_from_slice(&mid.map(Fp::from));
        for (i, x) in prev.iter().enumerate() {
            base[PREV_LO + i] = Fp::from(x & 65535);
            base[PREV_HI + i] = Fp::from(x >> 16)
        }
        step.registers(&mut base, previous);
        for r in 0..64 {
            let p = row((192 + k) * 64 + r);
            let mut c = base;
            if r == 0 && step.active {
                c[INV15] = (c[STEP] - fp(15)).inv().unwrap_or_default();
                c[INV14] = (c[STEP] - fp(14)).inv().unwrap_or_default();
            }
            sha.round(&mut c, r, &p);
            serial.fill(&mut c, &p, &mut mem, prev, &digits);
            rows.push(c);
        }
        previous = step;
        prev = sha.state;
    }
    let mut terminal = [Fp::ZERO; MAIN_COLS];
    terminal[MID..LEAF].copy_from_slice(&mid.map(Fp::from));
    for (i, x) in prev.iter().enumerate() {
        terminal[PREV_LO + i] = Fp::from(x & 65535);
        terminal[PREV_HI + i] = Fp::from(x >> 16)
    }
    rows.push(terminal);

    let challenges = [fp(739), fp(73)];
    let mut acc = Fp::ZERO;
    let mut table_counts = vec![0usize; table::ACTIVE_ROWS];
    let mut starts = [0; 35];
    let mut writes = [0; 280];
    let mut reads = [0; 280];
    for (i, pair) in rows.windows(2).enumerate() {
        let p = row(192 * 64 + i);
        let mut c = [Fp::ZERO; 294];
        c[..MAIN_COLS].copy_from_slice(&pair[0]);
        c[MAIN_COLS..AUX].copy_from_slice(&p);
        logup::queries(&c, &p, |t, x, y| {
            let j = table::index(t.as_u64() as usize, x.as_u64() as usize).unwrap();
            let [tag, val, spread, _] = table::entry(j);
            assert_eq!([t, x, y], [tag, val, spread].map(Fp::from));
            table_counts[j] += 1;
        });
        if p[P_R0] * c[START] == Fp::ONE {
            let chain = c[CHAIN].as_u64() as usize;
            starts[chain] += 1;
            assert_eq!(c[STEP], fp(digits[chain] as usize));
        }
        for j in 0..2 {
            let base = p[P_MEM0_ADDR + 2 * j].as_u64() as usize;
            if base < TIP {
                continue;
            }
            let chain = if p[P_WOTS_EMIT_PREV] == Fp::ONE {
                c[TIP_CHAIN]
            } else {
                c[CHAIN]
            };
            let addr = base + 8 * chain.as_u64() as usize;
            if p[P_MEM0_MULT + 2 * j] == -Fp::ONE {
                reads[addr - TIP] += 1
            } else if p[P_WOTS_IN_HI + j] * c[ZERO_STEP] + p[P_WOTS_EMIT_PREV] * c[EMIT_TIP]
                == Fp::ONE
            {
                writes[addr - TIP] += 1
            } else {
                continue;
            }
            assert_eq!(c[MEM0 + j], mem[addr]);
        }
        c[ACC] = acc;
        for (j, (num, den)) in logup::fractions(&c, &p, challenges).into_iter().enumerate() {
            c[AUX + j] = num * den.inv().unwrap();
            acc += c[AUX + j]
        }
        let n: [Fp; 99] =
            core::array::from_fn(|j| if j == 98 { acc } else { pair[1][NEXT_COLS[j]] });
        SlhAir.eval_constraints(
            Frame {
                x: Fp::ONE,
                current: &c,
                next: &n,
                public: &[Fp::ZERO; 12],
                challenges,
                public_eval: Fp::ZERO,
            },
            |x| assert_eq!(x, Fp::ZERO, "pool row {i}"),
        );
    }
    assert_eq!(starts, [1; 35]);
    assert_eq!(reads, [1; 280]);
    assert_eq!(writes, reads);
    // Close the LogUp sum with the external supplies for this interval.
    let [gamma, beta] = challenges;
    let inverse = |t, x, y| {
        (gamma + beta * (fp(t) + beta * (fp(x) + beta * fp(y))))
            .inv()
            .unwrap()
    };
    for (i, n) in table_counts.into_iter().enumerate().filter(|&(_, n)| n > 0) {
        let [t, x, y, _] = table::entry(i);
        acc += fp(n) * inverse(t as usize, x as usize, y as usize)
    }
    for addr in ADRS..ADRS + 5 {
        acc += fp(511) * inverse(64, addr, 0)
    }
    assert_eq!(acc, Fp::ZERO);
    (active, bypass)
}
#[test]
fn worst_case_wots_nf_510() {
    assert_eq!(check([0; 16]), (510, 0));
}
#[test]
fn zero_step_wots_step_15() {
    assert_eq!(check([255; 16]), (77, 32));
    let mut m = [0; 16];
    m[15] = 1;
    assert_eq!(&digits(m)[32..], &[1, 13, 15]);
    assert_eq!(check(m), (496, 1));
}
