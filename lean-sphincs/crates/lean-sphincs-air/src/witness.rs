use crate::{ROWS, columns::*, fp, schedule};
use alloc::{vec, vec::Vec};
use keccak_air::{KeccakPermInput, build_keccak_trace};
use lean_sphincs_core::{
    A, DomainPad, K, LAYERS, MSG_LEN, N, PK_LEN, SIG_LEN, V, VERIFY_PERMUTATIONS,
    keccak::{self, ROUNDS},
    verify_with_trace_and_pad,
};
use pq_field::Fp;
use stark_core::{Columns, Error, Result};

fn bits(c: &mut [Fp], start: usize, bytes: &[u8]) {
    for (i, &byte) in bytes.iter().enumerate() {
        for z in 0..8 {
            c[start + 8 * i + z] = fp(((byte >> z) & 1) as usize);
        }
    }
}

fn words(c: &mut [Fp], bytes: &[u8]) {
    for (dst, &b) in c.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *dst = Fp::from(u32::from_le_bytes(b));
    }
}

/// Generate a witness only for a complete successful core verification.
/// The AIR independently constrains every dispatched block and digest.
pub fn build_trace(
    pk: &[u8; PK_LEN],
    msg: &[u8; MSG_LEN],
    sig: &[u8; SIG_LEN],
    pad: DomainPad,
) -> Result<Columns<Fp>> {
    let trace = verify_with_trace_and_pad(pk, msg, sig, pad).ok_or(Error::Witness)?;
    let perms: Vec<_> = trace
        .permutations
        .iter()
        .map(KeccakPermInput::from)
        .collect();
    let mut main = build_keccak_trace(&perms);
    main.resize_with(MAIN_COLS, || vec![Fp::ZERO; ROWS]);
    for (slot, perm) in perms.iter().enumerate() {
        let start = slot * ROUNDS;
        for (i, &word) in perm.block.as_chunks::<4>().0.iter().enumerate() {
            main[IO + i][start] = Fp::from(u32::from_le_bytes(word));
        }
        let (b, len) = schedule::block(slot);
        if b + 1 == len {
            for (i, &word) in keccak::digest(&perm.output)
                .as_chunks::<4>()
                .0
                .iter()
                .enumerate()
            {
                main[IO + i][start + ROUNDS - 1] = Fp::from(u32::from_le_bytes(word));
            }
        }
    }

    let mut cursor = 0;
    let mut at = 0;
    let mut fors = [0u8; K * A];
    let mut position = 0u32;
    let mut path = 0u32;
    let mut digits = [0u8; V];
    let mut x = [0u8; N];
    let mut q = 0;
    let mut layer = 0;
    let mut c = vec![Fp::ZERO; MAIN_COLS];
    for row in schedule::SEMANTIC..schedule::END {
        let p = schedule::row(row, pad);
        let is = |op: usize| p[op] == Fp::ONE;
        c.fill(Fp::ZERO);
        c[CURSOR] = fp(cursor);
        for (v, &b) in c[KEY..].iter_mut().zip(pk) {
            *v = fp(b as usize);
        }
        for (v, &b) in c[FORS_BITS..].iter_mut().zip(&fors) {
            *v = fp(b as usize);
        }
        for i in 0..30 {
            c[POSITION + i] = Fp::from((position >> i) & 1);
        }
        for i in 0..20 {
            c[PATH + i] = Fp::from((path >> i) & 1);
        }
        for (v, &b) in c[DIGITS..].iter_mut().zip(&digits) {
            *v = fp(b as usize);
        }
        if is(H_MSG) {
            bits(&mut c, PUBLIC, pk);
            bits(&mut c, PUBLIC + PK_LEN * 8, msg);
        }
        let size = if is(ENCODING) {
            4
        } else if is(H_MSG) || is(FORS_LEAF) || is(FORS_PARENT) || is(START) || is(HT_PARENT) {
            N
        } else {
            0
        };
        let private = &sig[at..at + size];
        bits(&mut c, PRIVATE, private);
        at += size;
        if is(START) {
            x.copy_from_slice(private);
            q = digits[0];
        }
        let fire = is(CANDIDATE) && q == 0;
        c[FIRE] = fp(fire as usize);
        c[Q] = fp(q as usize);
        if is(FORS_PARENT) || is(ENCODING) || is(CANDIDATE) || is(TIP) || is(HT_PARENT) {
            for (v, &b) in c[X..].iter_mut().zip(&x) {
                *v = fp(b as usize);
            }
        }

        if is(TIP) {
            digits.copy_within(1.., 0);
            digits[V - 1] = 0;
        } else if is(CANDIDATE) && !fire {
            q -= 1;
        } else {
            let count = if is(FORS_ROOTS) {
                3
            } else if is(WOTS_PK) {
                7
            } else {
                1
            };
            let blocks = &perms[cursor..cursor + count];
            for (i, perm) in blocks.iter().enumerate() {
                words(&mut c[BLOCKS + i * RATE_WORDS..], &perm.block);
            }
            if count > 1 {
                let nodes = if is(FORS_ROOTS) { K } else { V };
                for (v, &b) in c[NODES..NODES + nodes * N]
                    .iter_mut()
                    .zip(blocks.iter().flat_map(|b| &b.block).skip(N + 22))
                {
                    *v = fp(b as usize);
                }
            }
            cursor += count;
            let d = keccak::digest(&perms[cursor - 1].output);
            bits(&mut c, DIGEST, &d);
            if is(H_MSG) {
                fors = core::array::from_fn(|i| (d[i / 8] >> (7 - i % 8)) & 1);
                let tree = u32::from_be_bytes(d[22..26].try_into().unwrap()) & 0x01ff_ffff;
                position = (tree << 5) | u32::from(d[26] & 31);
            } else if is(ENCODING) {
                digits = core::array::from_fn(|i| (d[i / 2] >> (4 * (1 - i % 2))) & 15);
            } else {
                x.copy_from_slice(&d[..N]);
                if is(FORS_LEAF) {
                    path = fors[..A].iter().fold(0, |v, &b| (v << 1) | u32::from(b));
                    fors.copy_within(A.., 0);
                    fors[(K - 1) * A..].fill(0);
                } else if is(WOTS_PK) {
                    path = position & ((1 << LAYERS[layer]) - 1);
                } else if is(FORS_PARENT) || is(HT_PARENT) {
                    path >>= 1;
                    if is(LAYER_LAST) {
                        position >>= LAYERS[layer];
                        layer += 1;
                    }
                }
            }
        }
        for (col, &v) in main.iter_mut().zip(&c) {
            col[row] = v;
        }
    }
    debug_assert_eq!((at, cursor), (SIG_LEN, VERIFY_PERMUTATIONS));
    Ok(main)
}
