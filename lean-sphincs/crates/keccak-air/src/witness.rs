use crate::{KeccakPermInput, columns::*};
use alloc::vec;
use lean_sphincs_core::keccak::{self, RC, ROUNDS, State};
use pq_field::Fp;
use stark_core::Columns;

fn bits(cols: &mut Columns<Fp>, row: usize, offset: usize, lanes: &[u64]) {
    for (i, &lane) in lanes.iter().enumerate() {
        for z in 0..64 {
            cols[offset + i * 64 + z][row] = Fp::from(((lane >> z) & 1) as u32);
        }
    }
}

pub fn public_words(output: &State) -> [Fp; LIMBS] {
    core::array::from_fn(|i| Fp::from((output[i / 2] >> (32 * (i % 2))) as u32))
}

/// The verifier constructs this schedule from its own ordered statement.
pub fn fixed_columns(perms: &[KeccakPermInput]) -> Columns<Fp> {
    let mut cols = vec![vec![Fp::ZERO; (perms.len() * ROUNDS).next_power_of_two()]; PREP_COLS];
    for (i, perm) in perms.iter().enumerate() {
        let start = i * ROUNDS;
        let last = start + ROUNDS - 1;
        cols[IS_ROUND_0][start] = Fp::ONE;
        cols[IS_ROUND_23][last] = Fp::ONE;
        cols[IS_CHAINED][start] = Fp::from(u32::from(perm.is_chained));
        for (r, rc) in RC.iter().enumerate() {
            cols[ACTIVE][start + r] = Fp::ONE;
            bits(&mut cols, start + r, RC_BITS, core::slice::from_ref(rc));
        }
        for (j, &word) in perm.block.as_chunks::<4>().0.iter().enumerate() {
            cols[IO + j][start] = Fp::from(u32::from_le_bytes(word));
        }
        if i + 1 == perms.len() {
            cols[FINAL][last] = Fp::ONE;
        } else {
            for (j, word) in public_words(&perm.output).into_iter().enumerate() {
                cols[IO + j][last] = word;
            }
        }
    }
    cols
}

/// Recompute all states from the blocks, independently of claimed outputs.
pub fn build_keccak_trace(perms: &[KeccakPermInput]) -> Columns<Fp> {
    let mut cols = vec![vec![Fp::ZERO; (perms.len() * ROUNDS).next_power_of_two()]; MAIN_COLS];
    let mut state = [0; 25];
    for (i, perm) in perms.iter().enumerate() {
        if !perm.is_chained {
            state = [0; 25];
        }
        keccak::absorb(&mut state, &perm.block);
        for (r, rc) in RC.into_iter().enumerate() {
            let row = i * ROUNDS + r;
            bits(&mut cols, row, INPUT, &state);
            let (c, b) = keccak::theta_rho_pi(&state);
            bits(&mut cols, row, PARITY, &c);
            bits(&mut cols, row, THETA_RHO_PI, &b);
            state = keccak::chi(&b);
            bits(&mut cols, row, CHI_0, &state[..1]);
            state[0] ^= rc;
        }
    }
    cols
}
