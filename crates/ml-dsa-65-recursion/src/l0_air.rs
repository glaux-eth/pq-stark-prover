//! Statement-independent, constant-VK 2,048-row Goldilocks L0 STARK AIR
//! proving pure FIPS 204 `ML-DSA-65` (`SCHEME_ID = 0x04`) over `Poseidon2W12`.
//!
//! Every witness-dependent object (`pk`, `tr`, `A`, `t1`, `mu`, `z`, `c`, `h`,
//! `w1`, `c_tilde`, and `SampleInBall`) lives in `main` columns and is verified
//! 100% in-circuit under a single verifier-pinned fixed program (`l0_key()`),
//! enabling multi-signer recursive folding (`L0 -> L1a -> L1b -> L2`) across
//! distinct `ML-DSA-65` keys and signatures without ever trusting a prover key.

use std::sync::OnceLock;

use air::Field;
use ml_dsa_65::{
    BETA, CHALLENGE_LEN, GAMMA1, GAMMA2, K, L, N, OMEGA, Q, SIG_LEN, TAU, shake::shake256,
};
use pq_field::{Fp, Fp3};
use pq_hash::Poseidon2W12;
use stark_core::{Air, Columns, Error, Frame, Key, Params, PreprocessedCommit, Proof, Result};

use crate::{
    encoding::{
        Hash, MLDSA_PK_LEN, MLDSA_SIG_LEN, SCHEME_ID_ML_DSA_65, Word32, signing_message, w32,
    },
    p2w12_chip,
    roster::{ExpandedPublicKey, MLDSA_KEY_ID_TAG, Poly, signed_fp, unpack_bits, xof_extend},
};

pub const ROWS: usize = 2048;
pub const PERIOD: usize = ROWS;
pub const PUBLIC_INPUTS_LEN: usize = 20;
pub const MAX_DEGREE: usize = 8;

/// L0 STARK parameters tuned for 4-layer recursion (`blowup = 64`, `30` queries,
/// `24`-bit grinding, `arity = 8`, `final_len = 32`).
pub const L0_PARAMS: Params = Params {
    blowup: 64,
    queries: 30,
    dedup_queries: false,
    grinding: 24,
    arity: 8,
    final_len: 32,
};

pub type MlDsa65L0Proof = Proof<Poseidon2W12>;
pub type MlDsa65L0Cache = PreprocessedCommit<Poseidon2W12>;
pub type MlDsa65L0Key = Key<Poseidon2W12>;

// Keccak-f[1600] constants.
const RATE_BYTES: usize = 136;
const RATE_WORDS: usize = RATE_BYTES / 4; // 34
const RATE_BITS: usize = RATE_BYTES * 8; // 1088
const STATE_LEN: usize = 1600;

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROT: [usize; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

// Row schedule constants.
const TR_BLOCKS: usize = 15; // 1952 B pk -> 14 * 136 + 48 B
const TR_SQUEEZE_ROW: usize = TR_BLOCKS * 25; // 375
const MU_ABSORB_ROW: usize = TR_SQUEEZE_ROW + 1; // 376
const MU_SQUEEZE_ROW: usize = MU_ABSORB_ROW + 25; // 401
const CHAL_START_ROW: usize = MU_SQUEEZE_ROW + 1; // 402
const CHAL_BLOCKS: usize = 7; // 64 B mu + 768 B w1 = 832 B -> 6 * 136 + 16 B
const CHAL_SQUEEZE_ROW: usize = CHAL_START_ROW + CHAL_BLOCKS * 25; // 577
const BALL_ABSORB_ROW: usize = CHAL_SQUEEZE_ROW + 1; // 578
const BALL_SQ_0_ROW: usize = BALL_ABSORB_ROW + 25; // 603
const BALL_SQ_1_ROW: usize = BALL_SQ_0_ROW + 25; // 628
const BALL_SQ_2_ROW: usize = BALL_SQ_1_ROW + 25; // 653

const ARITH_ROWS: usize = K * N; // 6 * 256 = 1536 (rows 0..1536)
const P2_TR_0_ROW: usize = ARITH_ROWS; // 1536
const P2_TR_1_ROW: usize = ARITH_ROWS + 1; // 1537
const P2_TR_2_ROW: usize = ARITH_ROWS + 2; // 1538

const FY_START_ROW: usize = 1600;
const FY_STEPS: usize = 400; // 128 + 136 + 136 candidate bytes
const FY_CHECK_ROW: usize = FY_START_ROW + FY_STEPS; // 2000

// Arithmetic bounds.
const LIMIT: i64 = (GAMMA1 - BETA - 1) as i64; // 524_091
const G: i64 = GAMMA2 as i64; // 261_888

// Shifted main columns (0..1934).
const STATE_BITS: usize = 0;
const P2_CHAIN: usize = STATE_BITS + STATE_LEN; // 1600..1612
const PUB_COLS: usize = P2_CHAIN + 12; // 1612..1632
const TR_WORDS: usize = PUB_COLS + PUBLIC_INPUTS_LEN; // 1632..1648
const MU_WORDS: usize = TR_WORDS + 16; // 1648..1664
const CTILDE_WORDS: usize = MU_WORDS + 16; // 1664..1676
const CONST_END: usize = CTILDE_WORDS + 12; // 1676
const WEIGHT_COL: usize = CONST_END; // 1676
const FY_COUNT: usize = WEIGHT_COL + 1; // 1677
const BALL_C: usize = FY_COUNT + 1; // 1678..1934
const SHIFTED_MAIN_END: usize = BALL_C + N; // 1934

// Unshifted main columns (1934..4320).
const KECCAK_C: usize = SHIFTED_MAIN_END; // 1934..2254
const KECCAK_THETA: usize = KECCAK_C + 320; // 2254..2574
const INPUT_BITS: usize = KECCAK_THETA + 320; // 2574..3662
const P2_IN: usize = INPUT_BITS + RATE_BITS; // 3662..3674
const P2_TAPS: usize = P2_IN + 12; // 3674..3792
const A_COLS: usize = P2_TAPS + 118; // 3792..3797
const T1_BITS: usize = A_COLS + L; // 3797..3807
const Z_COLS: usize = T1_BITS + 10; // 3807..3812
const C_COL: usize = Z_COLS + L; // 3812
const HINT_COL: usize = C_COL + 1; // 3813
const SLACK_BITS: usize = HINT_COL + 1; // 3814..3820
const W_COL: usize = SLACK_BITS + 6; // 3820
const K_COL: usize = W_COL + 1; // 3821
const U_COL: usize = K_COL + 1; // 3822
const ARITH_LANE: usize = U_COL + 1; // 3823..3994

// Relative offsets inside ARITH_LANE (171 bits).
const Z_PLUS: usize = 0;
const Z_MINUS: usize = Z_PLUS + 20;
const TOP_BITS: usize = Z_MINUS + 20;
const QUOT_BITS: usize = TOP_BITS + 54;
const HIGH: usize = QUOT_BITS + 31;
const OUTPUT: usize = HIGH + 4;
const MAG: usize = OUTPUT + 4;
const REST: usize = MAG + 18;
const POS: usize = REST + 18;
const EXTRA: usize = POS + 1;
const LANE_WIDTH: usize = EXTRA + 1; // 171

const FY_CAND_BITS: usize = ARITH_LANE + LANE_WIDTH; // 3994..4002
const FY_DIFF_BITS: usize = FY_CAND_BITS + 8; // 4002..4010
const FY_DONE: usize = FY_DIFF_BITS + 8; // 4010
const FY_REM_INV: usize = FY_DONE + 1; // 4011
const FY_IN_RANGE: usize = FY_REM_INV + 1; // 4012
const FY_SIGN_BIT: usize = FY_IN_RANGE + 1; // 4013
const FY_IS_I: usize = FY_SIGN_BIT + 1; // 4014..4063
const FY_SEL: usize = FY_IS_I + TAU; // 4063..4319
const PAD_MAIN: usize = FY_SEL + N; // 4319
pub const MAIN_COLS: usize = PAD_MAIN + 1; // 4320 (720 * 6)

// Fixed columns (0..102, 17 * 6).
const F_ONE: usize = 0;
const F_FIRST_ROW: usize = 1;
const F_LAST_ROW: usize = 2;
const F_ABSORB: usize = 3;
const F_ROUND: usize = 4;
const F_IOTA: usize = 5; // 5..69 (64 bits)
const F_TR_ABS_0: usize = F_IOTA + 64; // 69
const F_TR_ABS_MID: usize = 70;
const F_TR_ABS_LAST: usize = 71;
const F_TR_SQUEEZE: usize = 72;
const F_MU_ABSORB: usize = 73;
const F_MU_SQUEEZE: usize = 74;
const F_CHAL_ABS_0: usize = 75;
const F_CHAL_ABS_MID: usize = 76;
const F_CHAL_ABS_LAST: usize = 77;
const F_CHAL_SQUEEZE: usize = 78;
const F_BALL_ABSORB: usize = 79;
const F_BALL_SQ_0: usize = 80;
const F_BALL_SQ_1: usize = 81;
const F_BALL_SQ_2: usize = 82;
const F_ARITH_ACTIVE: usize = 83;
const F_POLY_FIRST: usize = 84;
const F_POLY_LAST: usize = 85;
const F_ARITH_FINISH: usize = 86;
const F_SELECT: usize = 87; // 87..92 (5 cols)
const F_P2_TR_0: usize = 92;
const F_P2_TR_1: usize = 93;
const F_P2_TR_2: usize = 94;
const F_FY_START: usize = 95;
const F_FY_ACTIVE: usize = 96;
const F_FY_CHECK: usize = 97;
pub const FIXED_COLS: usize = 102; // padded to multiple of 6 (98..102 = 0)

pub const AUX_COLS: usize = 30;
const SHIFTED_LEN: usize = SHIFTED_MAIN_END + AUX_COLS; // 1964

const NEXT_COLS_ARR: [usize; SHIFTED_LEN] = {
    let mut cols = [0; SHIFTED_LEN];
    let mut i = 0;
    while i < SHIFTED_LEN {
        cols[i] = if i < SHIFTED_MAIN_END {
            i
        } else {
            MAIN_COLS + FIXED_COLS + (i - SHIFTED_MAIN_END)
        };
        i += 1;
    }
    cols
};

pub const NUM_CONSTRAINTS: usize = 68 + 5404 + 160 + 201 + 1149 + 42; // 7024

const _: () = {
    assert!(MAIN_COLS.is_multiple_of(6));
    assert!(FIXED_COLS.is_multiple_of(6));
    assert!(PUBLIC_INPUTS_LEN % 6 == 2);
    assert!(NEXT_COLS_ARR[SHIFTED_LEN - 1] >= MAIN_COLS + FIXED_COLS);
};

fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}

fn set_bits(cols: &mut Columns<Fp>, row: usize, base: usize, len: usize, value: u64) {
    for (i, col) in cols[base..base + len].iter_mut().enumerate() {
        col[row] = Fp::from(((value >> i) & 1) as u32);
    }
}

fn pack_le<F: Field>(bits: &[F]) -> F {
    bits.iter().rev().fold(F::default(), |x, &b| x + x + b)
}

fn signed_pack<F: Field>(bits: &[F]) -> F {
    let (&sign, rest) = bits.split_last().unwrap();
    rest.iter()
        .rev()
        .fold(F::default() - sign, |a, &b| a + a + b)
}

fn scale<F: Field>(mut value: F, mut n: u32) -> F {
    let mut result = F::default();
    while n != 0 {
        if n & 1 == 1 {
            result = result + value;
        }
        n >>= 1;
        value = value + value;
    }
    result
}

fn xor<F: Field>(a: F, b: F) -> F {
    a + b - (a + a) * b
}

fn fold_bits<F: Field>(init: F, bits: &[F], beta: F) -> F {
    bits.iter().fold(init, |acc, &b| acc * beta + b)
}

fn fold_nibbles<F: Field>(init: F, bits: &[F], beta: F) -> F {
    bits.as_chunks::<4>()
        .0
        .iter()
        .fold(init, |acc, chunk| acc * beta + pack_le(chunk))
}

fn fold_bytes<F: Field>(init: F, bits: &[F], beta: F) -> F {
    bits.as_chunks::<8>()
        .0
        .iter()
        .fold(init, |acc, chunk| acc * beta + pack_le(chunk))
}

fn pack_w32_from_bits<F: Field>(bits_256: &[F]) -> [F; 6] {
    let two56 = F::lift(Fp::from(256));
    let mut out = [F::default(); 6];
    for (word, part) in out.iter_mut().zip(bits_256.chunks(48)) {
        *word = part
            .as_chunks::<8>()
            .0
            .iter()
            .fold(F::default(), |acc, byte_bits| {
                acc * two56 + pack_le(byte_bits)
            });
    }
    out
}

/// Build the 100% statement- and signature-independent fixed schedule for `MlDsa65RecL0Air`.
pub fn fixed_columns() -> Columns<Fp> {
    let mut f = vec![vec![Fp::ZERO; ROWS]; FIXED_COLS];
    f[F_ONE].fill(Fp::ONE);
    f[F_FIRST_ROW][0] = Fp::ONE;
    f[F_LAST_ROW][ROWS - 1] = Fp::ONE;

    fn schedule_rounds(f: &mut Columns<Fp>, absorb_row: Option<usize>, start_round_row: usize) {
        if let Some(r) = absorb_row {
            f[F_ABSORB][r] = Fp::ONE;
        }
        for (k, &rc) in RC.iter().enumerate() {
            let r = start_round_row + k;
            f[F_ROUND][r] = Fp::ONE;
            set_bits(f, r, F_IOTA, 64, rc);
        }
    }

    // 1. TR: 15 blocks (rows 0..375), squeeze at 375.
    for blk in 0..TR_BLOCKS {
        let r = blk * 25;
        schedule_rounds(&mut f, Some(r), r + 1);
        if blk == 0 {
            f[F_TR_ABS_0][r] = Fp::ONE;
        } else if blk + 1 < TR_BLOCKS {
            f[F_TR_ABS_MID][r] = Fp::ONE;
        } else {
            f[F_TR_ABS_LAST][r] = Fp::ONE;
        }
    }
    f[F_TR_SQUEEZE][TR_SQUEEZE_ROW] = Fp::ONE;

    // 2. MU: 1 block (absorb 376, rounds 377..401, squeeze 401).
    schedule_rounds(&mut f, Some(MU_ABSORB_ROW), MU_ABSORB_ROW + 1);
    f[F_MU_ABSORB][MU_ABSORB_ROW] = Fp::ONE;
    f[F_MU_SQUEEZE][MU_SQUEEZE_ROW] = Fp::ONE;

    // 3. CHALLENGE: 7 blocks (rows 402..577, squeeze 577).
    for blk in 0..CHAL_BLOCKS {
        let r = CHAL_START_ROW + blk * 25;
        schedule_rounds(&mut f, Some(r), r + 1);
        if blk == 0 {
            f[F_CHAL_ABS_0][r] = Fp::ONE;
        } else if blk + 1 < CHAL_BLOCKS {
            f[F_CHAL_ABS_MID][r] = Fp::ONE;
        } else {
            f[F_CHAL_ABS_LAST][r] = Fp::ONE;
        }
    }
    f[F_CHAL_SQUEEZE][CHAL_SQUEEZE_ROW] = Fp::ONE;

    // 4. SAMPLE_IN_BALL: absorb 578, squeeze_0 603, squeeze_1 628, squeeze_2 653.
    schedule_rounds(&mut f, Some(BALL_ABSORB_ROW), BALL_ABSORB_ROW + 1);
    f[F_BALL_ABSORB][BALL_ABSORB_ROW] = Fp::ONE;
    f[F_BALL_SQ_0][BALL_SQ_0_ROW] = Fp::ONE;
    schedule_rounds(&mut f, None, BALL_SQ_0_ROW + 1);
    f[F_BALL_SQ_1][BALL_SQ_1_ROW] = Fp::ONE;
    schedule_rounds(&mut f, None, BALL_SQ_1_ROW + 1);
    f[F_BALL_SQ_2][BALL_SQ_2_ROW] = Fp::ONE;

    // 5. Arithmetic + Poseidon2 key_id schedule (rows 0..1539).
    for u in 0..ARITH_ROWS {
        let i = u / N;
        let m = u % N;
        f[F_ARITH_ACTIVE][u] = Fp::ONE;
        if m == 0 {
            f[F_POLY_FIRST][u] = Fp::ONE;
        }
        if m == N - 1 {
            f[F_POLY_LAST][u] = Fp::ONE;
        }
        if i < L {
            f[F_SELECT + i][u] = Fp::ONE;
        }
    }
    f[F_ARITH_FINISH][ARITH_ROWS - 1] = Fp::ONE;
    f[F_P2_TR_0][P2_TR_0_ROW] = Fp::ONE;
    f[F_P2_TR_1][P2_TR_1_ROW] = Fp::ONE;
    f[F_P2_TR_2][P2_TR_2_ROW] = Fp::ONE;

    // 6. Fisher-Yates SampleInBall schedule (rows 1600..=2000).
    f[F_FY_START][FY_START_ROW] = Fp::ONE;
    f[F_FY_ACTIVE][FY_START_ROW..FY_CHECK_ROW].fill(Fp::ONE);
    f[F_FY_CHECK][FY_CHECK_ROW] = Fp::ONE;

    f
}

/// Construct the 20 canonical Goldilocks public words for one `ML-DSA-65` signer:
/// `[key_id (6), w32(domain_hash) (6), w32(action_hash) (6), scheme_id = 4 (1), 1 (1)]`.
pub fn public_words(
    key_id: Hash,
    domain_hash: &Word32,
    action_hash: &Word32,
) -> [Fp; PUBLIC_INPUTS_LEN] {
    let mut out = [Fp::ZERO; PUBLIC_INPUTS_LEN];
    out[..6].copy_from_slice(&key_id);
    out[6..12].copy_from_slice(&w32(domain_hash));
    out[12..18].copy_from_slice(&w32(action_hash));
    out[18] = Fp::from(u32::from(SCHEME_ID_ML_DSA_65));
    out[19] = Fp::ONE;
    out
}

/// Statement-independent recursive `ML-DSA-65` L0 AIR.
#[derive(Clone, Copy, Debug, Default)]
pub struct MlDsa65RecL0Air;

static L0_CACHE: OnceLock<MlDsa65L0Cache> = OnceLock::new();

pub fn preprocess_l0() -> &'static MlDsa65L0Cache {
    L0_CACHE.get_or_init(|| {
        MlDsa65L0Cache::new::<MlDsa65RecL0Air>(ROWS, L0_PARAMS, fixed_columns())
            .expect("valid MlDsa65RecL0Air fixed preprocessing")
    })
}

pub fn l0_key() -> MlDsa65L0Key {
    preprocess_l0().key()
}

pub fn vk_digest_l0() -> pq_hash::poseidon2_w12::Digest {
    l0_key()
        .prefix::<MlDsa65RecL0Air>()
        .expect("valid MlDsa65RecL0Air prefix")
        .state()
}

fn keccak_parity(a: &[u64; 25]) -> ([u64; 5], [u64; 5]) {
    let c = core::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
    let d = core::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
    (c, d)
}

fn keccak_round(a: &mut [u64; 25], rc: u64) {
    let (_, d) = keccak_parity(a);
    let mut b = [0u64; 25];
    for (i, &word) in a.iter().enumerate() {
        let (x, y) = (i % 5, i / 5);
        b[y + 5 * ((2 * x + 3 * y) % 5)] = (word ^ d[x]).rotate_left(ROT[i] as u32);
    }
    for (i, v) in a.iter_mut().enumerate() {
        let (x, y) = (i % 5, i / 5);
        *v = b[i] ^ (!b[5 * y + (x + 1) % 5] & b[5 * y + (x + 2) % 5]);
    }
    a[0] ^= rc;
}

fn pad_shake256(input: &[u8]) -> Vec<u8> {
    let mut bytes = input.to_vec();
    bytes.push(0x1f);
    bytes.resize(bytes.len().next_multiple_of(RATE_BYTES), 0);
    *bytes.last_mut().unwrap() |= 0x80;
    bytes
}

fn decode_hints(sig: &[u8; MLDSA_SIG_LEN]) -> Result<[[bool; N]; K]> {
    let data = &sig[SIG_LEN - OMEGA - K..];
    let mut h = [[false; N]; K];
    let mut start = 0;
    for (row, &end) in h.iter_mut().zip(&data[OMEGA..]) {
        let end = usize::from(end);
        if end < start || end > OMEGA || data[start..end].windows(2).any(|p| p[0] >= p[1]) {
            return Err(Error::Witness);
        }
        for &idx in &data[start..end] {
            row[usize::from(idx)] = true;
        }
        start = end;
    }
    if data[start..OMEGA].iter().any(|&v| v != 0) {
        return Err(Error::Witness);
    }
    Ok(h)
}

fn decompose(x: i64) -> (i64, i64) {
    let r = x.rem_euclid(i64::from(Q));
    let hi = (r + G - 1) / (2 * G);
    if hi == 16 {
        (0, r - i64::from(Q))
    } else {
        (hi, r - 2 * G * hi)
    }
}

fn sample_in_ball_stream(c_tilde: &[u8]) -> Result<([u8; 8], [u8; FY_STEPS], Poly)> {
    let stream = xof_extend(c_tilde, RATE_BYTES, 8 + FY_STEPS);
    let signs: [u8; 8] = stream[..8].try_into().unwrap();
    let cands: [u8; FY_STEPS] = stream[8..8 + FY_STEPS].try_into().unwrap();
    let sign_u64 = u64::from_le_bytes(signs);
    let mut c = [0i32; N];
    let mut count = 0usize;
    for &byte in &cands {
        if count == TAU {
            break;
        }
        let i = N - TAU + count;
        let x = usize::from(byte);
        if x <= i {
            c[i] = c[x];
            c[x] = 1 - 2 * (((sign_u64 >> count) & 1) as i32);
            count += 1;
        }
    }
    if count != TAU {
        return Err(Error::Witness);
    }
    Ok((signs, cands, c))
}

/// Build the complete 2,048-row witness trace for `MlDsa65RecL0Air`.
pub fn build_trace(
    pk: &[u8; MLDSA_PK_LEN],
    domain_hash: &Word32,
    action_hash: &Word32,
    sig: &[u8; MLDSA_SIG_LEN],
) -> Result<(Hash, Columns<Fp>)> {
    let msg = signing_message(domain_hash, action_hash);
    let hints = decode_hints(sig)?;
    let expanded = ExpandedPublicKey::from_pk(pk);
    let id = expanded.key_id();
    let pub_words = public_words(id, domain_hash, action_hash);

    let mut formatted = Vec::with_capacity(64 + 2 + 64);
    formatted.extend_from_slice(&expanded.tr);
    formatted.extend_from_slice(&[0u8, 0u8]);
    formatted.extend_from_slice(&msg);
    let mu = shake256::<64>(&formatted);

    let c_tilde = &sig[..CHALLENGE_LEN];
    let (sign_bytes, cand_bytes, ball_poly) = sample_in_ball_stream(c_tilde)?;

    // Unpack z[0..5] (signed centered around GAMMA1).
    let z_polys: [Poly; L] = core::array::from_fn(|t| {
        let start = CHALLENGE_LEN + t * 640;
        unpack_bits(&sig[start..start + 640], 20).map(|v| GAMMA1 - v)
    });

    // Compute unreduced integer polynomial products P_i(X) = sum_j A[i,j] * z[j] + (-2^13 t1[i]) * c.
    let mut products = vec![[0i64; 2 * N]; K];
    for i in 0..K {
        for t in 0..L {
            for a_idx in 0..N {
                let lhs = i64::from(expanded.a_coeff[i][t][a_idx]);
                for b_idx in 0..N {
                    products[i][a_idx + b_idx] += lhs * i64::from(z_polys[t][b_idx]);
                }
            }
        }
        for a_idx in 0..N {
            let lhs = -i64::from(expanded.t1_raw[i][a_idx] << ml_dsa_65::D);
            for b_idx in 0..N {
                products[i][a_idx + b_idx] += lhs * i64::from(ball_poly[b_idx]);
            }
        }
    }

    let mut main = vec![vec![Fp::ZERO; ROWS]; MAIN_COLS];

    // Fill constant columns across all rows.
    for (j, &v) in pub_words.iter().enumerate() {
        main[PUB_COLS + j].fill(v);
    }
    for (j, &v) in expanded.tr_words.iter().enumerate() {
        main[TR_WORDS + j].fill(v);
    }
    for j in 0..16 {
        let w = Fp::from(u32::from_le_bytes(mu[4 * j..4 * j + 4].try_into().unwrap()));
        main[MU_WORDS + j].fill(w);
    }
    for j in 0..12 {
        let w = Fp::from(u32::from_le_bytes(
            c_tilde[4 * j..4 * j + 4].try_into().unwrap(),
        ));
        main[CTILDE_WORDS + j].fill(w);
    }

    // Populate arithmetic rows (0..1536) and collect w1Encode bytes (768 B).
    let mut w1_bytes = [0u8; 768];
    let mut running_weight = 0i64;
    for i in 0..K {
        for m in 0..N {
            let row = i * N + m;
            main[WEIGHT_COL][row] = signed_fp(running_weight);
            for t in 0..L {
                main[A_COLS + t][row] = signed_fp(i64::from(expanded.a_coeff[i][t][m]));
                main[Z_COLS + t][row] = signed_fp(i64::from(z_polys[t][m]));
            }
            set_bits(&mut main, row, T1_BITS, 10, expanded.t1_raw[i][m] as u64);
            main[C_COL][row] = signed_fp(i64::from(ball_poly[m]));
            let hint_i64 = i64::from(hints[i][m]);
            main[HINT_COL][row] = Fp::from(hint_i64 as u32);
            running_weight += hint_i64;

            let raw = products[i][m] - products[i][m + N];
            let upper = products[i][m + N];
            let (high, low) = decompose(raw);
            let w = 2 * G * high + low;
            let k_quot = (raw - w) / i64::from(Q);
            let pos = i64::from(low > 0);
            let mag = low.abs() - pos;
            let extra = i64::from(low == -G);
            let out = (high + hint_i64 * (2 * pos - 1)).rem_euclid(16);

            let nibble_idx = i * N + m;
            w1_bytes[nibble_idx / 2] |= (out as u8) << (4 * (nibble_idx % 2));

            main[W_COL][row] = signed_fp(w);
            main[K_COL][row] = signed_fp(k_quot);
            main[U_COL][row] = signed_fp(upper);

            let z_checked = if i < L { i64::from(z_polys[i][m]) } else { 0 };
            for (offset, width, val) in [
                (Z_PLUS, 20, LIMIT + z_checked),
                (Z_MINUS, 20, LIMIT - z_checked),
                (TOP_BITS, 54, upper),
                (QUOT_BITS, 31, k_quot),
                (HIGH, 4, high),
                (OUTPUT, 4, out),
                (MAG, 18, mag),
                (REST, 18, G - 1 + extra - mag),
                (POS, 1, pos),
                (EXTRA, 1, extra),
            ] {
                if val < 0 && offset != TOP_BITS && offset != QUOT_BITS {
                    return Err(Error::Constraint);
                }
                set_bits(&mut main, row, ARITH_LANE + offset, width, val as u64);
            }
        }
    }
    if running_weight > OMEGA as i64 {
        return Err(Error::Constraint);
    }
    set_bits(
        &mut main,
        ARITH_ROWS - 1,
        SLACK_BITS,
        6,
        (OMEGA as i64 - running_weight) as u64,
    );

    // Populate Poseidon2-W12 key_id chain across all 2,048 rows.
    let mut p2_chain = [Fp::ZERO; 12];
    p2_chain[6] = Fp::from(MLDSA_KEY_ID_TAG);
    for row in 0..ROWS {
        for j in 0..12 {
            main[P2_CHAIN + j][row] = p2_chain[j];
        }
        let absorb: [Fp; 6] = if row < ARITH_ROWS {
            let i = row / N;
            let m = row % N;
            [
                main[A_COLS][row],
                main[A_COLS + 1][row],
                main[A_COLS + 2][row],
                main[A_COLS + 3][row],
                main[A_COLS + 4][row],
                expanded.t1_scaled[i][m],
            ]
        } else if row == P2_TR_0_ROW {
            [
                Fp::from(u32::from(SCHEME_ID_ML_DSA_65)),
                expanded.tr_words[0],
                expanded.tr_words[1],
                expanded.tr_words[2],
                expanded.tr_words[3],
                expanded.tr_words[4],
            ]
        } else if row == P2_TR_1_ROW {
            [
                expanded.tr_words[5],
                expanded.tr_words[6],
                expanded.tr_words[7],
                expanded.tr_words[8],
                expanded.tr_words[9],
                expanded.tr_words[10],
            ]
        } else if row == P2_TR_2_ROW {
            [
                expanded.tr_words[11],
                expanded.tr_words[12],
                expanded.tr_words[13],
                expanded.tr_words[14],
                expanded.tr_words[15],
                Fp::ONE,
            ]
        } else {
            [Fp::ZERO; 6]
        };
        let mut p2_in = p2_chain;
        for j in 0..6 {
            p2_in[j] += absorb[j];
        }
        for j in 0..12 {
            main[P2_IN + j][row] = p2_in[j];
        }
        let p2_out = p2w12_chip::run(p2_in, |idx, val| {
            main[P2_TAPS + idx - 12][row] = val;
            val
        });
        if row == P2_TR_2_ROW && p2_out[..6] != id {
            return Err(Error::Constraint);
        }
        p2_chain = p2_out;
    }

    // Populate Keccak-f[1600] sponge schedule (rows 0..ROWS).
    let pk_padded = pad_shake256(pk);
    let mu_padded = pad_shake256(&formatted);
    let mut chal_input = Vec::with_capacity(64 + 768);
    chal_input.extend_from_slice(&mu);
    chal_input.extend_from_slice(&w1_bytes);
    let chal_padded = pad_shake256(&chal_input);
    let ball_padded = pad_shake256(c_tilde);

    let fixed = fixed_columns();
    let mut state = [0u64; 25];
    let mut round_idx = 0usize;

    let absorb_block_for_row = |row: usize| -> Option<&[u8]> {
        if row < TR_SQUEEZE_ROW && row.is_multiple_of(25) {
            let blk = row / 25;
            Some(&pk_padded[blk * RATE_BYTES..(blk + 1) * RATE_BYTES])
        } else if row == MU_ABSORB_ROW {
            Some(&mu_padded[..RATE_BYTES])
        } else if (CHAL_START_ROW..CHAL_SQUEEZE_ROW).contains(&row)
            && (row - CHAL_START_ROW).is_multiple_of(25)
        {
            let blk = (row - CHAL_START_ROW) / 25;
            Some(&chal_padded[blk * RATE_BYTES..(blk + 1) * RATE_BYTES])
        } else if row == BALL_ABSORB_ROW {
            Some(&ball_padded[..RATE_BYTES])
        } else {
            None
        }
    };

    for row in 0..ROWS {
        let (c_par, d_par) = keccak_parity(&state);
        for (idx, &word) in state.iter().enumerate() {
            set_bits(&mut main, row, STATE_BITS + idx * 64, 64, word);
        }
        for (idx, &word) in c_par.iter().enumerate() {
            set_bits(&mut main, row, KECCAK_C + idx * 64, 64, word);
        }
        for (idx, &word) in d_par.iter().enumerate() {
            set_bits(&mut main, row, KECCAK_THETA + idx * 64, 64, word);
        }
        if let Some(block) = absorb_block_for_row(row) {
            for (j, word_bytes) in block.as_chunks::<4>().0.iter().enumerate() {
                let v = u64::from(u32::from_le_bytes(*word_bytes));
                set_bits(&mut main, row, INPUT_BITS + j * 32, 32, v);
                state[j / 2] ^= v << (32 * (j % 2));
            }
            round_idx = 0;
        } else if fixed[F_ROUND][row] == Fp::ONE {
            keccak_round(&mut state, RC[round_idx]);
            round_idx += 1;
        } else if [F_TR_SQUEEZE, F_MU_SQUEEZE, F_CHAL_SQUEEZE, F_BALL_SQ_2]
            .iter()
            .any(|&col| fixed[col][row] == Fp::ONE)
        {
            if row == CHAL_SQUEEZE_ROW {
                // Check signature challenge equality before resetting state.
                let squeezed: Vec<u8> = state[..6].iter().flat_map(|w| w.to_le_bytes()).collect();
                if squeezed.as_slice() != c_tilde {
                    return Err(Error::Constraint);
                }
            }
            state.fill(0);
            round_idx = 0;
        } else if row == BALL_SQ_0_ROW || row == BALL_SQ_1_ROW {
            round_idx = 0;
        }
    }

    // Populate Fisher-Yates SampleInBall rows (1600..=2000).
    let sign_u64 = u64::from_le_bytes(sign_bytes);
    let mut c_arr = [0i32; N];
    let mut fy_cnt = 0usize;
    for (step, &cand_byte) in cand_bytes.iter().enumerate().take(FY_STEPS) {
        let row = FY_START_ROW + step;
        main[FY_COUNT][row] = Fp::from(fy_cnt as u32);
        for k in 0..N {
            main[BALL_C + k][row] = signed_fp(i64::from(c_arr[k]));
        }
        let x = usize::from(cand_byte);
        set_bits(&mut main, row, FY_CAND_BITS, 8, x as u64);

        if fy_cnt == TAU {
            main[FY_DONE][row] = Fp::ONE;
            main[FY_REM_INV][row] = Fp::ZERO;
            main[FY_IN_RANGE][row] = Fp::ZERO;
            main[FY_SIGN_BIT][row] = Fp::ZERO;
            set_bits(&mut main, row, FY_DIFF_BITS, 8, 0);
        } else {
            main[FY_DONE][row] = Fp::ZERO;
            main[FY_REM_INV][row] = fp((TAU - fy_cnt) as u64).inv().unwrap();
            let i_idx = N - TAU + fy_cnt;
            let sign_bit = ((sign_u64 >> fy_cnt) & 1) as u32;
            main[FY_SIGN_BIT][row] = Fp::from(sign_bit);
            if x <= i_idx {
                main[FY_IN_RANGE][row] = Fp::ONE;
                set_bits(&mut main, row, FY_DIFF_BITS, 8, (i_idx - x) as u64);
                main[FY_IS_I + fy_cnt][row] = Fp::ONE;
                main[FY_SEL + x][row] = Fp::ONE;
                c_arr[i_idx] = c_arr[x];
                c_arr[x] = 1 - 2 * (sign_bit as i32);
                fy_cnt += 1;
            } else {
                main[FY_IN_RANGE][row] = Fp::ZERO;
                set_bits(&mut main, row, FY_DIFF_BITS, 8, (x - i_idx - 1) as u64);
            }
        }
    }
    main[FY_COUNT][FY_CHECK_ROW] = Fp::from(fy_cnt as u32);
    for k in 0..N {
        main[BALL_C + k][FY_CHECK_ROW] = signed_fp(i64::from(c_arr[k]));
    }
    if fy_cnt != TAU || c_arr != ball_poly {
        return Err(Error::Constraint);
    }

    Ok((id, main))
}

impl Air for MlDsa65RecL0Air {
    const DOMAIN: &'static [u8] = b"glaux.mldsa65.scheme4.l0.v1";
    const MAIN_COLS: usize = MAIN_COLS;
    const PREP_COLS: usize = FIXED_COLS;
    const AUX_COLS: usize = AUX_COLS;
    const NEXT_COLS: &'static [usize] = &NEXT_COLS_ARR;
    const NUM_CONSTRAINTS: usize = NUM_CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = PUBLIC_INPUTS_LEN;
    const MAX_DEGREE: usize = MAX_DEGREE;

    fn public_eval(&self, public: &[Fp], challenges: [Fp3; 2]) -> Fp3 {
        public
            .iter()
            .fold(Fp3::ZERO, |a, &x| a * challenges[1] + Fp3::from_base(x))
    }

    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        _public: &[Fp],
        challenges: [Fp3; 2],
    ) -> Result<Columns<Fp3>> {
        if main.len() != MAIN_COLS || main.iter().any(|c| c.len() != ROWS) {
            return Err(Error::Shape);
        }
        let [r, beta] = challenges;
        let mut aux = vec![vec![Fp3::ZERO; ROWS]; AUX_COLS];

        // 0..15: reverse Horner polynomial evaluations over each 256-row block.
        let t1_scaled_at = |row: usize| -> Fp {
            let mut v = 0u64;
            for b in 0..10 {
                v |= main[T1_BITS + b][row].as_u64() << b;
            }
            signed_fp(-((v as i64) << ml_dsa_65::D))
        };
        for j in 0..15 {
            let mut acc = Fp3::ZERO;
            for row in (0..ARITH_ROWS).rev() {
                if row % N == N - 1 {
                    acc = Fp3::ZERO;
                }
                let src = match j {
                    0..5 => main[A_COLS + j][row],
                    5 => t1_scaled_at(row),
                    6..11 => main[Z_COLS + (j - 6)][row],
                    11 => main[C_COL][row],
                    12 => main[W_COL][row],
                    13 => main[K_COL][row],
                    14 => main[U_COL][row],
                    _ => unreachable!(),
                };
                acc = acc * r + Fp3::from_base(src);
                aux[j][row] = acc;
            }
        }

        // 15..21: saved_rhs[0..6] constant across all rows.
        for t in 0..6 {
            let val = aux[6 + t][0];
            aux[15 + t].fill(val);
        }

        // 21..30: sequential stream accumulators starting at 0 (or 1 for aux[29]) on row 0.
        let mut a21 = Fp3::ZERO;
        let mut a22 = Fp3::ZERO;
        let mut a23 = Fp3::ZERO;
        let mut a24 = Fp3::ZERO;
        let mut a25 = Fp3::ZERO;
        let mut a26 = Fp3::ZERO;
        let mut a27 = Fp3::ZERO;
        let mut a28 = Fp3::ZERO;
        let mut a29 = Fp3::ONE;

        let read_bit = |col: usize, row: usize| Fp3::from_base(main[col][row]);
        let read_slice = |start: usize, len: usize, row: usize| -> Vec<Fp3> {
            (0..len).map(|k| read_bit(start + k, row)).collect()
        };

        for row in 0..ROWS {
            aux[21][row] = a21;
            aux[22][row] = a22;
            aux[23][row] = a23;
            aux[24][row] = a24;
            aux[25][row] = a25;
            aux[26][row] = a26;
            aux[27][row] = a27;
            aux[28][row] = a28;
            aux[29][row] = a29;

            // Update for next row (row + 1).
            if row == 0 {
                a21 = fold_bits(a21, &read_slice(INPUT_BITS + 256, 832, row), beta);
            } else if row < TR_SQUEEZE_ROW && row.is_multiple_of(25) && row / 25 < TR_BLOCKS - 1 {
                a21 = fold_bits(a21, &read_slice(INPUT_BITS, 1088, row), beta);
            } else if row == (TR_BLOCKS - 1) * 25 {
                a21 = fold_bits(a21, &read_slice(INPUT_BITS, 384, row), beta);
            }

            if row < ARITH_ROWS {
                a22 = fold_bits(a22, &read_slice(T1_BITS, 10, row), beta);
                let out_nibble = pack_le(&read_slice(ARITH_LANE + OUTPUT, 4, row));
                a24 = a24 * beta + out_nibble;
            }

            if row == CHAL_START_ROW {
                a23 = fold_nibbles(a23, &read_slice(INPUT_BITS + 512, 576, row), beta);
            } else if (CHAL_START_ROW..CHAL_SQUEEZE_ROW).contains(&row)
                && (row - CHAL_START_ROW).is_multiple_of(25)
            {
                let blk = (row - CHAL_START_ROW) / 25;
                if blk + 1 < CHAL_BLOCKS {
                    a23 = fold_nibbles(a23, &read_slice(INPUT_BITS, 1088, row), beta);
                } else {
                    a23 = fold_nibbles(a23, &read_slice(INPUT_BITS, 128, row), beta);
                }
            }

            if row == BALL_SQ_0_ROW {
                a25 = fold_bytes(a25, &read_slice(STATE_BITS + 64, 1024, row), beta);
                a27 = (0..TAU).rev().fold(Fp3::ZERO, |acc, s| {
                    acc * beta + read_bit(STATE_BITS + s, row)
                });
            } else if row == BALL_SQ_1_ROW || row == BALL_SQ_2_ROW {
                a25 = fold_bytes(a25, &read_slice(STATE_BITS, 1088, row), beta);
            }

            if (FY_START_ROW..FY_CHECK_ROW).contains(&row) {
                let cand = pack_le(&read_slice(FY_CAND_BITS, 8, row));
                a26 = a26 * beta + cand;
                let done = read_bit(FY_DONE, row);
                let in_range = read_bit(FY_IN_RANGE, row);
                let sign_bit = read_bit(FY_SIGN_BIT, row);
                let step_accept = (Fp3::ONE - done) * in_range;
                a28 += step_accept * sign_bit * a29;
                a29 += step_accept * (beta - Fp3::ONE) * a29;
            }
        }

        Ok(aux)
    }

    fn eval_constraints<F: Field>(&self, frame: Frame<'_, F>, mut emit: impl FnMut(F)) {
        let (m, rest) = frame.current.split_at(MAIN_COLS);
        let (f, aux) = rest.split_at(FIXED_COLS);
        let next = frame.next;
        let next_aux = &next[SHIFTED_MAIN_END..];
        let [r, beta] = frame.challenges;

        let one = f[F_ONE];
        let two = one + one;
        let four = two + two;
        let sixteen = scale(one, 16);
        let not_last = one - f[F_LAST_ROW];
        let lift = |x: u64| F::lift(fp(x));

        // --- Section A: Public & Constant Columns (68 constraints) ---
        let binding = m[PUB_COLS..PUB_COLS + PUBLIC_INPUTS_LEN]
            .iter()
            .fold(F::default(), |a, &v| a * beta + v);
        emit(binding - frame.public_eval);
        emit(f[F_FIRST_ROW] * (m[PUB_COLS + 18] - lift(u64::from(SCHEME_ID_ML_DSA_65))));
        emit(f[F_FIRST_ROW] * (m[PUB_COLS + 19] - one));
        for col in PUB_COLS..CONST_END {
            emit(not_last * (next[col] - m[col]));
        }
        emit(m[PAD_MAIN]);

        // --- Section B: Keccak-f[1600] Sponge & SHAKE256 Framing (5,404 constraints) ---
        let input = &m[INPUT_BITS..INPUT_BITS + RATE_BITS];
        for &bit in m[..STATE_LEN].iter().chain(input) {
            emit(bit * (bit - one));
        }
        for i in 0..320 {
            let c = m[KECCAK_C + i];
            emit(c * (c - one));
            let diff = m[i] + m[i + 320] + m[i + 640] + m[i + 960] + m[i + 1280] - c;
            emit(diff * (diff - two) * (diff - four));
            let (x, z) = (i / 64, i % 64);
            emit(
                m[KECCAK_THETA + i]
                    - xor(
                        m[KECCAK_C + 64 * ((x + 4) % 5) + z],
                        m[KECCAK_C + 64 * ((x + 1) % 5) + (z + 63) % 64],
                    ),
            );
        }

        let reset = f[F_TR_SQUEEZE] + f[F_MU_SQUEEZE] + f[F_CHAL_SQUEEZE] + f[F_BALL_SQ_2];
        let idle = one - reset - f[F_ROUND] - f[F_ABSORB];
        let mut b_rot = [F::default(); STATE_LEN];
        for (i, &rot) in ROT.iter().enumerate() {
            let (x, y) = (i % 5, i / 5);
            let lane = y + 5 * ((2 * x + 3 * y) % 5);
            for z in 0..64 {
                b_rot[64 * lane + (z + rot) % 64] =
                    xor(m[i * 64 + z], m[KECCAK_THETA + x * 64 + z]);
            }
        }
        for i in 0..STATE_LEN {
            let at = |delta: usize| b_rot[i / 320 * 320 + (i % 320 + delta * 64) % 320];
            let chi = xor(b_rot[i], (one - at(1)) * at(2));
            let output = if i < 64 { xor(chi, f[F_IOTA + i]) } else { chi };
            let absorb = if i < RATE_BITS {
                xor(m[i], input[i])
            } else {
                m[i]
            };
            emit(next[i] - idle * m[i] - f[F_ABSORB] * absorb - f[F_ROUND] * output);
        }

        for j in 0..16 {
            let w_state = pack_le(&m[32 * j..32 * j + 32]);
            emit(f[F_TR_SQUEEZE] * (w_state - m[TR_WORDS + j]));
            emit(f[F_MU_SQUEEZE] * (w_state - m[MU_WORDS + j]));
        }
        for j in 0..12 {
            let w_state = pack_le(&m[32 * j..32 * j + 32]);
            emit(f[F_CHAL_SQUEEZE] * (w_state - m[CTILDE_WORDS + j]));
        }

        let pad48 = f[F_TR_ABS_LAST] + f[F_BALL_ABSORB];
        for w in 12..RATE_WORDS {
            let expected = if w == 12 {
                lift(0x1f)
            } else if w == RATE_WORDS - 1 {
                lift(0x8000_0000)
            } else {
                F::default()
            };
            emit(pad48 * (pack_le(&input[32 * w..32 * w + 32]) - expected));
        }
        for j in 0..12 {
            emit(f[F_BALL_ABSORB] * (pack_le(&input[32 * j..32 * j + 32]) - m[CTILDE_WORDS + j]));
        }

        for j in 0..16 {
            emit(f[F_MU_ABSORB] * (pack_le(&input[32 * j..32 * j + 32]) - m[TR_WORDS + j]));
        }
        emit(f[F_MU_ABSORB] * pack_le(&input[512..528]));
        let dom_limbs = pack_w32_from_bits(&input[528..784]);
        for j in 0..6 {
            emit(f[F_MU_ABSORB] * (dom_limbs[j] - m[PUB_COLS + 6 + j]));
        }
        let act_limbs = pack_w32_from_bits(&input[784..1040]);
        for j in 0..6 {
            emit(f[F_MU_ABSORB] * (act_limbs[j] - m[PUB_COLS + 12 + j]));
        }
        emit(f[F_MU_ABSORB] * (pack_le(&input[1040..1048]) - lift(0x1f)));
        emit(f[F_MU_ABSORB] * pack_le(&input[1048..1080]));
        emit(f[F_MU_ABSORB] * (pack_le(&input[1080..1088]) - lift(0x80)));

        for j in 0..16 {
            emit(f[F_CHAL_ABS_0] * (pack_le(&input[32 * j..32 * j + 32]) - m[MU_WORDS + j]));
        }
        for w in 4..RATE_WORDS {
            let expected = if w == 4 {
                lift(0x1f)
            } else if w == RATE_WORDS - 1 {
                lift(0x8000_0000)
            } else {
                F::default()
            };
            emit(f[F_CHAL_ABS_LAST] * (pack_le(&input[32 * w..32 * w + 32]) - expected));
        }

        // --- Section C: Poseidon2-W12 key_id Chip (160 constraints) ---
        let t1_val = pack_le(&m[T1_BITS..T1_BITS + 10]);
        let t1_scaled = F::default() - scale(t1_val, 1 << ml_dsa_65::D);

        for j in 0..12 {
            let init_exp = if j == 6 {
                lift(u64::from(MLDSA_KEY_ID_TAG))
            } else {
                F::default()
            };
            emit(f[F_FIRST_ROW] * (m[P2_CHAIN + j] - init_exp));
        }
        let scheme_fp = lift(u64::from(SCHEME_ID_ML_DSA_65));
        for j in 0..6 {
            let tr0_word = if j == 0 {
                scheme_fp
            } else {
                m[TR_WORDS + j - 1]
            };
            let tr2_word = if j < 5 { m[TR_WORDS + 11 + j] } else { one };
            let arith_word = if j < 5 { m[A_COLS + j] } else { t1_scaled };
            let p2_abs = f[F_ARITH_ACTIVE] * arith_word
                + f[F_P2_TR_0] * tr0_word
                + f[F_P2_TR_1] * m[TR_WORDS + 5 + j]
                + f[F_P2_TR_2] * tr2_word;
            emit(m[P2_IN + j] - m[P2_CHAIN + j] - p2_abs);
        }
        for j in 6..12 {
            emit(m[P2_IN + j] - m[P2_CHAIN + j]);
        }
        let p2_out = p2w12_chip::run(m[P2_IN..P2_IN + 12].try_into().unwrap(), |idx, val| {
            let wire = m[P2_TAPS + idx - 12];
            emit(wire - val);
            wire
        });
        for j in 0..12 {
            emit(not_last * (next[P2_CHAIN + j] - p2_out[j]));
        }
        for j in 0..6 {
            emit(f[F_P2_TR_2] * (p2_out[j] - m[PUB_COLS + j]));
        }

        // --- Section D: Single-Lane FIPS 204 Arithmetic & Weight (201 constraints) ---
        for &bit in &m[T1_BITS..T1_BITS + 10] {
            emit(bit * (bit - one));
        }
        let b_lane = &m[ARITH_LANE..ARITH_LANE + LANE_WIDTH];
        for &bit in b_lane {
            emit(bit * (bit - one));
        }
        let limit = scale(one, LIMIT as u32);
        let g = scale(one, G as u32);
        let selected_z = (0..L).fold(F::default(), |acc, t| acc + f[F_SELECT + t] * m[Z_COLS + t]);
        emit(f[F_ARITH_ACTIVE] * (pack_le(&b_lane[Z_PLUS..Z_MINUS]) - limit - selected_z));
        emit(f[F_ARITH_ACTIVE] * (pack_le(&b_lane[Z_MINUS..TOP_BITS]) - limit + selected_z));
        emit(signed_pack(&b_lane[TOP_BITS..QUOT_BITS]) - m[U_COL]);
        emit(signed_pack(&b_lane[QUOT_BITS..HIGH]) - m[K_COL]);

        let high = pack_le(&b_lane[HIGH..OUTPUT]);
        let out_nibble = pack_le(&b_lane[OUTPUT..MAG]);
        let mag = pack_le(&b_lane[MAG..REST]);
        let rest_mag = pack_le(&b_lane[REST..POS]);
        let pos = b_lane[POS];
        let extra = b_lane[EXTRA];
        emit(f[F_ARITH_ACTIVE] * (mag + rest_mag - g + one - extra));
        emit(extra * high);
        emit(extra * pos);
        emit(extra * (mag - g));
        let low = pos * (mag + mag + one) - mag;
        emit(m[W_COL] - scale(high, 2 * G as u32) - low);
        let h = m[HINT_COL];
        emit(h * (h - one));
        let diff_hint = out_nibble - high - h * (pos + pos - one);
        emit(diff_hint * (diff_hint - sixteen) * (diff_hint + sixteen));

        for &bit in &m[SLACK_BITS..SLACK_BITS + 6] {
            emit(bit * (bit - one));
        }
        emit(f[F_FIRST_ROW] * m[WEIGHT_COL]);
        emit((f[F_ARITH_ACTIVE] - f[F_ARITH_FINISH]) * (next[WEIGHT_COL] - m[WEIGHT_COL] - h));
        emit(
            f[F_ARITH_FINISH]
                * (m[WEIGHT_COL] + h + pack_le(&m[SLACK_BITS..SLACK_BITS + 6])
                    - scale(one, OMEGA as u32)),
        );

        // --- Section E: SampleInBall Fisher-Yates Shuffle (1,149 constraints) ---
        emit(f[F_FY_START] * m[FY_COUNT]);
        for k in 0..N {
            emit(f[F_FY_START] * m[BALL_C + k]);
        }
        for &bit in &m[FY_CAND_BITS..FY_CAND_BITS + 8] {
            emit(bit * (bit - one));
        }
        for &bit in &m[FY_DIFF_BITS..FY_DIFF_BITS + 8] {
            emit(bit * (bit - one));
        }
        let x_cand = pack_le(&m[FY_CAND_BITS..FY_CAND_BITS + 8]);
        let diff_val = pack_le(&m[FY_DIFF_BITS..FY_DIFF_BITS + 8]);
        let count = m[FY_COUNT];
        let done = m[FY_DONE];
        let rem_inv = m[FY_REM_INV];
        let in_range = m[FY_IN_RANGE];
        let sign_bit = m[FY_SIGN_BIT];
        let tau = scale(one, TAU as u32);
        emit(done * (done - one));
        emit(in_range * (in_range - one));
        emit(sign_bit * (sign_bit - one));
        emit(f[F_FY_ACTIVE] * done * (count - tau));
        emit(f[F_FY_ACTIVE] * (one - done) * ((tau - count) * rem_inv - one));
        let i_idx = scale(one, (N - TAU) as u32) + count;
        emit(
            f[F_FY_ACTIVE]
                * (one - done)
                * (in_range * (i_idx - x_cand) + (one - in_range) * (x_cand - i_idx - one)
                    - diff_val),
        );
        let step_accept = (one - done) * in_range;
        emit(f[F_FY_ACTIVE] * (next[FY_COUNT] - count - step_accept));

        let is_i = &m[FY_IS_I..FY_IS_I + TAU];
        let mut sum_is_i = F::default();
        for (t, &flag) in is_i.iter().enumerate() {
            emit(flag * (flag - one));
            emit(f[F_FY_ACTIVE] * flag * (count - scale(one, t as u32)));
            sum_is_i = sum_is_i + flag;
        }
        emit(f[F_FY_ACTIVE] * (sum_is_i - step_accept));

        let sel = &m[FY_SEL..FY_SEL + N];
        let mut sum_sel = F::default();
        let mut picked = F::default();
        for (k, &flag) in sel.iter().enumerate() {
            emit(flag * (flag - one));
            emit(f[F_FY_ACTIVE] * flag * (x_cand - scale(one, k as u32)));
            sum_sel = sum_sel + flag;
            picked = picked + flag * m[BALL_C + k];
        }
        emit(f[F_FY_ACTIVE] * (sum_sel - step_accept));

        let sign_val = one - two * sign_bit;
        for k in 0..N {
            let cur_c = m[BALL_C + k];
            let after_copy = if k >= N - TAU {
                cur_c + is_i[k - (N - TAU)] * (picked - cur_c)
            } else {
                cur_c
            };
            let updated_c = after_copy + sel[k] * (sign_val - after_copy);
            emit(f[F_FY_ACTIVE] * (next[BALL_C + k] - updated_c));
        }
        emit(f[F_FY_CHECK] * (count - tau));

        // --- Section F: Phase-2 Auxiliary Polynomial & Stream Checks (42 constraints) ---
        for j in 0..15 {
            let src = match j {
                0..5 => m[A_COLS + j],
                5 => t1_scaled,
                6..11 => m[Z_COLS + (j - 6)],
                11 => m[C_COL],
                12 => m[W_COL],
                13 => m[K_COL],
                14 => m[U_COL],
                _ => unreachable!(),
            };
            let acc = ((one - f[F_POLY_LAST]) * next_aux[j]) * r + src;
            emit(f[F_ARITH_ACTIVE] * (aux[j] - acc));
        }
        let prod_sum = (0..L + 1).fold(F::default(), |acc, t| acc + aux[t] * aux[t + (L + 1)]);
        let mut r_pow_256 = r;
        for _ in 0..N.ilog2() {
            r_pow_256 = r_pow_256 * r_pow_256;
        }
        emit(
            f[F_POLY_FIRST]
                * (prod_sum - aux[12] - scale(aux[13], Q as u32) - (one + r_pow_256) * aux[14]),
        );

        for t in 0..6 {
            emit(not_last * (next_aux[15 + t] - aux[15 + t]));
            emit(f[F_POLY_FIRST] * (aux[6 + t] - aux[15 + t]));
        }
        let ball_eval = (0..N)
            .rev()
            .fold(F::default(), |acc, k| acc * r + m[BALL_C + k]);
        emit(f[F_FY_CHECK] * (aux[20] - ball_eval));

        let tr_sel = f[F_TR_ABS_0] + f[F_TR_ABS_MID] + f[F_TR_ABS_LAST];
        let updated_21 = (one - tr_sel) * aux[21]
            + f[F_TR_ABS_0] * fold_bits(aux[21], &input[256..1088], beta)
            + f[F_TR_ABS_MID] * fold_bits(aux[21], &input[..1088], beta)
            + f[F_TR_ABS_LAST] * fold_bits(aux[21], &input[..384], beta);
        emit(next_aux[21] - not_last * updated_21);

        let updated_22 = (one - f[F_ARITH_ACTIVE]) * aux[22]
            + f[F_ARITH_ACTIVE] * fold_bits(aux[22], &m[T1_BITS..T1_BITS + 10], beta);
        emit(next_aux[22] - not_last * updated_22);

        let chal_sel = f[F_CHAL_ABS_0] + f[F_CHAL_ABS_MID] + f[F_CHAL_ABS_LAST];
        let updated_23 = (one - chal_sel) * aux[23]
            + f[F_CHAL_ABS_0] * fold_nibbles(aux[23], &input[512..1088], beta)
            + f[F_CHAL_ABS_MID] * fold_nibbles(aux[23], &input[..1088], beta)
            + f[F_CHAL_ABS_LAST] * fold_nibbles(aux[23], &input[..128], beta);
        emit(next_aux[23] - not_last * updated_23);

        let updated_24 =
            (one - f[F_ARITH_ACTIVE]) * aux[24] + f[F_ARITH_ACTIVE] * (aux[24] * beta + out_nibble);
        emit(next_aux[24] - not_last * updated_24);

        let ball_sq_sel = f[F_BALL_SQ_0] + f[F_BALL_SQ_1] + f[F_BALL_SQ_2];
        let updated_25 = (one - ball_sq_sel) * aux[25]
            + f[F_BALL_SQ_0] * fold_bytes(aux[25], &m[64..1088], beta)
            + (f[F_BALL_SQ_1] + f[F_BALL_SQ_2]) * fold_bytes(aux[25], &m[..1088], beta);
        emit(next_aux[25] - not_last * updated_25);

        let updated_26 =
            (one - f[F_FY_ACTIVE]) * aux[26] + f[F_FY_ACTIVE] * (aux[26] * beta + x_cand);
        emit(next_aux[26] - not_last * updated_26);

        let sign_poly = (0..TAU)
            .rev()
            .fold(F::default(), |acc, s| acc * beta + m[s]);
        let updated_27 = (one - f[F_BALL_SQ_0]) * aux[27] + f[F_BALL_SQ_0] * sign_poly;
        emit(next_aux[27] - not_last * updated_27);

        let updated_28 = aux[28] + f[F_FY_ACTIVE] * step_accept * sign_bit * aux[29];
        emit(next_aux[28] - not_last * updated_28);

        let updated_29 = aux[29] + f[F_FY_ACTIVE] * step_accept * (beta - one) * aux[29];
        emit(next_aux[29] - not_last * updated_29 - f[F_LAST_ROW] * one);

        emit(f[F_LAST_ROW] * (aux[21] - aux[22]));
        emit(f[F_LAST_ROW] * (aux[23] - aux[24]));
        emit(f[F_LAST_ROW] * (aux[25] - aux[26]));
        emit(f[F_LAST_ROW] * (aux[27] - aux[28]));
    }
}

/// Prove one `ML-DSA-65` approval under the constant recursive L0 key.
pub fn prove_mldsa65_l0(
    pk: &[u8; MLDSA_PK_LEN],
    domain_hash: &Word32,
    action_hash: &Word32,
    sig: &[u8; MLDSA_SIG_LEN],
) -> Result<(Hash, MlDsa65L0Proof)> {
    let (id, main) = build_trace(pk, domain_hash, action_hash, sig)?;
    let pub_words = public_words(id, domain_hash, action_hash);
    let proof = stark_core::prove(&MlDsa65RecL0Air, preprocess_l0(), &pub_words, main)?;
    Ok((id, proof))
}

/// Verify one `ML-DSA-65` L0 STARK proof against `(key_id, domain_hash, action_hash)`.
pub fn verify_mldsa65_l0(
    key_id: Hash,
    domain_hash: &Word32,
    action_hash: &Word32,
    proof: &MlDsa65L0Proof,
) -> Result<()> {
    let pub_words = public_words(key_id, domain_hash, action_hash);
    stark_core::verify(&MlDsa65RecL0Air, &l0_key(), &pub_words, proof)
}
