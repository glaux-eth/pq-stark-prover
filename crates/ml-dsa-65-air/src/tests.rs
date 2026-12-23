use super::*;
use ml_dsa_65::{
    BETA, CHALLENGE_LEN, GAMMA1, SIG_LEN, keygen,
    shake::{shake128, shake256},
    sign, verify,
};
use std::time::Instant;

const MESSAGE: &[u8] = &[0x42; 32];

pub(super) fn fixture() -> (PublicKey, Signature) {
    let (pk, sk) = keygen(&[0x11; 32]);
    let sig = sign(&sk, MESSAGE, b"").unwrap();
    assert!(verify(&pk, MESSAGE, b"", &sig));
    (pk, sig)
}

pub(super) fn statement<'a>(pk: &'a PublicKey, sig: &'a Signature) -> Statement<'a> {
    Statement {
        pk,
        signature: sig,
        message: MESSAGE,
        context: b"",
    }
}

// Run the actual AIR emitter, including the cyclic shift and auxiliary
// columns. Deterministic extension points here are only for diagnostics.
pub(super) fn residuals(
    air: &Verification,
    main: &Columns<Fp>,
    rows: impl IntoIterator<Item = usize>,
) -> Vec<(usize, usize)> {
    let challenges = [
        Fp3([Fp::from(7), Fp::ONE, Fp::ONE]),
        Fp3([Fp::ONE, Fp::ZERO, Fp::ONE]),
    ];
    let aux = air.auxiliary(main, &air.public, challenges).unwrap();
    let mut failures = Vec::new();
    for row in rows {
        let read = |i: usize, j: usize| {
            if i < MAIN_COLS {
                Fp3::from_base(main[i][j])
            } else if i < MAIN_COLS + FIXED_COLS {
                Fp3::from_base(air.fixed[i - MAIN_COLS][j])
            } else {
                aux[i - MAIN_COLS - FIXED_COLS][j]
            }
        };
        let current: Vec<_> = (0..MAIN_COLS + FIXED_COLS + AUX_COLS)
            .map(|i| read(i, row))
            .collect();
        let next: Vec<_> = NEXT
            .iter()
            .map(|&i| read(i, (row + 1) % air.rows()))
            .collect();
        let mut count = 0;
        air.eval_constraints(
            Frame {
                x: Fp3::from_base(stark_core::root(air.rows()).pow(row as u64)),
                current: &current,
                next: &next,
                public: &air.public,
                challenges,
                public_eval: air.public_eval(&air.public, challenges),
            },
            |v| {
                if v != Fp3::ZERO {
                    failures.push((row, count));
                }
                count += 1;
            },
        );
        assert_eq!(count, CONSTRAINTS);
    }
    failures
}

#[test]
fn all_rows_with_context_and_multiblock_message() {
    let (pk, sk) = keygen(&[7; 32]);
    let message = [0x35; 272];
    let context = [0x23; 69];
    let signature = sign(&sk, &message, &context).unwrap();
    let air = inputs::expand(&Statement {
        pk: &pk,
        signature: &signature,
        message: &message,
        context: &context,
    })
    .unwrap();
    assert_eq!(residuals(&air, &air.trace(), 0..air.rows()), []);
}

#[test]
fn measured_proof() {
    let (pk, sig) = fixture();
    let claim = statement(&pk, &sig);
    let start = Instant::now();
    let prover = claim.prepare().unwrap();
    let setup = start.elapsed();
    let start = Instant::now();
    let proof = prover.prove().unwrap();
    let prove = start.elapsed();
    let start = Instant::now();
    let verifier = claim.prepare().unwrap();
    let prepare = start.elapsed();
    let start = Instant::now();
    verifier.verify(&proof).unwrap();
    let verify = start.elapsed();
    println!(
        "rows={} main={MAIN_COLS} fixed={FIXED_COLS} aux={AUX_COLS} constraints={CONSTRAINTS} degree={MAX_DEGREE} setup={setup:?} prove={prove:?} verifier_setup={prepare:?} verify={verify:?} bytes={}",
        prover.rows(),
        proof.to_bytes().len()
    );
    for idx in [0, 16, 32, 44, 52] {
        let mut changed = verifier.public_inputs().to_vec();
        changed[idx] += Fp::ONE;
        assert!(
            stark_core::verify(&verifier.air, &verifier.cache.key(), &changed, &proof).is_err()
        );
    }
    let wrong = Statement {
        message: b"different",
        ..claim
    }
    .prepare()
    .unwrap();
    assert!(wrong.verify(&proof).is_err());
    let mut damaged = proof;
    damaged.queries[0].main.row[0] += Fp::ONE;
    assert!(verifier.verify(&damaged).is_err());
}

#[test]
fn extended_rejection_streams() {
    let input = [0x16; 48];
    assert_eq!(sponge::xof(&input, 136, 1024), shake256::<1024>(&input));
    assert_eq!(sponge::xof(&input, 168, 1024), shake128::<1024>(&input));
}

#[test]
fn response_endpoints() {
    let (pk, mut sig) = fixture();
    for sign in [-1, 1] {
        for delta in [-1, 0, 1] {
            let z = sign * (GAMMA1 - BETA + delta);
            let enc = (GAMMA1 - z).to_le_bytes();
            let start = CHALLENGE_LEN + 5 * 640 - 3;
            // Last response is the high 20 bits of the final byte triple.
            sig[start] = (sig[start] & 15) | (enc[0] << 4);
            sig[start + 1] = (enc[0] >> 4) | (enc[1] << 4);
            sig[start + 2] = (enc[1] >> 4) | (enc[2] << 4);
            let air = inputs::expand(&statement(&pk, &sig)).unwrap();
            let bad = residuals(&air, &air.trace(), [air.start + 159]);
            assert_eq!(bad.is_empty(), delta < 0, "z={z}");
        }
    }
}

#[test]
fn wrong_polynomial_coefficient() {
    let (pk, sig) = fixture();
    let air = inputs::expand(&statement(&pk, &sig)).unwrap();
    let mut m = air.trace();
    m[arithmetic::W + 7][air.start + 31] += Fp::ONE;
    // Rebuild every auxiliary accumulator. Only the degree-511
    // polynomial identity is tested on this unmodified first row.
    assert_eq!(
        residuals(&air, &m, [air.start]),
        [(air.start, CONSTRAINTS - 1)]
    );
}

#[test]
fn wrong_hint_and_overweight() {
    let (pk, sig) = fixture();
    let mut air = inputs::expand(&statement(&pk, &sig)).unwrap();
    let main = air.trace();
    let start = air.start;
    air.fixed[arithmetic::HINT][start] = Fp::ONE - air.fixed[arithmetic::HINT][start];
    let failures = residuals(&air, &main, [start]);
    assert_eq!(failures.len(), 2); // UseHint and the running count.
    // 56 hints cannot be encoded canonically. Inject the decoded bits
    // directly and regenerate the whole trace, including the count.
    for i in 0..192 {
        for lane in 0..8 {
            air.fixed[arithmetic::HINT + lane][start + i] = Fp::from((i < 7) as u32);
        }
    }
    let end = start + 191;
    assert_eq!(air.fixed[arithmetic::FINISH][end], Fp::ONE);
    assert_eq!(residuals(&air, &air.trace(), [end]).len(), 1);
}

#[test]
fn challenge_mismatch() {
    let (pk, mut sig) = fixture();
    sig[31] ^= 4;
    let air = inputs::expand(&statement(&pk, &sig)).unwrap();
    let row = air.fixed[sponge::CHALLENGE]
        .iter()
        .position(|v| *v == Fp::ONE)
        .unwrap();
    assert!(!residuals(&air, &air.trace(), [row]).is_empty());
}

#[test]
fn reject_malformed_encoding() {
    let (pk, mut sig) = fixture();
    sig[SIG_LEN - 1] = 56;
    assert!(inputs::expand(&statement(&pk, &sig)).is_err());
    let oversized = [0; 256];
    assert!(matches!(
        inputs::expand(&Statement {
            context: &oversized,
            ..statement(&pk, &sig)
        }),
        Err(stark_core::Error::Shape)
    ));
}

#[test]
fn disconnected_sponge_input_and_round() {
    let (pk, sig) = fixture();
    let air = inputs::expand(&statement(&pk, &sig)).unwrap();
    let mut m = air.trace();
    // Word 16 is the first w1 word after the 64-byte mu prefix.
    let absorb = air.start + sponge::WORDS - 16;
    let bit = sponge::INPUT + 512;
    m[bit][absorb] = Fp::ONE - m[bit][absorb];
    assert_eq!(residuals(&air, &m, [absorb]).len(), 2);
    m[0][absorb + 2] = Fp::ONE - m[0][absorb + 2];
    assert_eq!(residuals(&air, &m, [absorb + 1]).len(), 1);
}

#[test]
fn invalid_challenge_fails_core_prover() {
    let (pk, mut sig) = fixture();
    sig[0] ^= 1;
    let invalid = statement(&pk, &sig).prepare().unwrap();
    assert!(matches!(
        invalid.prove(),
        Err(stark_core::Error::Constraint)
    ));
}

#[test]
fn trace_degree() {
    // Treat every fixed column as degree one, even the constant one.
    #[derive(Copy, Clone, Default)]
    struct Degree(usize);
    impl Add for Degree {
        type Output = Self;
        fn add(self, rhs: Self) -> Self {
            Self(self.0.max(rhs.0))
        }
    }
    impl Sub for Degree {
        type Output = Self;
        fn sub(self, rhs: Self) -> Self {
            Self(self.0.max(rhs.0))
        }
    }
    impl Mul for Degree {
        type Output = Self;
        fn mul(self, rhs: Self) -> Self {
            Self(self.0.checked_add(rhs.0).unwrap())
        }
    }
    let m = vec![Degree(1); MAIN_COLS];
    let f = vec![Degree(1); FIXED_COLS];
    let aux = vec![Degree(1); AUX_COLS];
    let next = vec![Degree(1); SHIFTED];
    let mut max = 1; // Both public bindings are linear.
    let mut emit = |v: Degree| max = max.max(v.0);
    sponge::evaluate(&m, &f, &next, &mut emit);
    arithmetic::evaluate(&m, &f, &aux, &next, Degree(0), &mut emit);
    assert_eq!(max, MAX_DEGREE);
}
