//! One fixed commitment for mixed batches. Both schedules include their own
//! cyclic boundary at 32,768 rows. The public mode selects one full schedule.
use super::*;

pub const SCHEME_ID: u8 = 0x05;
pub const WORDS: usize = PUBLIC_INPUTS + 1;
pub const ROWS: usize = FALLBACK_ROWS;

pub struct RecursiveLeaf;

impl Air for RecursiveLeaf {
    const DOMAIN: &'static [u8] = b"glaux.quorum.calendar-shrincs.l0.v1";
    const MAIN_COLS: usize = MAIN_COLS;
    const PREP_COLS: usize = 2 * FIXED_COLS;
    const AUX_COLS: usize = 0;
    const NEXT_COLS: &'static [usize] = &NEXT;
    const NUM_CONSTRAINTS: usize = CONSTRAINTS + 2;
    const PUBLIC_INPUTS_LEN: usize = WORDS;
    const MAX_DEGREE: usize = MAX_DEGREE;

    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        let words = core::array::from_fn(|i| F::lift(f.public[i]));
        evaluate(f, &words, emit);
    }
}

/// Keep public operands symbolic when compiling the recursive verifier.
pub fn evaluate<F: Field>(f: Frame<'_, F>, words: &[F; WORDS], mut emit: impl FnMut(F)) {
    let one = F::lift(Fp::ONE);
    let fallback = words[PUB_MODE] - one;
    emit(fallback * (fallback - one));
    emit(words[PUBLIC_INPUTS] - F::lift(Fp::from(u32::from(SCHEME_ID))));
    let (a, b) = f.current[MAIN_COLS..].split_at(FIXED_COLS);
    let fixed: [F; FIXED_COLS] = core::array::from_fn(|i| a[i] + fallback * (b[i] - a[i]));
    constraints::evaluate_words(&f, &fixed, |i| words[i], &mut emit);
}

pub fn fixed() -> Columns<Fp> {
    let mut both = program::Schedule::new(false, ROWS).fixed();
    both.extend(program::Schedule::new(true, ROWS).fixed());
    both
}

pub fn public_words(instance: &Instance) -> [Fp; WORDS] {
    let mut result = [Fp::ZERO; WORDS];
    result[..PUBLIC_INPUTS].copy_from_slice(instance.public_words());
    result[PUBLIC_INPUTS] = Fp::from(u32::from(SCHEME_ID));
    result
}

pub fn trace(instance: &Instance, envelope: &[u8]) -> Result<Columns<Fp>> {
    if envelope.first() != Some(&instance.mode()) {
        return Err(Error::Witness);
    }
    verify_envelope(&instance.public_key(), &instance.digest, envelope)
        .map_err(|_| Error::Witness)?;
    program::Schedule::new(instance.mode() == OUTER_MODE_FALLBACK, ROWS).trace(instance, envelope)
}
