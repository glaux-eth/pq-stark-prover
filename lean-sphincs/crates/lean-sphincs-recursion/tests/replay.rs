use lean_sphincs_air::prove_lean_sphincs_l0;
use lean_sphincs_recursion::*;
use pq_field::{Fp, Fp3};
use stark_core::{Air, Columns, Error, Frame, root};

#[allow(dead_code)]
#[path = "../../lean-sphincs-air/tests/common/mod.rs"]
mod common;

#[test]
fn real_proofs_and_mutations() {
    // Keep the large witness allocations sequential.
    for (profile, pad, record) in [
        (Profile::Initial, DomainPad::Keccak256, common::VALID[0]),
        (Profile::Recursive, DomainPad::Shake256, &common::shake()),
    ] {
        let (pk, msg, sig) = common::split(record);
        let st = L0Statement {
            pk: *pk,
            msg: *msg,
            pad,
        };
        let mut proof = match profile {
            Profile::Initial => prove_lean_sphincs_l0(pk, msg, sig, pad).unwrap(),
            Profile::Recursive => st.prove_recursive(sig).unwrap(),
        };
        let replay = |s: &L0Statement, p: &_| match profile {
            Profile::Initial => LeanSphincsL0Transcript::replay(s, p),
            Profile::Recursive => LeanSphincsL0Transcript::replay_profile(profile, s, p),
        };
        let t = replay(&st, &proof).unwrap();
        let other = if profile == Profile::Initial {
            Profile::Recursive
        } else {
            Profile::Initial
        };
        assert_eq!(st.verify_profile(other, &proof), Err(Error::Shape));
        if profile == Profile::Recursive {
            check_schedule(&L1a::new(pad).unwrap(), &proof, &st);
        }
        assert_eq!(t.betas.len(), 4);
        assert_eq!(t.draws.len(), profile.params().queries);
        assert_ne!(t.challenges[0], t.challenges[1]);
        assert_eq!(proof.ood.len(), 5362);
        for (d, q) in t.draws.iter().zip(&proof.queries) {
            assert_eq!(d.reconstruct(18).unwrap() & 0x3ffff, d.index);
            let i = d.index as usize;
            assert!(
                q.main
                    .path
                    .verify(proof.main, 1 << 18, (i % 8) * 32768 + i / 8, &q.main.row)
            );
        }
        let mut bad = st;
        bad.pad = if pad == DomainPad::Keccak256 {
            DomainPad::Shake256
        } else {
            DomainPad::Keccak256
        };
        assert!(replay(&bad, &proof).is_err());
        bad = st;
        bad.pk[39] ^= 1;
        assert!(replay(&bad, &proof).is_err());
        bad = st;
        bad.msg[39] ^= 1;
        assert!(replay(&bad, &proof).is_err());
        let root = proof.fri.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.fri.push(root);
        let last = proof.ood.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.ood.push(last);
        let last = proof.queries.last_mut().unwrap().fri.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.queries.last_mut().unwrap().fri.push(last);
        let v = proof.queries[0].main.row.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.queries[0].main.row.push(v);
        let path = proof.queries[1].fri[2].path.siblings.pop().unwrap();
        assert_eq!(replay(&st, &proof).unwrap_err(), Error::Shape);
        proof.queries[1].fri[2].path.siblings.push(path);
        proof.queries[0].main.row[0] += Fp::ONE;
        assert!(replay(&st, &proof).is_err());
    }
}

fn check_schedule(air: &L1a, proof: &lean_sphincs_air::LeanSphincsProof, statement: &L0Statement) {
    let children = core::array::from_fn(|_| proof.clone());
    let public = statement.public_words().repeat(4);
    let mut trace = Trace::new(air, &children, &public);
    trace.check();
    trace.check_public();

    // The second bridge port reads a range-checked copy of the six-bit
    // high limb, scaled to 13 bits. Follow its address back to INDEX.
    let index = trace.row(INDEX);
    let port = 2 * L1A_PERIOD + 2 + 2 * index;
    let short = air
        .fixed_rows()
        .iter()
        .position(|f| f[CONTROL + SHORT] == Fp::ONE && f[3].as_u64() == port as u64)
        .unwrap();
    let scaled = trace.main[172][short];
    assert_eq!(scaled, Fp::from(128) * trace.main[172][index]);
    assert!(scaled.as_u64() < 8192);
    trace.mutate(short, 172, Fp::from(8192), &[244, 246]);

    // Solve for the low limb alone so top is exactly 0xffffffff. Check
    // the inverse residual independently of the range and index checks.
    let low = Fp::from(u32::MAX)
        - Fp::from(8192) * trace.main[171][index]
        - Fp::from(1 << 26) * trace.main[172][index];
    trace.mutate(index, 170, low, &[228]);
    trace.mutate(trace.row(Z), 120, Fp::ZERO, &[220]);
    trace.mutate(trace.row(PATH), 136, Fp::from(2), &[214]);
    let fixed = trace.row(FIXED);
    trace.mutate(fixed, 118, trace.main[118][fixed] + Fp::ONE, &[134]);
    eprintln!("L1a single-cell checks passed");
    if std::env::var("LEAN_SPHINCS_FULL_REPLAY").as_deref() == Ok("1") {
        let start = std::time::Instant::now();
        let main = trace.main;
        drop(trace.aux);
        let cache = air.preprocess().unwrap();
        let key = cache.key();
        let proof = stark_core::prove(air, &cache, &public, main).unwrap();
        eprintln!("L1a preprocessing and proving took {:?}", start.elapsed());
        drop(cache);
        stark_core::verify(air, &key, &public, &proof).unwrap();
        let parent = L1b::<4>::new(statement.pad, &key).unwrap();
        assert_eq!(L1b::<4>::PREP_COLS, 55);
        assert_eq!(parent.budget().query_bits, 25);
        assert_eq!(limb_widths(25).unwrap(), [13, 12, 7]);
        let public = public.repeat(4);
        let mut trace = Trace::new(&parent, &core::array::from_fn(|_| proof.clone()), &public);
        trace.check();
        trace.check_public();

        // The first Horner instruction in the L1a identity folds the
        // second public word into the first. Corrupt its result limb.
        let (r, lane) = parent
            .fixed_rows()
            .iter()
            .enumerate()
            .find_map(|(r, f)| {
                (0..2)
                    .find(|j| f[47 + 4 * j..51 + 4 * j] == [Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ONE])
                    .map(|j| (r, j))
            })
            .unwrap();
        let col = 145 + 12 * lane + 6;
        trace.mutate(r, col, trace.main[col][r] + Fp::ONE, &[229 + 6 * lane]);
        let draw = trace.row(DRAW);
        trace.mutate(draw, 171, Fp::from(1 << 12), &[225, 244]);
        trace.mutate(draw, 172, Fp::from(1 << 7), &[226, 244]);
        eprintln!(
            "L1b single-cell checks passed, full recursive stage took {:?}",
            start.elapsed()
        );
    }
}

// Fixed schedule selector offsets and zero-based AIR residuals are pinned
// here so an unrelated failure cannot satisfy a mutation test.
const CONTROL: usize = 14;
const PUBLIC: usize = 2;
const Z: usize = 11;
const DRAW: usize = 16;
const INDEX: usize = 17;
const PATH: usize = 19;
const FIXED: usize = 27;
const SHORT: usize = 29;

struct Trace<'a, const D: usize, S: Spec> {
    air: &'a Engine<4, D, S>,
    public: &'a [Fp],
    main: Columns<Fp>,
    aux: Columns<Fp3>,
    challenges: [Fp3; 2],
    public_eval: Fp3,
}

impl<'a, const D: usize, S: Spec> Trace<'a, D, S> {
    fn new(
        air: &'a Engine<4, D, S>,
        children: &[lean_sphincs_air::LeanSphincsProof; 4],
        public: &'a [Fp],
    ) -> Self {
        let main = air.witness_words(children, public).unwrap();
        let challenges = [[31, 2, 7], [73, 59, 61]].map(|a| Fp3(a.map(Fp::from)));
        let aux = air.auxiliary(&main, public, challenges).unwrap();
        let public_eval = air.public_eval(public, challenges);
        Self {
            air,
            public,
            main,
            aux,
            challenges,
            public_eval,
        }
    }

    fn row(&self, selector: usize) -> usize {
        self.air
            .fixed_rows()
            .iter()
            .position(|f| f[CONTROL + selector] == Fp::ONE)
            .unwrap()
    }

    fn residuals(&self, r: usize, x: Fp) -> [Fp3; 247] {
        let mut current = [Fp3::ZERO; L1a::MAIN_COLS + L1a::PREP_COLS + L1a::AUX_COLS];
        let current = &mut current[..S::AUX_START + self.aux.len()];
        for (v, col) in current.iter_mut().zip(&self.main) {
            *v = Fp3::from_base(col[r]);
        }
        let fixed = &self.air.fixed_rows()[r % S::PERIOD];
        for (v, &word) in current[L1a::MAIN_COLS..].iter_mut().zip(fixed) {
            *v = Fp3::from_base(word);
        }
        for (v, col) in current[S::AUX_START..].iter_mut().zip(&self.aux) {
            *v = col[r];
        }
        let nr = (r + 1) % (4 * S::PERIOD);
        let next: [_; L1a::NEXT_COLS.len()] = core::array::from_fn(|j| {
            let i = Engine::<4, D, S>::NEXT_COLS[j];
            if i < L1a::MAIN_COLS {
                Fp3::from_base(self.main[i][nr])
            } else {
                self.aux[i - S::AUX_START][nr]
            }
        });
        let mut residuals = [Fp3::ZERO; 247];
        let mut count = 0;
        self.air.eval_constraints(
            Frame {
                x: Fp3::from_base(x),
                current,
                next: &next,
                public: self.public,
                public_eval: self.public_eval,
                challenges: self.challenges,
            },
            |v| {
                residuals[count] = v;
                count += 1;
            },
        );
        assert_eq!(count, residuals.len());
        residuals
    }

    fn check(&self) {
        let rows = 4 * S::PERIOD;
        let g = root(rows);
        let mut x = Fp::ONE;
        let mut memory = Fp3::ZERO;
        for r in 0..rows {
            for (i, v) in self.residuals(r, x).into_iter().enumerate() {
                assert_eq!(v, Fp3::ZERO, "row {r}, residual {i}");
            }
            for h in &self.aux[1..5] {
                memory += h[r];
            }
            x *= g;
        }
        assert_eq!(memory, Fp3::ZERO, "memory LogUp sum");
        // Close the range accumulator explicitly with the last row's
        // multiplicity and three reads. Both tables end at 8191.
        let [gamma, beta] = self.challenges;
        let lookup = |v| (gamma + beta.mul_base(Fp::from(2) + v)).inv().unwrap();
        let last = rows - 1;
        let mut range = self.aux[5][last] + lookup(Fp::from(8191)).mul_base(self.main[169][last]);
        for col in &self.main[170..173] {
            range -= lookup(col[last]);
        }
        assert_eq!(range, Fp3::ZERO, "range LogUp sum");
        eprintln!("{rows} rows x 247 residuals and both LogUp sums zero");
    }

    fn check_public(&mut self) {
        let r = self.row(PUBLIC);
        self.aux[6][r] += Fp3::ONE;
        self.reject(r, &[213]);
        self.aux[6][r] -= Fp3::ONE;
    }

    fn mutate(&mut self, r: usize, col: usize, value: Fp, expected: &[usize]) {
        let old = core::mem::replace(&mut self.main[col][r], value);
        assert_ne!(old, value);
        self.reject(r, expected);
        self.main[col][r] = old;
    }

    fn reject(&self, r: usize, expected: &[usize]) {
        let residuals = self.residuals(r, root(4 * S::PERIOD).pow(r as u64));
        for &i in expected {
            assert_ne!(residuals[i], Fp3::ZERO, "row {r}, residual {i}");
        }
        eprintln!("row {r} rejected at residuals {expected:?}");
    }
}
