use pq_field::{Fp, Fp3};
use slh_air::{columns::*, *};
use stark_core::{Air, Columns, Frame};
use std::sync::LazyLock;

static SIGNED_TRACE: LazyLock<(Columns<Fp>, [Fp; 12])> = LazyLock::new(|| {
    let (pk, sk) = slh_dsa::keygen_internal([1; 16], [2; 16], [3; 16]);
    let pk = pk.to_bytes();
    let msg = [0xab; 32];
    let mut sig = slh_dsa::sign_pure(&sk, &msg, Some([4; 16]));
    for i in [0, 16, 32, 2928, 3488, slh_dsa::SIG_LEN - 1] {
        sig.0[i] ^= 1;
        assert!(matches!(
            build_slh_trace(&pk, &msg, &sig),
            Err(stark_core::Error::Witness)
        ));
        sig.0[i] ^= 1;
    }
    let main = build_slh_trace(&pk, &msg, &sig).unwrap();
    let public = slh_public_words(&pk, &msg);
    (main, public)
});

fn challenges() -> [Fp3; 2] {
    [
        Fp3([Fp::from(42), Fp::ONE, Fp::from(13)]),
        Fp3([Fp::from(21), Fp::from(5), Fp::ONE]),
    ]
}

#[test]
fn signed_trace() {
    let (main, public) = &*SIGNED_TRACE;
    let challenges = challenges();
    let aux = SlhAir.auxiliary(main, public, challenges).unwrap();
    let mut c = [Fp3::ZERO; 294];
    let mut n = [Fp3::ZERO; 99];
    for i in 0..SLH_L0_ROWS {
        for (x, col) in c.iter_mut().zip(main) {
            *x = Fp3::from_base(col[i])
        }
        c[MAIN_COLS..AUX].copy_from_slice(&schedule::row(i).map(Fp3::from_base));
        for (x, col) in c[AUX..].iter_mut().zip(&aux) {
            *x = col[i]
        }
        let j = (i + 1) % SLH_L0_ROWS;
        for (x, &col) in n.iter_mut().zip(NEXT_COLS) {
            *x = if col == ACC {
                aux[11][j]
            } else {
                Fp3::from_base(main[col][j])
            }
        }
        let mut count = 0;
        SlhAir.eval_constraints(
            Frame {
                x: Fp3::ONE,
                current: &c,
                next: &n,
                public,
                challenges,
                public_eval: Fp3::ZERO,
            },
            |x| {
                assert_eq!(
                    x,
                    Fp3::ZERO,
                    "slot {} round {} constraint {}",
                    i / 64,
                    i % 64,
                    count
                );
                count += 1;
            },
        );
        assert_eq!(count, 282)
    }
}

#[test]
#[ignore = "live non-cached SlhAir prove+verify (runs in release CI via --include-ignored)"]
fn live_slh_prove_and_verify() {
    let (main, public) = &*SIGNED_TRACE;
    let params = stark_core::Params {
        blowup: 8,
        queries: 2,
        grinding: 0,
        ..SLH_L0_PARAMS
    };
    let cache = stark_core::PreprocessedCommit::<pq_hash::K384>::new::<SlhAir>(
        SLH_L0_ROWS,
        params,
        schedule::fixed(),
    )
    .unwrap();
    let now = std::time::Instant::now();
    let proof = stark_core::prove(&SlhAir, &cache, public, main.clone()).unwrap();
    stark_core::verify(&SlhAir, &cache.key(), public, &proof).unwrap();
    println!("live SLH prove+verify took {:?}", now.elapsed());
}

// Copy just the two rows seen by an AIR frame. Each mutation starts clean.
struct Edge {
    c: [Fp; MAIN_COLS],
    next: [Fp; MAIN_COLS],
    public: [Fp; 12],
    row: usize,
}

impl Edge {
    fn honest(row: usize) -> Self {
        let (main, public) = &*SIGNED_TRACE;
        Self {
            c: std::array::from_fn(|j| main[j][row]),
            next: std::array::from_fn(|j| main[j][(row + 1) % SLH_L0_ROWS]),
            public: *public,
            row,
        }
    }

    fn residual(&self, target: usize) -> Fp3 {
        self.eval([Fp3::ZERO; ACC - AUX])[target]
    }

    fn eval(&self, helpers: [Fp3; ACC - AUX]) -> [Fp3; NUM_CONSTRAINTS] {
        let mut current = [Fp3::ZERO; ACC + 1];
        current[..MAIN_COLS].copy_from_slice(&self.c.map(Fp3::from_base));
        current[MAIN_COLS..AUX].copy_from_slice(&schedule::row(self.row).map(Fp3::from_base));
        current[AUX..ACC].copy_from_slice(&helpers);
        let next: [_; NEXT_COLS.len()] = std::array::from_fn(|i| match NEXT_COLS[i] {
            ACC => Fp3::ZERO,
            j => Fp3::from_base(self.next[j]),
        });
        let mut out = [Fp3::ZERO; NUM_CONSTRAINTS];
        let mut slots = out.iter_mut();
        SlhAir.eval_constraints(
            Frame {
                x: Fp3::ONE,
                current: &current,
                next: &next,
                public: &self.public,
                challenges: challenges(),
                public_eval: Fp3::ZERO,
            },
            |x| *slots.next().unwrap() = x,
        );
        assert!(slots.next().is_none());
        out
    }

    // Each helper constraint is h * denominator - numerator. Solve it at
    // h = 0 and 1 so the test uses the AIR's actual tuples and multiplicities.
    // Unchanged rows cancel against the zero sum checked by signed_trace.
    fn lookup_sum(&self) -> Fp3 {
        const FIRST_HELPER: usize = 269;
        let zero = self.eval([Fp3::ZERO; ACC - AUX]);
        let one = self.eval([Fp3::ONE; ACC - AUX]);
        let helpers = std::array::from_fn(|j| {
            let i = FIRST_HELPER + j;
            -zero[i] * (one[i] - zero[i]).inv().unwrap()
        });
        // Both accumulator endpoints are zero, so the final residual is -sum.
        let solved = self.eval(helpers);
        assert!(
            solved[FIRST_HELPER..NUM_CONSTRAINTS - 1]
                .iter()
                .all(|&x| x == Fp3::ZERO)
        );
        -solved[NUM_CONSTRAINTS - 1]
    }
}

#[test]
fn algebraic_mutations() {
    let (main, _) = &*SIGNED_TRACE;
    let at = |slot: usize, round| slot * SHA_ROUNDS + round;
    let mut kills = 0;
    // Targets are zero-based emission indices in SlhAir::eval_constraints.
    // Other constraints may also fail, but cannot substitute for the target.
    let mut kill = |name: &str, row, target: usize, mutate: &dyn Fn(&mut Edge)| {
        let mut edge = Edge::honest(row);
        assert_eq!(edge.residual(target), Fp3::ZERO, "{name} baseline");
        mutate(&mut edge);
        assert_ne!(
            edge.residual(target),
            Fp3::ZERO,
            "{name} constraint {target}"
        );
        kills += 1;
    };

    // Flip both halves of a dense/spread pair and transfer its table supply.
    // The sigma, choice and window identities must fail even with balanced lookups.
    for (name, row, col, spread, tag, target) in [
        ("sigma0", 0, SIG0, SIG0 + 4, 16, 0),
        ("choice", 0, EF + 2, EF + 6, 16, 5),
        ("schedule chunk", 16, U, SU, U_WIDTH[0], 10),
    ] {
        kill(name, row, target, &|e| {
            let old = e.c[col].as_u64() as usize;
            let new = old ^ 1;
            let before = e.lookup_sum();
            e.c[col] = Fp::from(new as u32);
            e.c[spread] = Fp::from(table::spread(new as u16));
            let supply = |x| {
                let mut t = Edge::honest(table::index(tag, x).unwrap());
                let prior = t.lookup_sum();
                t.c[MULT] += Fp::ONE;
                t.lookup_sum() - prior
            };
            assert_eq!(
                e.lookup_sum() - before + supply(new) - supply(old),
                Fp3::ZERO,
                "{name}"
            );
        });
    }
    let radix = Fp::from_canonical_checked(1 << 32).unwrap();
    kill("DM carry", 63, 141, &|e| {
        let delta = Fp::from(2) - e.c[DM];
        e.c[DM] += delta;
        e.next[PREV_LO + 1] -= radix * delta;
        assert_eq!(e.residual(159), Fp3::ZERO); // feed-forward still holds
    });
    kill("midstate drift", 64, 156, &|e| e.c[MID] += Fp::ONE);
    kill("seed block", 0, 193, &|e| e.c[W_HI] += Fp::ONE);
    kill("short public limb", 27, 264, &|e| {
        e.public[5] += Fp::from(65536)
    });
    kill("message", 29, 264, &|e| e.public[6] += Fp::ONE);

    // A forged TREE keypair can satisfy the address word at round 3,
    // but propagating that same leaf back to round 0 violates CLEAR_LEAF.
    let xmss = 192 + 520;
    kill("TREE keypair", at(xmss, 0), 232, &|e| {
        e.c[LEAF] = Fp::ONE;
        e.next[LEAF] = Fp::ONE;
        let mut address = Edge::honest(at(xmss, 3));
        address.c[LEAF] = e.c[LEAF];
        address.c[W_HI] = e.c[LEAF];
        assert_eq!(address.residual(195), Fp3::ZERO);
    });
    for (name, slot) in [("WOTS_PK", 702), ("FORS_ROOTS", 188)] {
        for (field, r) in [("chain", 4), ("hash", 5)] {
            kill(&format!("{name} {field}"), at(slot, r), 192, &|e| {
                e.c[W_HI] += Fp::ONE
            });
        }
    }
    kill("FORS direction", at(7, 0), 225, &|e| e.c[DIR] = Fp::from(2));
    kill("XMSS direction", at(xmss, 16), 235, &|e| {
        // Carry the flipped bit from round 0 through the XMSS leaf binding.
        e.c[DIR] = Fp::ONE - main[DIR][at(xmss, 0)];
        e.next[DIR] = e.c[DIR];
    });
    kill("checksum top", at(192, 48), 265, &|e| {
        e.c[RC0] = Fp::from(2)
    });
    kill("checksum", at(192, 48), 261, &|e| e.next[CSUM] += Fp::ONE);
    let flag = |col: usize| {
        (192..702)
            .map(|s| at(s, 0))
            .find(|&i| main[col][i] == Fp::ONE)
            .unwrap()
    };
    kill("false bypass", flag(STEP14), 247, &|e| {
        e.c[ZERO_STEP] = Fp::ONE
    });
    kill("missing bypass", flag(ZERO_STEP), 248, &|e| {
        e.c[ZERO_STEP] = Fp::ZERO
    });
    // Only the last round of the forged slot gates the pool-end check.
    kill("truncated pool", at(701, 63), 254, &|e| {
        e.c[ACTIVE] = Fp::ONE;
        e.c[START] = Fp::ONE;
        e.c[STEP] = Fp::from(13);
    });
    kill("last XMSS root", at(3895, 0), 263, &|e| {
        e.c[PREV_LO] += Fp::ONE
    });

    // Recompute the entire change in the cyclic LogUp sum, including
    // the compensated destination on the next row for A and E.
    let mut unbalance = |name: &str, row, mutate: &dyn Fn(&mut Edge)| {
        let mut edge = Edge::honest(row);
        let mut next = Edge::honest(row + 1);
        let before = edge.lookup_sum() + next.lookup_sum();
        mutate(&mut edge);
        next.c = edge.next;
        assert_ne!(
            edge.lookup_sum() + next.lookup_sum(),
            before,
            "{name} LogUp"
        );
        kills += 1;
    };
    unbalance("table supply", 0, &|e| e.c[MULT] += Fp::ONE);
    unbalance("memory value", at(1, 0), &|e| e.c[MEM0] += Fp::ONE);
    for (name, carry, dest, target) in [
        ("a carry", CARRY_A, A_CHUNK, 62),
        ("e carry", CARRY_E, E_CHUNK, 63),
    ] {
        unbalance(name, 4, &|e| {
            e.c[carry] += Fp::ONE;
            e.next[dest] -= radix;
            assert_eq!(e.residual(target), Fp3::ZERO, "{name}");
        });
    }
    unbalance("schedule carry", 16, &|e| {
        e.c[CARRY_W] += Fp::ONE;
        e.c[W_LO] -= radix;
        assert_eq!(e.residual(61), Fp3::ZERO);
    });
    unbalance("tree split", at(5, 34), &|e| {
        e.c[RC1] += Fp::from(1 << 14);
        e.c[RC0] -= Fp::from(1 << 30);
        assert_eq!(e.residual(264), Fp3::ZERO);
    });
    assert_eq!(kills, 27);
    println!("rejected {kills} algebraic mutations");
}

/// Upper bound on total trace degree. Fixed columns also have degree one.
#[derive(Copy, Clone, Default)]
struct Degree(u8);
impl std::ops::Add for Degree {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}
impl std::ops::Sub for Degree {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0.max(rhs.0))
    }
}
impl std::ops::Mul for Degree {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0.checked_add(rhs.0).unwrap())
    }
}
impl air::Field for Degree {
    fn lift(_: Fp) -> Self {
        Self(0)
    }
}
#[test]
fn constraint_count_and_shape() {
    assert_eq!(
        (SlhAir::MAIN_COLS, SlhAir::PREP_COLS, SlhAir::AUX_COLS),
        (216, 66, 12)
    );
    assert_eq!(NEXT_COLS.len(), 99);
    assert!(NEXT_COLS.windows(2).all(|p| p[0] < p[1] && p[1] < 294));
    assert_eq!(stark_core::ood_len::<SlhAir>(), 400);
    let mut degrees = vec![];
    SlhAir.eval_constraints(
        Frame {
            x: Degree(1),
            current: &[Degree(1); 294],
            next: &[Degree(1); 99],
            public: &[Fp::ZERO; 12],
            challenges: [Degree(0); 2],
            public_eval: Degree(0),
        },
        |d| degrees.push(d.0),
    );
    assert_eq!(degrees.len(), 282);
    assert_eq!(degrees.into_iter().max(), Some(8));
    assert_eq!(table::ACTIVE_ROWS, 178173);
    for i in 0..SLH_L0_ROWS {
        let [tag, x, y, pad] = table::entry(i);
        if i < table::ACTIVE_ROWS {
            assert_eq!(pad, 0);
            assert_eq!(table::index(tag as usize, x as usize), Some(i));
            let expected = if tag < 32 {
                (0..16).map(|j| ((x >> j) & 1) << (2 * j)).sum()
            } else {
                0
            };
            assert_eq!(y, expected);
        } else {
            assert_eq!([tag, x, y, pad], [0, 0, 0, 1])
        }
    }
    for (i, x) in slh_public_words(&[255; 32], &[255; 32]).iter().enumerate() {
        assert_eq!(x.as_u64(), if i % 6 == 5 { 65535 } else { (1 << 48) - 1 })
    }
}
#[test]
fn four_layer_budget() {
    use stark_core::{
        Params,
        security::{ChallengeField::Cubic, SoundnessReport as Report},
    };
    let l0 = Report::calculate(SLH_L0_PARAMS, SLH_L0_ROWS, 8, Cubic, 400, 282);
    println!("L0 {}", l0.proven_johnson_bits);
    assert_eq!((l0.proven_johnson_bits * 100.0).round(), 11184.0);
    let inner = Params {
        blowup: 64,
        queries: 30,
        final_len: 64,
        ..SLH_L0_PARAMS
    };
    let l1a = Report::calculate(inner, 4 * 16384, 8, Cubic, 277, 247);
    let outer = Params {
        blowup: 512,
        queries: 17,
        grinding: 29,
        dedup_queries: true,
        ..inner
    };
    let l2 = Report::calculate(outer, 32768, 8, Cubic, 120, 114);
    for m in [4, 16, 32] {
        let l1b = Report::calculate(
            Params {
                queries: 28,
                ..inner
            },
            m * 8192,
            8,
            Cubic,
            276, // 177 main + 55 fixed + 7 aux + 7 quotient + 30 shifted
            247,
        );
        let bits = Report::union_bound_4layer(m, &l0, &l1a, &l1b, &l2);
        println!("m={m} bound {bits}");
        assert!(bits >= 101.42, "{m} bundles yield {bits} bits")
    }
}

#[test]
fn pinned_preprocessing_and_vk() {
    let key = preprocess_slh_l0().unwrap().key();
    assert_eq!(key.root.unwrap().map(Fp::as_u64), SLH_PREP_ROOT);
    assert_eq!(key.prefix::<SlhAir>().unwrap().state(), VK_DIGEST_SLH_L0);
    assert_eq!(vk_digest_slh_l0(), VK_DIGEST_SLH_L0);
}
