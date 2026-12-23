use super::*;
use pq_field::{Fp3, Fp4};
fn leaf(i: u32) -> MergeNode {
    MergeNode::signer(
        1,
        [Fp::ONE; 6],
        [2; 32],
        [3; 32],
        [
            Fp::from(i),
            Fp::ZERO,
            Fp::ZERO,
            Fp::ZERO,
            Fp::ZERO,
            Fp::ZERO,
        ],
        i,
    )
    .unwrap()
}
#[test]
fn geometry() {
    let l = Level::<Fp4>::base(Profile::Smoke).unwrap();
    let mut count = 0;
    l.air.eval_constraints(
        Frame {
            x: Fp::ONE,
            current: &[Fp::ZERO; AUX_START + 5],
            next: &[Fp::ZERO; NEXT_AUX + 1],
            public: &[Fp::ZERO; WORDS],
            challenges: [Fp::ZERO; 2],
            public_eval: Fp::ZERO,
        },
        |_| count += 1,
    );
    assert_eq!(count, Merge4Air::<Fp4>::NUM_CONSTRAINTS);
}
fn tree<E: ExtField>(count: usize)
where
    Poseidon2W12Transcript: ExtTranscript<E>,
{
    let plan = TreePlan::new(count).unwrap();
    let leaves: Vec<_> = (1..=count as u32).map(leaf).collect();
    let expected = plan.root(&leaves).unwrap();
    let (parent, proof) = plan.prove::<E>(Profile::Smoke, &leaves).unwrap();
    assert_eq!(expected, parent);
    let verifier = plan.verifier::<E>(Profile::Smoke).unwrap();
    verifier.verify(&expected, &proof).unwrap();
    let mut bad = expected;
    bad.chain[0] += Fp::ONE;
    assert!(verifier.verify(&bad, &proof).is_err());
}
#[test]
fn quartic_depth_three() {
    tree::<Fp4>(64)
}
#[test]
fn cubic_depth_two() {
    tree::<Fp3>(16)
}

#[test]
fn all_capacities_and_cross_subtree_duplicates() {
    for count in scaling::CAPACITIES {
        let plan = TreePlan::new(count as usize).unwrap();
        let mut nodes: Vec<_> = (1..=count).map(leaf).collect();
        let root = plan.root(&nodes).unwrap();
        assert_eq!(root.summary.depth, plan.depth());
        assert_eq!(root.summary.signer_count, count);
        assert_eq!(
            root.summary.total_weight,
            u64::from(count) * u64::from(count + 1) / 2
        );
        let boundary = nodes.len() / 2;
        nodes[boundary] = nodes[boundary - 1];
        assert!(plan.root(&nodes).is_err());
    }
    for n in [0, 1, 3, 32768] {
        assert!(TreePlan::new(n).is_err())
    }
}

fn residual<E: ExtField>(
    air: &Merge4Air<E>,
    cols: &Columns<Fp>,
    public: &[Fp],
) -> Option<(usize, usize)> {
    let n = cols[0].len();
    let challenges = [E::lift(fp(101)), E::lift(fp(113))];
    let aux = air.auxiliary(cols, public, challenges).unwrap();
    let mut x = Fp::ONE;
    let g = root(n);
    let at = |i: usize, r: usize| match i {
        0..MAIN_WIDTH => E::lift(cols[i][r]),
        MAIN_WIDTH..AUX_START => E::lift(air.fixed[r % air.steps.len()][i - MAIN_WIDTH]),
        _ => aux[i - AUX_START][r],
    };
    for r in 0..n {
        let current = core::array::from_fn::<_, { AUX_START + 5 }, _>(|i| at(i, r));
        let next = core::array::from_fn::<_, { NEXT_AUX + 1 }, _>(|i| {
            at(Merge4Air::<E>::NEXT_COLS[i], (r + 1) % n)
        });
        let mut bad = None;
        let mut i = 0;
        air.eval_constraints(
            Frame {
                x: E::lift(x),
                current: &current,
                next: &next,
                public,
                challenges,
                public_eval: E::ZERO,
            },
            |v| {
                if v != E::ZERO {
                    bad = Some((r, i))
                }
                i += 1;
            },
        );
        if bad.is_some() {
            return bad;
        }
        x *= g;
    }
    None
}

#[test]
fn padded_pair_and_long_borrow() {
    let l = Level::<Fp4>::base(Profile::Smoke).unwrap();
    let mut a = leaf(1);
    let b = leaf(2);
    a.summary.min_key_id[8..].fill(0xff);
    a.summary.min_key_id[8..]
        .chunks_mut(8)
        .for_each(|word| word[0] = 0xfe);
    a.summary.max_key_id = a.summary.min_key_id;
    let (parent, proof) = l.prove(MergeNode::pair([a, b]), None).unwrap();
    assert_eq!(parent.summary.signer_count, 2);
    assert_eq!(parent.summary.max_key_id, b.summary.max_key_id);
    l.verify(&parent, &proof).unwrap();
}

#[test]
fn associative_and_checked() {
    let [a, b, c, d] = [1, 2, 3, 4].map(|i| leaf(i).summary);
    let x = a.append(b).unwrap().append(c.append(d).unwrap()).unwrap();
    let y = a.append(b.append(c).unwrap()).unwrap().append(d).unwrap();
    assert_eq!(x, y);
    assert!(a.append(a).is_err());
    assert!(c.append(b).is_err());
    assert!(
        MergeSummary {
            signer_count: u32::MAX,
            ..a
        }
        .append(b)
        .is_err()
    );
    assert!(
        MergeSummary {
            total_weight: u64::MAX,
            ..a
        }
        .append(b)
        .is_err()
    );
}
#[test]
fn full_roster_indices() {
    use quorum_air::roster;
    fn check<const D: usize>() {
        let id = [Fp::ONE; 6];
        let mut path = MembershipPath::<D> {
            index: (1 << D) - 1,
            siblings: [[fp(17); 6]; D],
        };
        let root = path
            .siblings
            .iter()
            .fold(roster::occupied_leaf(id, 7), |h, &s| roster::node(s, h));
        assert!(path.verify(root, id, 7));
        assert!(!path.verify(root, id, 8));
        path.index += 1;
        assert!(!path.verify(root, id, 7));
    }
    check::<7>();
    check::<8>();
    check::<9>();
    check::<10>();
    check::<12>();
    check::<14>();
    check::<17>();
}
#[test]
fn rejects_mutated_statement_and_weight() {
    let l = Level::<Fp4>::base(Profile::Smoke).unwrap();
    let children = [1, 2, 3, 4].map(leaf);
    let (node, p) = l.prove(children, None).unwrap();
    for change in 0..10 {
        let mut altered = node;
        let s = &mut altered.summary;
        match change {
            0 => s.scheme_id += 1,
            1 => s.roster_root[0] += Fp::ONE,
            2 => s.action_digest[31] ^= 1,
            3 => s.policy_word[0] ^= 1,
            4 => s.min_key_id[47] ^= 1,
            5 => s.max_key_id[0] ^= 1,
            6 => s.signer_count += 1,
            7 => s.total_weight += 1,
            8 => s.depth += 1,
            _ => altered.chain[0] += Fp::ONE,
        }
        assert!(l.verify(&altered, &p).is_err());
        let t = l.air.trace(children, None).unwrap();
        assert_eq!(
            stark_core::prove_ext::<_, _, Fp4>(&l.air, &l.cache, &altered.public().unwrap(), t)
                .unwrap_err(),
            Error::Constraint
        );
    }
}
#[test]
fn malformed_children_fail_in_air() {
    use pq_hash::poseidon2_w12::Poseidon2W12Sponge;
    let l = Level::<Fp4>::base(Profile::Smoke).unwrap();
    let valid = [1, 2, 3, 4].map(leaf);
    for change in 0..10 {
        let mut children = valid;
        match change {
            0 => children[1] = children[0],
            1 => children.swap(1, 2),
            2 => children[1].summary.roster_root[4] += Fp::ONE,
            3 => children[2].summary.action_digest[2] ^= 1,
            4 => children[3].summary.scheme_id += 1,
            5 => children[1].summary.policy_word[5] ^= 1,
            6 => children[2].summary.depth += 1,
            7 => children[2].summary.signer_count += 1,
            8 => children[2].summary.total_weight = 0,
            _ => children[1].chain[0] += Fp::ONE,
        }
        if change < 7 {
            assert!(MergeNode::merge(children).is_err())
        }
        // Bypass the native fold. Supply a matching hash and sums so that the
        // witness must fail on the semantic relation itself.
        let mut parent = MergeNode::merge(valid).unwrap();
        parent.summary.total_weight = children.iter().map(|n| n.summary.total_weight).sum();
        parent.summary.signer_count = children.iter().map(|n| n.summary.signer_count).sum();
        parent.chain = children.iter().fold([Fp::ZERO; 6], |h, n| {
            let mut s = Poseidon2W12Sponge::new(TAG);
            s.absorb(&h);
            s.absorb(&n.public().unwrap());
            s.finish()
        });
        let t = l.air.trace(children, None).unwrap();
        assert_eq!(
            stark_core::prove_ext::<_, _, Fp4>(&l.air, &l.cache, &parent.public().unwrap(), t)
                .unwrap_err(),
            Error::Constraint
        );
    }
}

#[test]
fn rejects_invalid_inner_proofs_and_substituted_summaries() {
    let l = Level::<Fp4>::base(Profile::Smoke).unwrap();
    let parent = l.parent().unwrap();
    let pairs: [_; 4] = core::array::from_fn(|i| {
        l.prove(core::array::from_fn(|j| leaf((4 * i + j + 1) as u32)), None)
            .unwrap()
    });
    for change in 0..6 {
        let mut children = pairs.each_ref().map(|p| p.0);
        let mut bad = pairs[0].1.clone();
        match change {
            0 => children[0].summary.total_weight += 1,
            1 => children[0].chain[0] += Fp::ONE,
            2 => bad.queries[0].main.path.siblings[0][0] += Fp::ONE,
            3 => bad.queries[0].fri[0].row[0] += Fp::ONE,
            4 => bad.ood[0].0[0] += Fp::ONE,
            _ => bad.final_poly[0].0[0] += Fp::ONE,
        }
        let mut ps = pairs.each_ref().map(|p| &p.1);
        ps[0] = &bad;
        let statement = MergeNode::merge(children).unwrap().public().unwrap();
        let trace = parent.air.trace(children, Some(ps)).unwrap();
        assert!(residual(&parent.air, &trace, &statement).is_some());
        if change == 0 {
            assert_eq!(
                stark_core::prove_ext::<_, _, Fp4>(&parent.air, &parent.cache, &statement, trace)
                    .unwrap_err(),
                Error::Constraint
            )
        }
    }
}

#[test]
fn full_profiles_fit_repeated_replay() {
    for profile in [Profile::Compact, Profile::Research] {
        let base = Level::<Fp4>::base(profile).unwrap();
        let (steps, program) = schedule(profile.period(), base.cache.key(), &base.air).unwrap();
        assert!(program.lanes.iter().all(|l| l.len() < steps.len()));
        // Compile the recurring geometry without constructing its LDE tree.
        let mut air = base.air;
        air.depth = 2;
        air.child_bits = 11;
        air.steps = steps;
        let period = profile.period();
        let key = stark_core::Key {
            n: period * 4,
            period,
            params: profile.params(false),
            root: Some([Fp::ONE; 6]),
        };
        let (_, program) = schedule(period, key, &air).unwrap();
        assert!(program.lanes.iter().all(|l| l.len() < period));
    }
}
