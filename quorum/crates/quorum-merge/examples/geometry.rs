use pq_field::{Fp, Fp4};
use quorum_merge::{Level, MergeNode, Profile, TreePlan, scaling::CAPACITIES};
use std::time::Instant;

fn main() {
    for count in CAPACITIES {
        let leaves: Vec<_> = (1..=count)
            .map(|i| {
                MergeNode::signer(1, [Fp::ONE; 6], [2; 32], [3; 32], [Fp::from(i); 6], i).unwrap()
            })
            .collect();
        let plan = TreePlan::new(leaves.len()).unwrap();
        let start = Instant::now();
        let root = plan.root(&leaves).unwrap();
        assert_eq!(root.summary.signer_count, count);
        println!("C{count} native root {:?}", start.elapsed());
    }
    for profile in [Profile::Compact, Profile::Research] {
        let start = Instant::now();
        let mut key = Level::<Fp4>::base(profile).unwrap();
        for depth in 1..=7 {
            if depth > 1 {
                key = key.parent().unwrap()
            }
            println!(
                "{profile:?} depth {depth} rows {} lane lengths {:?} cumulative setup {:?}",
                key.rows(),
                key.lane_lengths(),
                start.elapsed()
            );
        }
    }
}
