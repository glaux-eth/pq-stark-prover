use pq_field::{Fp, Fp3, Fp4};
use pq_hash::Poseidon2W12Transcript;
use quorum_merge::{Level, Merge4Air, MergeNode, Profile};
use stark_core::{Air, ExtField, ExtTranscript};
use std::time::Instant;

fn run<E: ExtField>(profile: Profile, depth: u32)
where
    Poseidon2W12Transcript: ExtTranscript<E>,
{
    assert!((1..=7).contains(&depth));
    let mut level = Level::<E>::base(profile).unwrap();
    let mut nodes: Vec<_> = (1..=4u32.pow(depth))
        .map(|i| MergeNode::signer(1, [Fp::ONE; 6], [2; 32], [3; 32], [Fp::from(i); 6], i).unwrap())
        .collect();
    let mut proofs = Vec::new();
    println!(
        "{profile:?} Fp{} constraints {}",
        E::LIMBS,
        Merge4Air::<E>::NUM_CONSTRAINTS
    );
    for d in 1..=depth {
        if d > 1 {
            level = level.parent().unwrap()
        }
        let mut next = Vec::new();
        let mut out = Vec::new();
        println!(
            "depth {d} rows {} lanes {:?}",
            level.rows(),
            level.lane_lengths()
        );
        for (i, &children) in nodes.as_chunks::<4>().0.iter().enumerate() {
            let ps = (d > 1).then(|| core::array::from_fn(|j| &proofs[4 * i + j]));
            let start = Instant::now();
            let (node, p) = level.prove(children, ps).unwrap();
            let prove = start.elapsed();
            let start = Instant::now();
            level.verify(&node, &p).unwrap();
            let verify = start.elapsed();
            println!(
                "prove {prove:?} verify {verify:?} bytes {}",
                p.to_bytes().len()
            );
            next.push(node);
            out.push(p);
        }
        nodes = next;
        proofs = out;
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let profile = match args.next().as_deref() {
        Some("compact") => Profile::Compact,
        Some("research") => Profile::Research,
        Some("smoke") | None => Profile::Smoke,
        _ => panic!("expected smoke, compact or research"),
    };
    let depth = args.next().map(|x| x.parse().unwrap()).unwrap_or(2);
    match args.next().as_deref() {
        Some("fp3") => run::<Fp3>(profile, depth),
        None | Some("fp4") => run::<Fp4>(profile, depth),
        _ => panic!("expected fp3 or fp4"),
    }
}
