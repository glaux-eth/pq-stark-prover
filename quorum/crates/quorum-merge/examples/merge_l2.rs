//! Derive deployment keys or regenerate the C16 and C64 interoperability fixtures.
#![forbid(unsafe_code)]
use pq_field::{Fp, Fp4};
use quorum_merge::{Level, MergeL2, MergeL2K320, MergeNode, Profile, TreePlan, scaling};
use std::{env, fs, path::Path};

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["compact-keys"] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/quorum");
        let mut level = Level::<Fp4>::base(Profile::Compact).unwrap();
        for depth in 2..=7 {
            level = level.parent().unwrap();
            let key = MergeL2K320::new(&level).unwrap();
            let stem = format!("merge-compact-c{}-k320", 4u32.pow(depth));
            println!("{stem}");
            fs::write(
                dir.join(format!("{stem}.vk")),
                key.deployment_key().unwrap(),
            )
            .unwrap();
        }
        return;
    }
    let (profile, count, fixture) = match &args[..] {
        [cmd] if cmd == "budget" => {
            for p in [Profile::Smoke, Profile::Compact, Profile::Research] {
                for depth in 2..=7 {
                    println!(
                        "{} C{} {:.6} bits, K384 <= {} bytes, K320 <= {} bytes",
                        p.name(),
                        4u32.pow(depth),
                        scaling::l2_bits(p, depth).unwrap(),
                        scaling::l2_wire_bound(p),
                        scaling::l2_k320_wire_bound(p)
                    );
                }
            }
            return;
        }
        [cmd] if cmd == "fixture" => (Profile::Smoke, 16, true),
        [cmd] if cmd == "fixture64" => (Profile::Smoke, 64, true),
        [cmd] if cmd == "compact-fixture" => (Profile::Compact, 16, true),
        [cmd, p, c] if cmd == "key" => (
            match p.as_str() {
                "smoke" => Profile::Smoke,
                "compact" => Profile::Compact,
                "research" => Profile::Research,
                _ => panic!("unknown profile"),
            },
            c.parse::<usize>().unwrap(),
            false,
        ),
        _ => panic!(
            "use budget, fixture, fixture64, compact-keys, compact-fixture or key PROFILE CAPACITY"
        ),
    };
    assert!([16, 64, 256, 1024, 4096, 16384].contains(&count));
    let plan = TreePlan::new(count).unwrap();
    let level = plan.verifier::<Fp4>(profile).unwrap();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(if fixture {
        "../../vectors/quorum"
    } else {
        "../../target/merge-keys"
    });
    fs::create_dir_all(&dir).unwrap();
    let proof = fixture.then(|| {
        let leaves: Vec<_> = (1..=count as u32)
            .map(|i| {
                let id = core::array::from_fn(|j| Fp::from(i * 100 + j as u32));
                MergeNode::signer(
                    7,
                    [Fp::from(9u32); 6],
                    core::array::from_fn(|i| i as u8),
                    [3; 32],
                    id,
                    i,
                )
                .unwrap()
            })
            .collect();
        let (node, proof) = plan.prove::<Fp4>(profile, &leaves).unwrap();
        assert_eq!(node, plan.root(&leaves).unwrap());
        level.verify(&node, &proof).unwrap();
        (node, proof)
    });
    macro_rules! output {
        ($ty:ty) => {{
            eprintln!("deriving outer key");
            let key = <$ty>::new(&level).unwrap();
            let n = key.fixed_root().len();
            let stem = format!("merge-{}-c{count}-k{}", profile.name(), n * 8);
            fs::write(
                dir.join(format!("{stem}.vk")),
                key.deployment_key().unwrap(),
            )
            .unwrap();
            if let Some((node, inner)) = &proof {
                eprintln!("proving {stem}");
                let outer = key.prove(node, inner).unwrap();
                let bytes = key.to_evm_wire(node, &outer).unwrap();
                assert_eq!(key.verify_wire(&bytes).unwrap(), *node);
                println!("{stem}: {} bytes", bytes.len());
                fs::write(dir.join(format!("{stem}.bin")), bytes).unwrap();
            }
        }};
    }
    if !fixture || (profile == Profile::Smoke && count == 16) {
        output!(MergeL2);
    }
    output!(MergeL2K320);
}
