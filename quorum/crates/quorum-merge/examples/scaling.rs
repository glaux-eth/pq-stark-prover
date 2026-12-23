use quorum_merge::{Profile, scaling::*};
fn main() {
    for d in 1..=7 {
        let [a, b, c] = [Profile::Smoke, Profile::Compact, Profile::Research]
            .map(|p| merge_bits(p, d).unwrap());
        println!("merge depth {d}  {a:.6}  {b:.6}  {c:.6}");
    }
    for stage in [StageA::Compact, StageA::Research] {
        let x = project(128, stage, Scheme::Slh).unwrap();
        println!(
            "{stage:?} wire {} calldata {} verifier {} transaction {} merge RAM {} peak RAM {}",
            x.wire_bytes,
            x.calldata_bytes,
            x.verifier_gas,
            x.transaction_gas,
            x.merge_bytes,
            x.peak_worker_bytes
        );
        for c in CAPACITIES.into_iter().chain([32768, 65536, 131072, 262144]) {
            let p = project(c, stage, Scheme::Slh).unwrap();
            let bits = SCHEMES.map(|s| project(c, stage, s).unwrap().bits);
            println!(
                "| {c} | {} | {} | {} | {:.6} | {:.6} | {:.6} | {} |",
                p.roster_depth,
                p.depth,
                p.internal_nodes,
                bits[0],
                bits[1],
                bits[2],
                p.gas_per_signature
            );
        }
    }
    for scheme in SCHEMES {
        for c in CAPACITIES {
            let [a, b] = [StageA::Compact, StageA::Research].map(|s| {
                project(c, s, scheme)
                    .unwrap()
                    .wall_seconds
                    .map(|v| v / 3600.)
            });
            println!(
                "| {scheme:?} | {c} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} |",
                a[0], a[1], a[2], b[0], b[1], b[2]
            );
        }
    }
}
