#![forbid(unsafe_code)]
use std::{fs, path::Path, time::Instant};
use whir_sumcheck::{commit, params::Params, sample, sample_point, verify};

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    fs::create_dir_all(&dir).unwrap();
    let sweep = std::env::args().any(|a| a == "--sweep");
    println!(
        "m,log_blowup,digest,target,interactive_bits,expected_bytes,max_bytes,measured_bytes,prove_ms,verify_ms"
    );
    for log_size in 15..=20 {
        let data = sample(log_size);
        let point = sample_point(log_size);
        for log_blowup in [2, 3] {
            for digest in [32, 40, 48] {
                for target in [128, 160] {
                    let p = Params {
                        log_size,
                        log_blowup,
                        digest,
                        target,
                    };
                    print!(
                        "{log_size},{log_blowup},{digest},{target},{:.4},{:.1},{}",
                        p.johnson_bits(),
                        p.expected_bytes(),
                        p.max_bytes()
                    );
                    if log_size > 15 && !sweep {
                        println!(",,,");
                        continue;
                    }
                    let mut prover = vec![];
                    let mut verifier = vec![];
                    let trials = if log_size == 15 { 3 } else { 1 };
                    let mut length = 0;
                    for trial in 0..trials {
                        let t = Instant::now();
                        let result = commit(p, &data).open(&point);
                        prover.push(t.elapsed());
                        let t = Instant::now();
                        assert!(verify(p, &result.statement, &result.bytes));
                        verifier.push(t.elapsed());
                        length = result.bytes.len();
                        assert!(length <= p.max_bytes());
                        if log_size == 15 && trial == 0 {
                            let name = format!("{log_blowup}-{digest}-{target}");
                            fs::write(dir.join(format!("{name}.public")), result.statement)
                                .unwrap();
                            fs::write(dir.join(format!("{name}.bin")), result.bytes).unwrap();
                        }
                    }
                    prover.sort();
                    verifier.sort();
                    println!(
                        ",{length},{:.3},{:.3}",
                        prover[trials / 2].as_secs_f64() * 1000.,
                        verifier[trials / 2].as_secs_f64() * 1000.
                    );
                }
            }
        }
    }
}
