//! Verification benchmark. Ten warmups, then eleven batches of 100 calls.
//! `cargo run --release --offline -p lean-xmss-poseidon --example bench`
#![forbid(unsafe_code)]

use lean_xmss_poseidon::{
    Eip8310KoalaBear, GoldilocksPoseidon2W12, Profile, PublicKey, Signature, keygen_window,
    param_id, verify, verify_counted,
};
use std::{hint::black_box, time::Instant};

const MESSAGE: [u8; 32] = [0x42; 32];

/// Median, minimum and maximum microseconds per call.
fn measure(mut call: impl FnMut() -> bool) -> [f64; 3] {
    for _ in 0..10 {
        assert!(call());
    }
    let mut samples = [0.0; 11];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..100 {
            assert!(call());
        }
        *sample = start.elapsed().as_secs_f64() * 1e6 / 100.0;
    }
    samples.sort_by(f64::total_cmp);
    [samples[5], samples[0], samples[10]]
}

fn run<P: Profile>(height: u32, first: u32, log_active: u32) {
    let start = Instant::now();
    let (pk, mut key) = keygen_window::<P>(&[0x11; 32], height, first, log_active).unwrap();
    let keygen = start.elapsed();
    let start = Instant::now();
    let signature = key.sign(first + 5, &MESSAGE).unwrap();
    let sign = start.elapsed();
    let counts = verify_counted(&pk, &MESSAGE, &signature).unwrap();
    let [median, min, max] = measure(|| {
        let (pk, signature) = (black_box(&pk), black_box(&signature));
        verify(pk, black_box(&MESSAGE), signature).is_ok()
    });

    let window = if log_active == height {
        "full tree".to_string()
    } else {
        format!("2^{log_active} active epochs, pseudorandom siblings above")
    };
    println!(
        "{} H={height} param_id={:#010x} ({window})",
        P::NAME,
        param_id::<P>(height)
    );
    println!("  verify median {median:.3} us, range {min:.3}..{max:.3} us");
    println!("  {} Poseidon2 permutations {counts:?}", counts.total());
    println!(
        "  pk {} B, signature {} B",
        PublicKey::<P>::LEN,
        Signature::<P>::encoded_len(height)
    );
    println!("  single runs: keygen {keygen:?}, sign {sign:?}");
}

fn main() {
    println!("leanXMSS verification [UNAUDITED RESEARCH BENCHMARK / STATEFUL]");
    println!("The KoalaBear profile uses local reference constants, not upstream ones.");
    run::<Eip8310KoalaBear>(32, 0xa5a5_a5a0, 4);
    run::<Eip8310KoalaBear>(10, 0, 10);
    run::<GoldilocksPoseidon2W12>(32, 0xa5a5_a5a0, 4);
    run::<GoldilocksPoseidon2W12>(10, 0, 10);
}
