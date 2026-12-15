use stark_core::sig::*;
use std::time::Instant;

pub fn run() {
    let n = std::env::args().nth(2).unwrap_or_else(|| "1".into());
    match n.as_str() {
        "1" => bench::<1>(),
        "4" => bench::<4>(),
        _ => panic!("expected 1 or 4"),
    }
}
fn bench<const N: usize>() {
    use stark_core::Air;
    use stark_core::security::{ChallengeField, SoundnessReport};
    println!(
        "{:?}",
        SoundnessReport::calculate(
            SIG_PARAMS,
            N * air::SLOT,
            8,
            ChallengeField::Cubic,
            SigAir::<N>::NUM_CONSTRAINTS.max(stark_core::ood_len::<SigAir<N>>()),
            SigAir::<N>::NUM_CONSTRAINTS,
        )
    );
    let kp = pq_sig::keygen_from_seed([66; 32]);
    let public = core::array::from_fn::<_, N, _>(|i| (kp.public_key, [0xaa + i as u8; 32]));
    let signatures = public.map(|(_, msg)| kp.sign(&msg));
    let now = Instant::now();
    let cache = preprocess::<N>().unwrap();
    println!(
        "N={N} setup={:?} workers={:?}",
        now.elapsed(),
        std::thread::available_parallelism()
    );
    let now = Instant::now();
    let proof = prove_sig(&cache, &public, &signatures).unwrap();
    let prove = now.elapsed();
    let now = Instant::now();
    verify_sig(&cache.key(), &public, &proof).unwrap();
    let verify = now.elapsed();
    println!(
        "N={N} prove={prove:?} verify={verify:?} bytes={} nonce={} within_12s={}",
        proof.to_bytes().len(),
        proof.nonce,
        prove.as_secs_f64() <= 12.
    );

    #[cfg(all(
        unix,
        target_pointer_width = "64",
        any(target_os = "macos", target_os = "linux")
    ))]
    println!("peak_rss_bytes={}", peak_rss());
}

// Darwin and Linux LP64 both place ru_maxrss after two 16-byte timevals.
// Keep spare space after the requested prefix for the other rusage fields.
#[cfg(all(
    unix,
    target_pointer_width = "64",
    any(target_os = "macos", target_os = "linux")
))]
pub fn peak_rss() -> u64 {
    unsafe extern "C" {
        fn getrusage(who: i32, usage: *mut core::ffi::c_void) -> i32;
    }
    let mut usage = [0u64; 32];
    // SAFETY: RUSAGE_SELF is zero. The aligned output holds the entire
    // LP64 rusage structure (144 bytes), and the call retains no pointer.
    assert_eq!(unsafe { getrusage(0, usage.as_mut_ptr().cast()) }, 0);
    usage[4] * if cfg!(target_os = "linux") { 1024 } else { 1 }
}
