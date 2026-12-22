//! Gate 1. Measure the current verifier, then model a repacked four-child schedule.
use pq_field::Fp;
use slh_air::{SHA_ROUNDS, SLH_L0_ROWS, SLH_SLOTS, build_slh_trace, columns::*, schedule};
use slh_dsa::{D as LAYERS, LEN, LEN1, SlhVerifyTrace, adrs, wots};

const SAMPLES: usize = 1050; // whole disjoint batches for each of 5, 6 and 7
const POOL: usize = 510;
const SUFFIX: usize = 10 + slh_dsa::HP; // WOTS_PK and XMSS
const STRIDE: usize = POOL + SUFFIX;
const PREFIX: usize = 5 + slh_dsa::K * (1 + slh_dsa::A) + 4; // seed, H_msg, FORS
const FIRST: usize = PREFIX + 1; // digest decoder
const ROOT: usize = FIRST + LAYERS * STRIDE;
const TAIL: usize = SLH_SLOTS - ROOT - 2; // exclude root check and cyclic seed
const CAPACITY: usize = PREFIX + LAYERS * STRIDE;

fn chain_hashes(digits: &[u8; LEN]) -> usize {
    digits.iter().map(|&d| 15 - usize::from(d)).sum()
}

fn check_digits(message: [u8; 16], checksum: usize) -> [u8; LEN] {
    let digits = wots::digits(message);
    assert_eq!(
        digits[LEN1..]
            .iter()
            .fold(0, |c, &d| 16 * c + usize::from(d)),
        checksum
    );
    assert_eq!(
        chain_hashes(&digits),
        45 + 15 * (checksum / 16 + checksum / 256)
    );
    digits
}

#[test]
fn all_checksums() {
    for c in 0..=480usize {
        // Distribute c units of deficit across 32 nibbles.
        let nibble = |i| 15 - c.saturating_sub(15 * i).min(15) as u8;
        let msg = std::array::from_fn(|i| nibble(2 * i) << 4 | nibble(2 * i + 1));
        check_digits(msg, c);
    }
    println!("W(C) matched slh_dsa::wots::digits for 481/481 checksums");
}

#[derive(Default, Clone, Copy)]
struct Sample {
    hashes: [usize; LAYERS],
    bypass: [usize; LAYERS],
}

impl Sample {
    fn native(self) -> usize {
        PREFIX + LAYERS * SUFFIX + self.hashes.iter().sum::<usize>()
    }

    fn bypasses(self) -> usize {
        self.bypass.iter().sum()
    }

    fn padding(self) -> usize {
        CAPACITY - self.native() - self.bypasses() + TAIL
    }
}

fn measure(trace: &SlhVerifyTrace) -> Sample {
    let mut sample = Sample::default();
    let mut cursor = PREFIX;
    assert_eq!(trace.layers.len(), LAYERS);
    for (l, layer) in trace.layers.iter().enumerate() {
        let c = layer.digits[..LEN1]
            .iter()
            .map(|&d| 15 - usize::from(d))
            .sum();
        assert_eq!(check_digits(layer.message, c), layer.digits);
        // Count actual recorded blocks, independently of the checksum formula.
        let start = cursor;
        while trace.blocks[cursor][9] == adrs::WOTS_HASH {
            assert_eq!(trace.blocks[cursor][0] as usize, l);
            cursor += 1;
        }
        assert_eq!(trace.blocks[cursor][9], adrs::WOTS_PK);
        sample.hashes[l] = cursor - start;
        assert_eq!(sample.hashes[l], chain_hashes(&layer.digits));
        sample.bypass[l] = layer.digits.iter().filter(|&&d| d == 15).count();
        assert!(sample.hashes[l] + sample.bypass[l] <= POOL);
        cursor += SUFFIX;
    }
    assert_eq!(cursor, trace.blocks.len());
    assert_eq!(sample.native(), cursor);
    assert_eq!(
        SHA_ROUNDS * (cursor + sample.bypasses() + 3 + sample.padding()),
        SLH_L0_ROWS
    );
    sample
}

// Compare all native block inputs and all seven pools to the expanded witness.
// Inspect one row per slot for flags held constant by the AIR.
fn check_witness(trace: &SlhVerifyTrace, main: stark_core::Columns<Fp>, sample: Sample) {
    assert_eq!(main.len(), MAIN_COLS);
    assert!(main.iter().all(|col| col.len() == SLH_L0_ROWS));
    let mut blocks = trace.blocks.iter();
    let mut padding = 0;
    let mut hashes = [0; LAYERS];
    let mut bypass = [0; LAYERS];
    for s in 0..SLH_SLOTS {
        let i = s * SHA_ROUNDS;
        let p = schedule::row(i);
        assert_eq!(p[P_R0], Fp::ONE);
        let in_pool = (FIRST..ROOT).contains(&s) && (s - FIRST) % STRIDE < POOL;
        assert_eq!(p[P_IS_WOTS_POOL] == Fp::ONE, in_pool);
        if in_pool {
            let l = (s - FIRST) / STRIDE;
            assert_eq!(p[P_WOTS_LAYER].as_u64() as usize, l);
            if main[ACTIVE][i] == Fp::ZERO {
                padding += 1;
                continue;
            }
            if main[ZERO_STEP][i] == Fp::ONE {
                assert_eq!(main[STEP][i].as_u64(), 15);
                bypass[l] += 1;
                continue;
            }
            hashes[l] += 1;
        }
        let block = match s {
            5 | ROOT => &[0; 64],
            _ if s == SLH_SLOTS - 1 => &trace.blocks[0],
            _ if s > ROOT => {
                padding += 1;
                &[0; 64]
            }
            _ => blocks.next().unwrap(),
        };
        for (r, word) in block.as_chunks::<4>().0.iter().enumerate() {
            let w = (main[W_HI][i + r].as_u64() << 16) | main[W_LO][i + r].as_u64();
            assert_eq!(w, u64::from(u32::from_be_bytes(*word)));
        }
    }
    assert!(blocks.next().is_none());
    assert_eq!(hashes, sample.hashes);
    assert_eq!(bypass, sample.bypass);
    assert_eq!(padding, sample.padding());
}

fn sign_and_measure(i: usize) -> Sample {
    let seed = |tag: u8| {
        let mut bytes = [tag; 16];
        bytes[..4].copy_from_slice(&(i as u32).to_be_bytes());
        bytes
    };
    let (pk, sk) = slh_dsa::keygen_internal(seed(1), seed(2), seed(3));
    let msg = [seed(4), seed(5)].as_flattened().try_into().unwrap();
    let sig = slh_dsa::sign_pure(&sk, &msg, None);
    let trace = slh_dsa::trace_verify_pure(&pk, &msg, &sig).expect("signature must verify");
    let sample = measure(&trace);
    if i.is_multiple_of(150) {
        let main = build_slh_trace(&pk.to_bytes(), &msg, &sig).unwrap();
        check_witness(&trace, main, sample);
    }
    sample
}

fn samples() -> Vec<Sample> {
    let mut samples = vec![Sample::default(); SAMPLES];
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8);
    std::thread::scope(|scope| {
        for (j, chunk) in samples.chunks_mut(SAMPLES.div_ceil(workers)).enumerate() {
            scope.spawn(move || {
                for (offset, sample) in chunk.iter_mut().enumerate() {
                    *sample = sign_and_measure(j * SAMPLES.div_ceil(workers) + offset);
                }
            });
        }
    });
    samples
}

// Prefix and layer 0, then three consecutive pairs. A bypass occupies a
// complete pool slot. The relatching model also pays for seed recomputation
// in each continuation, decoder in piece 0 and root comparison in piece 3.
fn pieces(s: Sample, relatch: bool) -> [usize; 4] {
    let mut loads = [PREFIX, 0, 0, 0];
    for l in 0..LAYERS {
        loads[l.div_ceil(2)] += s.hashes[l] + s.bypass[l] + SUFFIX;
    }
    assert_eq!(loads.iter().sum::<usize>(), s.native() + s.bypasses());
    if relatch {
        for (x, extra) in loads.iter_mut().zip([1, 1, 1, 2]) {
            *x += extra;
        }
    }
    loads
}

// Fix the first rotation by global cyclic symmetry. Visit all 4^(n-1)
// assignments, minimizing the maximum load, never splitting a piece.
fn best_peak(loads: [usize; 4], remaining: &[[usize; 4]]) -> usize {
    let Some((&piece, rest)) = remaining.split_first() else {
        return *loads.iter().max().unwrap();
    };
    (0..4)
        .map(|r| best_peak(std::array::from_fn(|j| loads[j] + piece[(j + r) % 4]), rest))
        .min()
        .unwrap()
}

fn summary(label: &str, values: impl Iterator<Item = usize>) {
    let mut v: Vec<_> = values.collect();
    v.sort_unstable();
    let sum = v.iter().sum::<usize>();
    let q = |pct: usize| v[(v.len() * pct).div_ceil(100) - 1];
    println!(
        "{label} n={} sum={sum} mean={:.4} min={} p50={} p95={} p99={} max={}",
        v.len(),
        sum as f64 / v.len() as f64,
        v[0],
        q(50),
        q(95),
        q(99),
        q(100)
    );
}

fn packing(samples: &[Sample], size: usize) -> bool {
    assert!(samples.len().is_multiple_of(size));
    let mut all_fit = false;
    for relatch in [false, true] {
        let work: Vec<_> = samples.iter().map(|&s| pieces(s, relatch)).collect();
        let peaks: Vec<_> = work
            .chunks_exact(size)
            .map(|b| best_peak(b[0], &b[1..]))
            .collect();
        // When charging control per piece, return the two original control
        // slots to the budget. The cyclic seed is always reserved.
        let k = CAPACITY + if relatch { 2 } else { 0 };
        let count = |limit: usize| peaks.iter().filter(|&&peak| peak <= limit).count();
        let fits = count(k);
        let n = peaks.len();
        println!(
            "CRS-{size}/4 relatch={relatch} K={k} fits={fits}/{n} ({:.4}%) reclaim_tail={}/{n}",
            100.0 * fits as f64 / n as f64,
            count(k + TAIL)
        );
        summary("peak slots", peaks.into_iter());
        if relatch {
            all_fit = fits == n;
        }
    }
    all_fit
}

#[test]
fn occupancy_gate() {
    assert_eq!((SLH_SLOTS, SHA_ROUNDS, SLH_L0_ROWS), (4096, 64, 262144));
    assert_eq!((FIRST, ROOT, TAIL, CAPACITY), (192, 3895, 199, 3894));
    let samples = samples();
    println!(
        "verified={} expanded={} layers={} physical={} K={} tail={TAIL}",
        samples.len(),
        samples.len().div_ceil(150),
        samples.len() * LAYERS,
        SLH_SLOTS,
        CAPACITY
    );
    let first = samples[0];
    println!(
        "sample 0 hashes={:?} bypass={:?} native={} padding={}",
        first.hashes,
        first.bypass,
        first.native(),
        first.padding()
    );
    summary("native slots", samples.iter().map(|s| s.native()));
    summary(
        "native rows",
        samples.iter().map(|s| s.native() * SHA_ROUNDS),
    );
    summary("bypass slots", samples.iter().map(|s| s.bypasses()));
    summary(
        "control rows incl closure",
        samples.iter().map(|s| (3 + s.bypasses()) * SHA_ROUNDS),
    );
    summary(
        "padding rows",
        samples.iter().map(|s| s.padding() * SHA_ROUNDS),
    );
    let [seven, six, _] = [7, 6, 5].map(|size| packing(&samples, size));
    let verdict = if seven {
        "PASS_BUILD_CRS74"
    } else if six {
        "PASS_CRS64_ONLY"
    } else {
        "KILL_CRS"
    };
    println!("all sampled batches must fit with relatching and fixed tail: {verdict}");
}
