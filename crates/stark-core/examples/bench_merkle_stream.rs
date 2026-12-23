//! Run in release mode. All byte counts are digest payloads.
#![forbid(unsafe_code)]

use pq_field::Fp;
use pq_hash::{GenericMerkleTree, K384, Poseidon2W12, poseidon2_w12 as p2};
use stark_core::{Hash, merkle_stream::StreamingMerkleTree};
use std::{array::from_fn, hint::black_box, time::Instant};

const QUERIES: usize = 26;

fn timed<T>(run: impl FnOnce() -> T) -> (T, f64) {
    let start = Instant::now();
    let value = black_box(run());
    (value, start.elapsed().as_secs_f64())
}

fn row(i: usize) -> [Fp; 4] {
    let x = Fp::from(i as u32);
    [x, x * x, x + Fp::ONE, -x]
}

fn bench<H: Hash>(name: &str, depth: u32, k: u32) {
    let n = 1usize << depth;
    let ids: [usize; QUERIES] = from_fn(|j| (j * 17 % QUERIES) * n / QUERIES);
    let (full, full_commit) = timed(|| {
        let hashes = (0..n).map(|i| H::hash_leaf(&row(i))).collect();
        GenericMerkleTree::<H>::from_hashes(hashes).unwrap()
    });
    let (expected, full_open) = timed(|| ids.map(|i| full.open(i).unwrap()));
    let root = full.root();
    drop(full);
    let (tree, commit) = timed(|| StreamingMerkleTree::<H>::commit(n, k, row).unwrap());
    assert_eq!(tree.root(), root);
    let mut regenerated = 0;
    let (paths, open) = timed(|| {
        tree.open_many(&ids, |i| {
            regenerated += 1;
            row(i)
        })
        .unwrap()
    });
    assert_eq!(regenerated, QUERIES.min(n >> k) << k);
    assert_eq!(paths.len(), expected.len());
    for (got, want) in paths.iter().zip(expected) {
        assert_eq!(got.siblings, want.siblings);
    }
    let full = tree.full_tree_bytes();
    let kept = tree.retained_bytes();
    println!(
        "{name} d={depth} k={k} full={full} retained={kept} scratch={} saved={:.6}% chunks={} full_commit={full_commit:.9}s stream_commit={commit:.9}s full_open={full_open:.9}s stream_open={open:.9}s",
        tree.scratch_bytes(),
        100.0 * (1.0 - kept as f64 / full as f64),
        regenerated >> k
    );
}

// Four independent Goldilocks elements per word. Benchmark only, with the
// scalar permutation as the reference for every lane. No SIMD requirement.
type Packed = [Fp; 4];
type State = [Packed; 12];

fn sbox(word: &mut Packed, constant: u64) {
    let c = Fp::from_canonical_checked(constant).unwrap();
    *word = word.map(|x| {
        let x = x + c;
        let x2 = x.square();
        x2.square() * (x2 * x)
    });
}

fn external(state: &mut State) {
    let mut wide = state.map(|word| word.map(|x| u128::from(x.as_u64())));
    for block in wide.as_chunks_mut::<4>().0 {
        let input = *block;
        let sum: [u128; 4] = from_fn(|j| input.iter().map(|x| x[j]).sum());
        for (i, word) in block.iter_mut().enumerate() {
            *word = from_fn(|j| sum[j] + input[i][j] + 2 * input[(i + 1) % 4][j]);
        }
    }
    for (i, word) in state.iter_mut().enumerate() {
        let col = i % 4;
        *word = from_fn(|j| {
            Fp::from_u128_reduced(wide[i][j] + wide[col][j] + wide[col + 4][j] + wide[col + 8][j])
        });
    }
}

fn full_rounds(state: &mut State, rounds: &[[u64; 12]]) {
    for round in rounds {
        for (word, &c) in state.iter_mut().zip(round) {
            sbox(word, c);
        }
        external(state);
    }
}

fn packed_permute(state: &mut State) {
    external(state);
    full_rounds(state, &p2::EXTERNAL_INITIAL);
    for c in p2::INTERNAL {
        sbox(&mut state[0], c);
        let sum: [u128; 4] = from_fn(|j| state.iter().map(|x| u128::from(x[j].as_u64())).sum());
        for (word, d) in state.iter_mut().zip(p2::DIAG) {
            *word = from_fn(|j| {
                Fp::from_u128_reduced(sum[j] + u128::from(word[j].as_u64()) * u128::from(d))
            });
        }
    }
    full_rounds(state, &p2::EXTERNAL_FINAL);
}

fn field_bench() {
    const N: usize = 1 << 20;
    let mut scalar: Vec<_> = (0..N).map(|i| -Fp::from(i as u32)).collect();
    let mut packed = scalar.clone();
    let factor = -Fp::from(17u32);
    let (_, single) = timed(|| {
        for x in &mut scalar {
            *x = *x * factor + Fp::ONE;
        }
    });
    let (_, four) = timed(|| {
        for word in packed.as_chunks_mut::<4>().0 {
            *word = word.map(|x| x * factor + Fp::ONE);
        }
    });
    assert_eq!(packed, scalar);
    println!(
        "Goldilocks mul-add elements={N} scalar={single:.9}s packed4={four:.9}s scalar/packed={:.3}",
        single / four
    );
}

fn packed_bench() {
    const N: usize = 1 << 14;
    let mut scalar: Vec<[Fp; 12]> = (0..N)
        .map(|i| from_fn(|j| Fp::from((12 * i + j) as u32)))
        .collect();
    let mut packed: Vec<State> = scalar
        .as_chunks::<4>()
        .0
        .iter()
        .map(|group| from_fn(|i| from_fn(|j| group[j][i])))
        .collect();
    let (_, single) = timed(|| scalar.iter_mut().for_each(p2::permute));
    let (_, four) = timed(|| packed.iter_mut().for_each(packed_permute));
    for (group, state) in scalar.as_chunks::<4>().0.iter().zip(&packed) {
        for (j, want) in group.iter().enumerate() {
            assert_eq!(from_fn(|i| state[i][j]), *want);
        }
    }
    println!(
        "Goldilocks Poseidon2-W12 permutations={N} scalar={single:.9}s packed4={four:.9}s scalar/packed={:.3}",
        single / four
    );
}

fn main() {
    println!("Batched paths q={QUERIES}, four field elements per row");
    for (depth, k) in [(16, 10), (20, 10), (20, 14)] {
        bench::<K384>("K384", depth, k);
        bench::<Poseidon2W12>("Poseidon2-W12", depth, k);
    }
    let bytes = size_of::<<K384 as Hash>::Digest>();
    for depth in 24..=27 {
        let n = 1usize << depth;
        let k = 14;
        println!(
            "K384 projection d={depth} k={k} full={} retained={} scratch={} max_replayed={}",
            (2 * n - 1) * bytes,
            (2 * (n >> k) - 1) * bytes,
            bytes << k,
            QUERIES << k
        );
    }
    field_bench();
    packed_bench();
}
