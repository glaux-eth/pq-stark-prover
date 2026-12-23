//! Conditional end-to-end budgets. No assumed signature AIR or L2 adapter
//! is used to prove an actual node. See the report for the cost assumptions.
use crate::{Merge4Air, Profile};
use pq_field::Fp4;
use quorum_air::fp4::wrap::QuorumWrapAir;
use stark_core::{
    Air, ood_len_ext,
    security::{JohnsonLayer, soundness_bits_johnson},
};

pub const CAPACITIES: [u32; 6] = [128, 256, 512, 1024, 4096, 16384];
pub const WORKERS: [u64; 3] = [1, 8, 64];
#[derive(Clone, Copy, Debug)]
pub enum Scheme {
    Slh,
    Lean,
    MlDsa,
    Falcon,
}
pub const SCHEMES: [Scheme; 4] = [Scheme::Slh, Scheme::Lean, Scheme::MlDsa, Scheme::Falcon];

#[derive(Clone, Copy, Debug)]
pub enum StageA {
    Compact,
    Research,
}

type Merge = Merge4Air<Fp4>;
type Wrap = QuorumWrapAir<4>;

#[derive(Debug)]
pub struct Projection {
    pub capacity: u32,
    pub roster_depth: u32,
    pub depth: u32,
    pub internal_nodes: u64,
    /// L0, each fan-in level in ascending order, then one L2 wrapper.
    pub layers: Vec<(JohnsonLayer, u64)>,
    pub lookup_numerator: u128,
    pub bits: f64,
    pub wire_bytes: u64,
    pub calldata_bytes: u64,
    pub verifier_gas: u64,
    pub transaction_gas: u64,
    pub gas_per_signature: u64,
    pub merge_bytes: u64,
    pub peak_worker_bytes: u64,
    pub wall_seconds: [f64; 3],
}

#[derive(Clone, Copy)]
struct Leaf {
    rows: u64,
    main: u64,
    aux: u64,
    constraints: u64,
    ood: u64,
    adapter_rows: u64,
}
impl Scheme {
    fn leaf(self) -> Leaf {
        match self {
            Self::Slh => Leaf {
                rows: 262144,
                main: 216,
                aux: 12,
                constraints: 282,
                ood: 400,
                adapter_rows: 131072,
            },
            Self::Lean => Leaf {
                rows: 32768,
                main: 3618,
                aux: 9,
                constraints: 5729,
                ood: 5362,
                adapter_rows: 524288,
            },
            // A shared wide-row scenario until a Falcon trace is available.
            Self::MlDsa | Self::Falcon => Leaf {
                rows: 16384,
                main: 3690,
                aux: 64,
                constraints: 6564,
                ood: 6564,
                adapter_rows: 524288,
            },
        }
    }
}

fn merge_layer(profile: Profile, base: bool) -> JohnsonLayer {
    let p = profile.params(base);
    JohnsonLayer {
        rows: if base {
            128
        } else {
            4 * profile.period() as u64
        },
        blowup: p.blowup as u64,
        queries: p.queries as u32,
        grinding: p.grinding.into(),
        max_degree: Merge::MAX_DEGREE as u64,
        constraints: Merge::NUM_CONSTRAINTS as u64,
        ood_openings: ood_len_ext::<Merge, Fp4>() as u64,
        final_len: p.final_len as u64,
        fri_arity: p.arity as u64,
    }
}

impl StageA {
    fn merge(self) -> JohnsonLayer {
        merge_layer(
            match self {
                Self::Compact => Profile::Compact,
                Self::Research => Profile::Research,
            },
            false,
        )
    }
    fn wrap(self) -> JohnsonLayer {
        let (blowup, queries, grinding) = match self {
            Self::Compact => (512, 24, 29),
            Self::Research => (2048, 26, 32),
        };
        JohnsonLayer {
            rows: 65536,
            blowup,
            queries,
            grinding,
            max_degree: Wrap::MAX_DEGREE as u64,
            constraints: Wrap::NUM_CONSTRAINTS as u64,
            ood_openings: ood_len_ext::<Wrap, Fp4>() as u64,
            final_len: 128,
            fri_arity: 8,
        }
    }
}

/// Fixed-size execute envelope for a proposed transparent K384 multiproof.
/// Each tree has at most min(q, 2^h) occupied vertices at depth h from root.
fn envelope(root: JohnsonLayer, wrap: JohnsonLayer, draws: Option<&[u64]>) -> u64 {
    let statement = 561 + 4 + 96 + 4 + 8 + 1 + 48;
    let header = |layer: JohnsonLayer, roots: u64| {
        48 * roots + 32 * (layer.ood_openings + layer.final_len) + 8
    };
    let mut bytes = statement + header(root, 7) + header(wrap, 5);
    let q = u64::from(wrap.queries);
    let d = (wrap.rows * wrap.blowup).ilog2();
    for (tree, (depth, width)) in [
        (d, Wrap::MAIN_COLS as u64),
        (d, 4 * (wrap.max_degree - 1)),
        (d - 3, 32),
        (d - 6, 32),
        (d - 9, 32),
    ]
    .into_iter()
    .enumerate()
    {
        let occupied = |h: u32| match draws {
            None => q.min(1 << h),
            Some(ids) => ids
                .iter()
                .map(|&i| {
                    let j = if tree < 2 {
                        (i % wrap.blowup) * wrap.rows + i / wrap.blowup
                    } else {
                        i % (1 << depth)
                    };
                    j >> (depth - h)
                })
                .collect::<std::collections::BTreeSet<_>>()
                .len() as u64,
        };
        let siblings: u64 = (0..depth).map(|h| 2 * occupied(h) - occupied(h + 1)).sum();
        bytes += 8 * width * occupied(depth) + 48 * siblings;
    }
    bytes
}

/// Exact length of the proposed unpadded multiproof for distinct natural draws.
pub fn wire_size(stage: StageA, draws: &[u64]) -> Option<u64> {
    let wrap = stage.wrap();
    if draws.len() != wrap.queries as usize
        || draws
            .iter()
            .enumerate()
            .any(|(i, &x)| x >= wrap.rows * wrap.blowup || draws[..i].contains(&x))
    {
        return None;
    }
    Some(envelope(stage.merge(), wrap, Some(draws)))
}

/// Budget for the actual transparent Fp4 merge-only graph, including the
/// 128-row base and every recursive parent, without L0 or L2 assumptions.
pub fn merge_bits(profile: Profile, depth: u32) -> Option<f64> {
    if !(1..=7).contains(&depth) {
        return None;
    }
    let mut layers = Vec::new();
    let mut lookup = 0;
    for height in 1..=depth {
        let l = merge_layer(profile, height == 1);
        let count = 4u64.pow(depth - height);
        lookup += u128::from(count * 64 * l.rows);
        layers.push((l, count));
    }
    Some(soundness_bits_johnson(&layers, lookup))
}

type L2 = crate::MergeWrapAir<'static>;

/// Transparent tree plus one actual wrap, excluding signature authentication.
pub fn l2_bits(profile: Profile, depth: u32) -> Option<f64> {
    if !(1..=7).contains(&depth) {
        return None;
    }
    let p = profile.outer();
    let outer = JohnsonLayer {
        rows: profile.period() as u64,
        blowup: p.blowup as u64,
        queries: p.queries as u32,
        grinding: p.grinding.into(),
        max_degree: L2::MAX_DEGREE as u64,
        constraints: L2::NUM_CONSTRAINTS as u64,
        ood_openings: ood_len_ext::<L2, Fp4>() as u64,
        final_len: p.final_len as u64,
        fri_arity: p.arity as u64,
    };
    let mut layers = vec![(outer, 1)];
    for height in 1..=depth {
        layers.push((merge_layer(profile, height == 1), 4u64.pow(depth - height)));
    }
    let lookup = layers
        .iter()
        .map(|(l, n)| u128::from(64 * l.rows * n))
        .sum();
    Some(soundness_bits_johnson(&layers, lookup))
}

/// Seven sorted multiproofs including the statement and fixed root.
/// At most min(q, 2^h) prefixes are occupied at distance h from the root.
pub fn l2_wire_bound(profile: Profile) -> u64 {
    wrap_bound(profile, 48)
}

pub fn l2_k320_wire_bound(profile: Profile) -> u64 {
    wrap_bound(profile, 40)
}

fn wrap_bound(profile: Profile, digest: usize) -> u64 {
    let p = profile.outer();
    let d = (profile.period() * p.blowup).ilog2();
    let mut bytes =
        crate::STATEMENT_BYTES + 7 * digest + 32 * (ood_len_ext::<L2, Fp4>() + p.final_len) + 8;
    for (depth, width) in [
        (d, L2::MAIN_COLS),
        (d, L2::PREP_COLS),
        (d, 4 * L2::AUX_COLS),
        (d, 4 * (L2::MAX_DEGREE - 1)),
        (d - 3, 32),
        (d - 6, 32),
        (d - 9, 32),
    ] {
        let occupied = |h: u32| p.queries.min(1 << h);
        let siblings: usize = (0..depth).map(|h| 2 * occupied(h) - occupied(h + 1)).sum();
        bytes += 8 * width * p.queries + digest * siblings;
    }
    bytes as u64
}

/// Planning allowance for streamed cosets. Two working matrices, resident
/// commitment trees and space for FRI data, trees and folding scratch.
fn memory(l: JohnsonLayer, main: u64, aux: u64, trees: u64) -> u64 {
    l.rows * (16 * (main + 4 * aux + 4 * (l.max_degree - 1)) + l.blowup * (96 * trees + 64))
}

/// Forecast for a full binary roster. Values above C16384 are sensitivity
/// checks only. The proof builder caps key generation at seven merge levels.
pub fn project(capacity: u32, stage: StageA, scheme: Scheme) -> Option<Projection> {
    if !capacity.is_power_of_two() || !(128..=1 << 20).contains(&capacity) {
        return None;
    }
    let roster_depth = capacity.ilog2();
    let depth = roster_depth.div_ceil(2);
    let c = u64::from(capacity);
    let shape = scheme.leaf();
    let merge = stage.merge();
    let leaf = JohnsonLayer {
        rows: shape.rows,
        constraints: shape.constraints,
        ood_openings: shape.ood,
        final_len: 128,
        ..merge
    };
    // Reserve room for membership and signature proof verification in the
    // first merge. The live base only folds externally authenticated records.
    let adapter = JohnsonLayer {
        rows: shape.adapter_rows,
        constraints: 1024,
        final_len: shape.adapter_rows / 4096,
        ..merge
    };
    let wrap = stage.wrap();
    let mut layers = vec![(leaf, c)];
    let mut internal_nodes = 0;
    let mut lookup_numerator = u128::from(c) * u128::from(leaf.rows * leaf.constraints);
    let mut wall_seconds = [0.; 3];
    // Reference timings come from the C128 table in docs/evidence-v3.md.
    let leaf_s = 114.97 * (shape.rows * (shape.main + 4 * shape.aux)) as f64 / (262144. * 264.);
    // Single-parent measurements, rounded up to 10 ms. See the run table.
    let merge_s = match stage {
        StageA::Compact => 105.39,
        StageA::Research => 102.45,
    };
    let wrap_s = 33.14 * (wrap.rows * wrap.blowup) as f64 / (32768. * 512.);
    for height in 1..=depth {
        let nodes = 4u64.pow(depth - height);
        let l = if height == 1 { adapter } else { merge };
        layers.push((l, nodes));
        internal_nodes += nodes;
        // Eight address/value terms, including degree and pole allowances.
        lookup_numerator += u128::from(nodes) * u128::from(64 * l.rows);
        for (t, w) in wall_seconds.iter_mut().zip(WORKERS) {
            *t += nodes.div_ceil(w) as f64 * merge_s * l.rows as f64 / merge.rows as f64;
        }
    }
    for (t, w) in wall_seconds.iter_mut().zip(WORKERS) {
        *t += c.div_ceil(w) as f64 * leaf_s + wrap_s;
    }
    layers.push((wrap, 1));
    let bits = soundness_bits_johnson(&layers, lookup_numerator);
    let wire_bytes = envelope(merge, wrap, None);
    let calldata_bytes = 388 + 32 * wire_bytes.div_ceil(32);
    // Scale the cubic fixture by query and limb ratios. The controller
    // overhead is 3,224,648 minus the fixture verifier cost.
    let verifier_gas = (3_110_749 * u64::from(wrap.queries) * 4).div_ceil(17 * 3);
    let transaction =
        21_000 + (verifier_gas + 113_899 + 16 * calldata_bytes).max(40 * calldata_bytes);
    let recursive_memory = |l| memory(l, Merge::MAIN_COLS as u64, Merge::AUX_COLS as u64, 4);
    let merge_bytes = recursive_memory(merge);
    let peak_worker_bytes = merge_bytes
        .max(recursive_memory(adapter))
        .max(memory(leaf, shape.main, shape.aux, 4))
        .max(memory(wrap, Wrap::MAIN_COLS as u64, 0, 2));
    Some(Projection {
        capacity,
        roster_depth,
        depth,
        internal_nodes,
        layers,
        lookup_numerator,
        bits,
        wire_bytes,
        calldata_bytes,
        verifier_gas,
        transaction_gas: transaction,
        gas_per_signature: transaction.div_ceil(c),
        merge_bytes,
        peak_worker_bytes,
        wall_seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_bound_is_attainable() {
        for (stage, size) in [(StageA::Compact, 159906), (StageA::Research, 183122)] {
            let l = stage.wrap();
            let q = l.queries as usize;
            // Repeated five-bit patterns are distinct in every five-bit
            // window. The odd-parity half covers every four-bit prefix.
            let ids: Vec<_> = (0u64..32)
                .filter(|x| x.count_ones() % 2 == 1)
                .chain((0u64..32).filter(|x| x.count_ones() % 2 == 0))
                .take(q)
                .map(|x| x * 0x02108421 % (l.rows * l.blowup))
                .collect();
            assert_eq!(wire_size(stage, &ids), Some(size));
            assert_eq!(project(128, stage, Scheme::Slh).unwrap().wire_bytes, size);
            assert!(wire_size(stage, &vec![0; q]).is_none());
            assert!(wire_size(stage, &(0..q as u64).collect::<Vec<_>>()).unwrap() < size);
        }
    }

    #[test]
    fn transparent_tree_budget() {
        for d in 1..=7 {
            assert!(merge_bits(Profile::Compact, d).unwrap() >= 128.);
            assert!(merge_bits(Profile::Research, d).unwrap() >= 160.);
            assert!(merge_bits(Profile::Smoke, d).unwrap() < 128.);
            assert!(l2_bits(Profile::Smoke, d).unwrap() < 128.);
            assert!(l2_bits(Profile::Compact, d).unwrap() >= 128.);
            assert!(l2_bits(Profile::Research, d).unwrap() >= 160.);
        }
    }
    #[test]
    fn exact_multiplicities_and_budget() {
        for stage in [StageA::Compact, StageA::Research] {
            for scheme in SCHEMES {
                let first = project(128, stage, scheme).unwrap();
                let mut last = f64::INFINITY;
                for (c, total) in CAPACITIES.into_iter().zip([85, 85, 341, 341, 1365, 5461]) {
                    let p = project(c, stage, scheme).unwrap();
                    assert_eq!(p.layers.len(), p.depth as usize + 2);
                    assert_eq!(p.layers[0].1, u64::from(c));
                    assert_eq!(p.layers.last().unwrap().1, 1);
                    assert_eq!(p.internal_nodes, total);
                    assert_eq!(p.wire_bytes, first.wire_bytes);
                    assert_eq!(p.verifier_gas, first.verifier_gas);
                    assert_eq!(p.peak_worker_bytes, first.peak_worker_bytes);
                    assert_eq!(
                        p.bits,
                        soundness_bits_johnson(&p.layers, p.lookup_numerator)
                    );
                    assert!(p.bits < last);
                    assert!(
                        p.bits
                            >= match stage {
                                StageA::Compact => 128.,
                                StageA::Research => 160.,
                            }
                    );
                    last = p.bits;
                    assert!(p.wall_seconds.windows(2).all(|a| a[0] >= a[1]));
                }
            }
        }
        assert!(project(0, StageA::Compact, Scheme::Slh).is_none());
    }
}
