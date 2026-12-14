use super::*;
use air::{AirConfig, Fixed};

pub(crate) const LAYER: u8 = 255;

pub(crate) struct Preprocessed {
    pub columns: algebra::Columns<Fp>,
    pub tree: merkle::Tree,
}
fn encode_fixed(row: Fixed<Fp>) -> Vec<u8> {
    row.into_iter().flat_map(Fp::to_be_bytes).collect()
}
impl Preprocessed {
    pub fn new(cfg: &AirConfig, slots: usize, b: usize) -> Self {
        assert!(matches!(slots, 1 | 2 | 4));
        let columns = fft::lde(&cfg.program, b, W.pow(slots as u64));
        let tree = merkle::Tree::new(LAYER, SLOT * b, |i| encode_fixed(row(&columns, i)));
        Self { columns, tree }
    }
    pub fn open(&self, queries: &[usize], out: &mut Vec<u8>) {
        let ids = indices(queries, self.columns[0].len());
        self.tree
            .open(&ids, |i| encode_fixed(row(&self.columns, i)), out);
    }
}
pub(crate) fn indices(queries: &[usize], size: usize) -> Vec<usize> {
    let mut ids: Vec<_> = queries.iter().map(|t| t % size).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Rebuild a commitment from the AIR for offline generation.
pub fn compute_preprocessed_root(n_slots: usize, blowup: usize) -> Digest {
    Preprocessed::new(&AirConfig::default(), n_slots, blowup)
        .tree
        .root()
}

/// Cached verifier keys for both supported profiles. No trace allocation.
pub fn preprocessed_root(n_slots: usize, blowup: usize) -> Digest {
    assert!(matches!(n_slots, 1 | 2 | 4));
    let i = n_slots.ilog2() as usize;
    match blowup {
        8 => roots::FAST[i],
        16 => roots::V1[i],
        _ => compute_preprocessed_root(n_slots, blowup),
    }
}
#[test]
fn projected_queries_merge() {
    assert_eq!(indices(&[1, 4, 8, 9, 17], 8), [0, 1, 4]);
}
