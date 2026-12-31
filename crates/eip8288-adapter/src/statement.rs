//! Set semantics and structural-bound checks for the PR #12323 model.
use alloc::collections::BTreeSet;

use crate::Error;
use crate::master::MasterDependency;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatementModel(BTreeSet<MasterDependency>);

impl StatementModel {
    /// Children are assumed verified by the caller. Discards identify exact
    /// entries in the union. An absent discard has no effect.
    pub fn resolve(
        direct: &[MasterDependency],
        children: &[&[MasterDependency]],
        discards: &[MasterDependency],
    ) -> Self {
        let mut union: BTreeSet<_> = direct.iter().copied().collect();
        union.extend(children.iter().flat_map(|child| child.iter().copied()));
        for discard in discards {
            union.remove(discard);
        }
        Self(union)
    }

    pub fn dependencies(&self) -> impl ExactSizeIterator<Item = &MasterDependency> {
        self.0.iter()
    }

    /// Required public coverage must be canonical and exact.
    pub fn check_expected(&self, expected: &[MasterDependency]) -> Result<(), Error> {
        if expected.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::NonCanonical);
        }
        if !self.0.iter().eq(expected) {
            return Err(Error::Coverage);
        }
        Ok(())
    }
}

/// Three costs in consistent caller-chosen units across all samples. The
/// absorption cost excludes external handling of dependency lists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CircuitCosts {
    pub proof_bytes: u64,
    pub verify_cost: u64,
    pub absorb_cost: u64,
}

/// Compare observations to supplied limits. Passing samples cannot establish
/// a structural constant bound for every dependency count.
pub fn within_circuit_bounds(bounds: CircuitCosts, samples: &[CircuitCosts]) -> bool {
    !samples.is_empty()
        && samples.iter().all(|sample| {
            sample.proof_bytes <= bounds.proof_bytes
                && sample.verify_cost <= bounds.verify_cost
                && sample.absorb_cost <= bounds.absorb_cost
        })
}
