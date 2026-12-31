//! Structural coverage checks for the EIP-8288 master wrapper.
use crate::Error;
use crate::master::{MAX_LEANSIG_DEPS_PER_WRAPPER, MAX_SIGS_PER_TX, MasterDependency};
use crate::statement::StatementModel;

pub enum Witnesses<'a> {
    /// Mode 0. One witness per dependency in canonical order.
    Direct(&'a [&'a [u8]]),
    /// Mode 1. One recursive proof of the complete statement.
    Recursive(&'a [u8]),
}

/// Check shape and exact coverage. Transaction dependency lists come from
/// master frames after signature hash resolution. The caller verifies witnesses.
pub fn check_master_wrapper_shape(
    transactions: &[&[MasterDependency]],
    declared: &[MasterDependency],
    witnesses: Witnesses<'_>,
) -> Result<(), Error> {
    if declared.len() > MAX_LEANSIG_DEPS_PER_WRAPPER
        || transactions.iter().any(|deps| deps.len() > MAX_SIGS_PER_TX)
    {
        return Err(Error::Count);
    }
    if transactions
        .iter()
        .any(|deps| deps.windows(2).any(|pair| pair[0] >= pair[1]))
    {
        return Err(Error::NonCanonical);
    }
    StatementModel::resolve(&[], transactions, &[]).check_expected(declared)?;
    match witnesses {
        Witnesses::Direct(proofs) if proofs.len() != declared.len() => Err(Error::Coverage),
        Witnesses::Recursive([]) => Err(Error::ProofPresence),
        _ => Ok(()),
    }
}
