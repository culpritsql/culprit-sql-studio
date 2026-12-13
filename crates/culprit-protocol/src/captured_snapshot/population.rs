//! An original row belongs to one declared source. A bounded native scope and an incomplete replay
//! are independent facts. A complete replay must account for every selected row even in a partial scope.

use std::collections::{BTreeMap, BTreeSet};

use crate::{CollectionBudget, capture::MAX_SNAPSHOT_SOURCES};
use culprit_model::{
    Result, SourceOutcome, StateSourceCoverage, coverage::read_outcome, error_detail::DeliveryProblem, locate_error,
};

/// Native declarations set the maximum readable population, even if a warehouse
/// gap leaves a source with no rows. Indices always follow declaration order.
pub struct SourcePopulation<'a> {
    by_name: BTreeMap<&'a str, usize>,
    counts: Vec<(&'a StateSourceCoverage, usize)>,
}

impl<'a> SourcePopulation<'a> {
    pub fn new(sources: &'a [StateSourceCoverage]) -> Result<Self> {
        if sources.is_empty() || sources.len() > MAX_SNAPSHOT_SOURCES {
            return Err(locate_error!(invalid()));
        }
        let mut budget = CollectionBudget::upper_limits().max_snapshot_rows;
        let mut by_name = BTreeMap::new();
        let mut counts = Vec::with_capacity(sources.len());
        for source in sources {
            budget = budget.checked_sub(source.records).ok_or_else(|| locate_error!(invalid()))?;
            if !source.is_valid() || by_name.insert(source.source.as_str(), counts.len()).is_some() {
                return Err(locate_error!(invalid()));
            }
            counts.push((source, 0));
        }
        Ok(Self { by_name, counts })
    }

    /// Attribute one observation to its declared source. Empty, refused and
    /// inapplicable reads have no positions to claim.
    pub fn claim(&mut self, name: &str) -> Result<usize> {
        let index = *self.by_name.get(name).ok_or_else(|| locate_error!(invalid()))?;
        let (source, count) = &mut self.counts[index];
        if *count >= source.records as usize {
            return Err(locate_error!(invalid()));
        }
        *count += 1;
        Ok(index)
    }

    pub(crate) fn accounts_for_all_rows(&self) -> bool {
        self.counts.iter().all(|(source, count)| *count == source.records as usize)
    }

    pub fn into_source_counts(self) -> Vec<(&'a StateSourceCoverage, usize)> {
        self.counts
    }

    fn verify_claims(mut self, claims: &[SourceOutcome], complete: bool) -> Result<()> {
        for claim in claims {
            let index = self.by_name.remove(claim.source.as_str()).ok_or_else(|| locate_error!(invalid()))?;
            let (native, count) = self.counts[index];
            if read_outcome(native, count, complete)?.state != claim.state {
                return Err(locate_error!(invalid()));
            }
        }
        if !self.by_name.is_empty() {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }
}

/// Check the native (source, key) population, then reconcile any published coverage against it.
pub fn validate<'a, Key: Ord>(
    sources: &[StateSourceCoverage],
    complete: bool,
    rows: impl IntoIterator<Item = Result<(&'a str, Key)>>,
    claims: Option<&[SourceOutcome]>,
) -> Result<()> {
    let mut population = SourcePopulation::new(sources)?;
    let mut distinct = BTreeSet::new();
    for row in rows {
        let (source, key) = row?;
        population.claim(source)?;
        if !distinct.insert((source, key)) {
            return Err(locate_error!(invalid()));
        }
    }
    if complete && !population.accounts_for_all_rows() {
        return Err(locate_error!(invalid()));
    }
    if let Some(claims) = claims {
        population.verify_claims(claims, complete)?;
    }
    Ok(())
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::SourceState;

    #[test]
    fn operational_membership_requires_a_bounded_source_inventory_even_for_empty_reads() {
        let sources = (0..=crate::capture::MAX_SNAPSHOT_SOURCES)
            .map(|index| StateSourceCoverage::collected(format!("read-{index}"), 0))
            .collect::<Vec<_>>();
        let accepted = |inventory: &[StateSourceCoverage]| validate::<&str>(inventory, true, [], None).is_ok();
        assert!(accepted(&sources[..crate::capture::MAX_SNAPSHOT_SOURCES]));
        assert!(!accepted(&sources));
        assert!(!accepted(&[]));
    }

    #[test]
    fn complete_body_and_native_scope_are_independent_for_every_source() {
        let sources =
            [StateSourceCoverage::collected("batch".into(), 1), StateSourceCoverage::observed("plan".into(), 1, false)];
        let claims = sources.each_ref().map(|source| read_outcome(source, 1, true).unwrap());
        let rows = || [Ok(("plan", "same-key")), Ok(("batch", "same-key"))];
        assert_eq!(claims[1].state, SourceState::Partial);
        assert!(validate(&sources, true, rows(), Some(&claims)).is_ok());
        assert!(validate(&sources, true, [Ok(("batch", "same-key"))], Some(&claims)).is_err());

        let mut wrong = claims.clone();
        wrong[0].state = SourceState::Partial;
        assert!(validate(&sources, true, rows(), Some(&wrong)).is_err());
        assert!(validate(&sources, false, rows(), Some(&wrong)).is_ok());
        wrong[0] = wrong[1].clone();
        assert!(validate(&sources, false, rows(), Some(&wrong)).is_err());
    }

    #[test]
    fn missing_body_never_admits_a_duplicate_key_or_an_unobserved_source() {
        let sources =
            [StateSourceCoverage::collected("batch".into(), 3), StateSourceCoverage::not_applicable("plan".into())];
        let partial = sources.each_ref().map(|source| read_outcome(source, 0, false).unwrap());
        assert_eq!(partial[1].state, SourceState::NotApplicable);
        let first = ("batch", "first");
        assert!(validate(&sources, false, [Ok(first)], Some(&partial)).is_ok());
        for last in [first, ("plan", "second"), ("foreign", "second")] {
            assert!(validate(&sources, false, [Ok(first), Ok(last)], Some(&partial)).is_err());
        }
    }
}
