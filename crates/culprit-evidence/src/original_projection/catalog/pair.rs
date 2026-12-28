//! Both structural and configuration history must establish a single owner and non-overlapping read clocks.
use super::{CatalogScope, SnapshotEnvelope};
use crate::original_projection::{OriginalProjection, invalid};
use chrono::{DateTime, Utc};
use culprit_model::{
    Result, derived_diagnosis::DerivedContextIssue as Issue, error_detail::DeliveryProblem, locate_error,
    time::canonical_time,
};
use culprit_protocol::IncidentDatabaseSelector;
use culprit_protocol::{
    RetainedRecord, SourcePartition, StateSnapshotDescription,
    derived_diagnosis::JUDGED_INPUT,
    synthesis_catalog::{CatalogCutoff, CatalogRole},
};

struct Candidate<'a, D: RetainedRecord> {
    original: &'a OriginalProjection<'a, D>,
    input: usize,
    until: DateTime<Utc>,
    key: (&'a str, &'a SourcePartition),
    observed_from: &'a str,
    observed_until: &'a str,
}

pub struct SelectedPair<'a, D: RetainedRecord> {
    pub(crate) pair: Option<CatalogPair<'a, D>>,
    pub(crate) issues: Vec<Issue>,
}

pub struct CatalogPair<'a, D: RetainedRecord> {
    pub(crate) previous: &'a OriginalProjection<'a, D>,
    pub(crate) current: &'a OriginalProjection<'a, D>,
    pub(crate) previous_input: u16,
    pub(crate) current_input: u16,
    pub(crate) observed_after: String,
    pub(crate) observed_until: String,
}

impl<D: RetainedRecord> CatalogPair<'_, D>
where
    D::Source: SnapshotEnvelope,
{
    pub(crate) fn require_database(&self, owner: &culprit_model::EngineId) -> std::result::Result<(), Issue> {
        let previous = self.previous.source().target().database().ok_or(Issue::UnqualifiedCatalogScope)?;
        let current = self.current.source().target().database().ok_or(Issue::UnqualifiedCatalogScope)?;
        if previous.engine != *owner || !previous.comparison(current).allows_comparison() {
            return Err(Issue::UnqualifiedCatalogScope);
        }
        Ok(())
    }

    pub(crate) fn database(&self) -> Result<IncidentDatabaseSelector> {
        let current = self.current.source().target().database().ok_or_else(|| locate_error!(invalid()))?;
        IncidentDatabaseSelector::from_route(current)
    }
}

/// Select the immediate predecessor, including incomplete candidates. A valid older pair never fills a gap.
pub(crate) struct Candidates<'a, D: RetainedRecord> {
    cutoff: CatalogCutoff,
    records: Vec<Candidate<'a, D>>,
    selected: SelectedPair<'a, D>,
}

impl<'a, D: RetainedRecord> Candidates<'a, D> {
    pub(crate) fn new(start: &str) -> Result<Self> {
        Ok(Self {
            cutoff: CatalogCutoff::at(start)?,
            records: Vec::new(),
            selected: SelectedPair { pair: None, issues: Vec::new() },
        })
    }

    pub(crate) fn consider<Dataset>(
        &mut self,
        input: usize,
        original: &'a OriginalProjection<'a, D>,
        header: &'a StateSnapshotDescription<Dataset>,
        scope: Option<CatalogScope<'a>>,
    ) -> Result<()> {
        let Some(source) = scope else {
            self.selected.issue(Issue::UnqualifiedCatalogScope);
            return Ok(());
        };
        let role = if input == usize::from(JUDGED_INPUT) { CatalogRole::Primary } else { CatalogRole::Companion };
        match self.cutoff.admit(original.collected_until(), role) {
            Ok(until) => self.records.push(Candidate {
                original,
                input,
                until,
                key: (source.name, source.partition),
                observed_from: &header.observed_from,
                observed_until: &header.observed_until,
            }),
            Err(Issue::UnknownCatalogClock) => return Err(locate_error!(invalid())),
            Err(issue) => self.selected.issue(issue),
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<SelectedPair<'a, D>> {
        let Self { records: mut candidates, mut selected, .. } = self;
        candidates.sort_by_key(|candidate| candidate.until);
        let [older @ .., previous, current] = candidates.as_slice() else { return Ok(selected) };
        if previous.until == current.until || older.last().is_some_and(|earlier| earlier.until == previous.until) {
            selected.issue(Issue::AmbiguousCatalog);
        } else if previous.key != current.key {
            selected.issue(Issue::UnqualifiedCatalogScope);
        } else if previous.until > time(current.original.collected_from())?
            || time(previous.observed_until)? > time(current.observed_from)?
        {
            selected.issue(Issue::UnknownCatalogClock);
        } else {
            // The change occurred somewhere between observations. These bounds are
            // deliberately the widest supported by the two original acquisition clocks.
            selected.pair = Some(CatalogPair {
                previous: previous.original,
                current: current.original,
                previous_input: previous.input.try_into().map_err(|_| DeliveryProblem::Capacity.error())?,
                current_input: current.input.try_into().map_err(|_| DeliveryProblem::Capacity.error())?,
                observed_after: canonical_time(previous.original.collected_from())?,
                observed_until: canonical_time(current.original.collected_until())?,
            });
        }
        Ok(selected)
    }
}

impl<'a, D: RetainedRecord> SelectedPair<'a, D> {
    pub(crate) fn issue(&mut self, issue: Issue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }
}

fn time(value: &str) -> Result<DateTime<Utc>> {
    culprit_model::parse_utc_instant(value).map_err(|_| locate_error!(invalid()))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::original_projection::test_support::{Capture, Dataset};

    fn select(reads: &[(&Capture, &str)]) -> Vec<Issue> {
        let saved: Vec<_> = reads.iter().map(|(capture, _)| capture.original()).collect();
        let mut candidates = Candidates::new("2026-10-01T10:00:00Z").unwrap();
        for (index, (original, (_, name))) in saved.iter().zip(reads).enumerate() {
            let scope = CatalogScope { name, partition: &SourcePartition::Target, owner: None };
            candidates.consider(index + 1, original, original.source().snapshot().unwrap(), Some(scope)).unwrap();
        }
        let selected = candidates.finish().unwrap();
        assert_eq!(selected.pair.is_some(), selected.issues.is_empty());
        selected.issues
    }

    #[test]
    fn no_tie_or_scope_change_can_be_resolved_by_input_order() {
        let first = Capture::snapshot(Dataset::Settings, 1);
        let last = Capture::snapshot(Dataset::Settings, 2);
        let before = (&first, "settings");
        let after = (&last, "settings");
        assert!(select(&[after, before]).is_empty());
        assert_eq!(select(&[after, before, after]), [Issue::AmbiguousCatalog]);
        assert_eq!(select(&[before, after, before]), [Issue::AmbiguousCatalog]);
        assert_eq!(select(&[before, (&last, "another")]), [Issue::UnqualifiedCatalogScope]);
    }

    #[test]
    fn adjacent_clocks_are_valid_but_neither_clock_can_overlap() {
        let first = Capture::snapshot(Dataset::Settings, 1);
        let mut last = Capture::snapshot(Dataset::Settings, 2);
        let compare = |last: &Capture| select(&[(&first, "settings"), (last, "settings")]);
        assert!(compare(&last).is_empty());
        last.header().observed_from = "2026-10-01T01:59:59Z".into();
        assert_eq!(compare(&last), [Issue::UnknownCatalogClock]);
        last.header().observed_from = "2026-10-01T02:00:00Z".into();
        last.source.context.observed_from = "2026-10-01T01:59:59Z".into();
        assert_eq!(compare(&last), [Issue::UnknownCatalogClock]);
    }

    #[test]
    fn only_the_judged_read_can_finish_after_the_start_of_the_analysis() {
        use crate::original_projection::tests::{captured, fixture};
        let saved = fixture(1);
        let original = captured(&saved, 0);
        let header = StateSnapshotDescription {
            dataset: (),
            observed_from: original.collected_from().into(),
            observed_until: original.collected_until().into(),
            records: 0,
            sources: Vec::new(),
        };
        let collect = |input| {
            let scope = CatalogScope { name: "settings", partition: &SourcePartition::Target, owner: None };
            let mut candidates = Candidates::new(original.collected_from()).unwrap();
            candidates.consider(input, &original, &header, Some(scope)).unwrap();
            (candidates.records.len(), candidates.finish().unwrap().issues)
        };
        let judged = usize::from(JUDGED_INPUT);
        assert_eq!(collect(judged), (1, vec![]));
        assert_eq!(collect(judged + 1), (0, vec![Issue::CatalogNotRetainedAsOf]));
    }
}
