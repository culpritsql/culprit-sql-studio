//! Preserve every available receipt for a check's named queries. A single measured
//! contribution cannot supply the SQL of a finding about several queries.
use super::{OriginalProjection, OriginalProjectionTypes, invalid, references::reference_at};
use culprit_model::{
    Result,
    error_detail::DeliveryProblem,
    finding::{FindingCause, FindingFacts, QueryRef},
    locate_error,
    plan::deadlock::DeadlockGroup,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef,
    derived_diagnosis::{DerivedQuery, MAX_DERIVED_REFERENCES},
};
use std::collections::{BTreeMap, BTreeSet};

pub struct FindingEvidence {
    pub query: Option<DerivedQuery>,
    pub inputs: Vec<DiagnosticEvidenceRef>,
}

impl FindingEvidence {
    pub(super) fn collect(
        queries: &[QueryRef],
        sole: impl FnOnce(&QueryRef) -> Result<Option<DerivedQuery>>,
        references: impl IntoIterator<Item = Result<DiagnosticEvidenceRef>>,
    ) -> Result<Self> {
        let mut inputs = Vec::new();
        let mut seen = BTreeSet::new();
        for reference in references {
            let reference = reference?;
            if !seen.insert(reference.key()?) {
                continue;
            }
            if inputs.len() == MAX_DERIVED_REFERENCES {
                return Err(DeliveryProblem::Capacity.error());
            }
            inputs.push(reference);
        }
        let query = if let [single] = queries { sole(single)? } else { None };
        Ok(Self { query, inputs })
    }
}

/// Native projections record where a measured input came from before native reports
/// reorder or omit rows. Additional object-specific links use the same original positions.
pub struct OperationalEvidence {
    capture: DiagnosticCaptureRef,
    measured: Vec<(FindingCause, usize)>,
    groups: BTreeMap<DeadlockGroup, Vec<usize>>,
}

impl OperationalEvidence {
    pub fn bind<D: OriginalProjectionTypes>(original: &dyn OriginalProjection<D>) -> Self {
        Self { capture: original.original().clone(), measured: Vec::new(), groups: BTreeMap::new() }
    }

    pub fn record(&mut self, cause: FindingCause, position: usize) {
        self.measured.push((cause, position));
    }

    pub(super) fn record_graph(&mut self, group: DeadlockGroup, position: usize) {
        self.groups.entry(group).or_default().push(position);
    }

    pub fn references<D: OriginalProjectionTypes>(
        &self,
        original: &dyn OriginalProjection<D>,
        facts: &FindingFacts,
        additional: impl IntoIterator<Item = usize>,
    ) -> Result<Vec<DiagnosticEvidenceRef>> {
        if original.original() != &self.capture {
            return Err(locate_error!(invalid()));
        }
        let measured =
            self.measured.iter().filter_map(|&(role, position)| (facts.cause == Some(role)).then_some(position));
        let graphs = facts.deadlock_group().and_then(|group| self.groups.get(group)).into_iter().flatten().copied();
        let positions = selected_positions(measured.chain(graphs).chain(additional))?;
        positions.into_iter().map(|position| reference_at(original, position)).collect()
    }
}

fn selected_positions(positions: impl IntoIterator<Item = usize>) -> Result<BTreeSet<usize>> {
    let mut selected = BTreeSet::new();
    for position in positions {
        selected.insert(position);
        if selected.len() > MAX_DERIVED_REFERENCES {
            return Err(DeliveryProblem::Capacity.error());
        }
    }
    Ok(selected)
}

/// A guarded statement counter was joined to a definition from a distinct original.
/// The measurement, definition, prior point and baseline stay in that order.
#[derive(Default)]
pub struct StatementEvidence {
    entries: BTreeMap<String, (DerivedQuery, Vec<DiagnosticEvidenceRef>)>,
}

impl StatementEvidence {
    pub fn record(
        &mut self,
        id: String,
        query: DerivedQuery,
        measurement: DiagnosticEvidenceRef,
        earlier: Option<DiagnosticEvidenceRef>,
        baseline: Option<DiagnosticEvidenceRef>,
    ) -> Result<()> {
        let inputs =
            [Some(measurement), Some(query.reference.clone()), earlier, baseline].into_iter().flatten().collect();
        if self.entries.insert(id, (query, inputs)).is_some() {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }

    pub fn finding(&self, queries: &[QueryRef]) -> Result<FindingEvidence> {
        let matched = queries.iter().filter_map(|query| self.entries.get(&query.id));
        FindingEvidence::collect(
            queries,
            |single| Ok(self.entries.get(&single.id).map(|(query, _)| query.clone())),
            matched.flat_map(|(_, inputs)| inputs.iter().cloned().map(Ok)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_DERIVED_REFERENCES, selected_positions};

    #[test]
    fn operational_links_keep_original_order_and_never_publish_a_bounded_prefix_as_complete() {
        let all = 0..MAX_DERIVED_REFERENCES;
        let positions = selected_positions(all.clone().rev().chain([0, 1, 0])).unwrap();
        assert!(positions.into_iter().eq(all));
        assert!(selected_positions(0..=MAX_DERIVED_REFERENCES).is_err());
    }
}
