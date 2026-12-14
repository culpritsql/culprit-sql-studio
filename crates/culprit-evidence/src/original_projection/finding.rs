//! Preserve every available receipt for a check's named queries. A single measured
//! contribution cannot supply the SQL of a finding about several queries.
use super::{OriginalProjection, invalid};
use culprit_model::{FindingId, Profile, derived_diagnosis::DerivedGuidance};
use culprit_model::{
    Result,
    error_detail::DeliveryProblem,
    finding::{FindingCause, FindingFacts, QueryRef},
    locate_error,
    plan::deadlock::DeadlockGroup,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, RetainedRecord,
    derived_diagnosis::{DerivedQuery, MAX_DERIVED_REFERENCES},
};
use culprit_protocol::{
    IncidentDatabaseSelector,
    derived_diagnosis::{DerivedDiagnosisDescription, DerivedFinding, RecordedFinding},
    synthesis_output_budget::OutputBudget,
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

/// Preserve input order across reports and populations. Two findings with
/// the same identity must agree both before disclosure and after attaching
/// their original evidence. Redaction alone cannot establish equivalence.
pub struct FindingRows<'a, F> {
    description: &'a DerivedDiagnosisDescription,
    database: Option<IncidentDatabaseSelector>,
    profile: &'a Profile,
    budget: &'a mut OutputBudget,
    identities: BTreeMap<FindingId, (F, usize)>,
    rows: Vec<DerivedFinding<F>>,
}

impl<'a, F: RecordedFinding + Clone> FindingRows<'a, F> {
    pub fn new(
        description: &'a DerivedDiagnosisDescription,
        database: Option<IncidentDatabaseSelector>,
        profile: &'a Profile,
        budget: &'a mut OutputBudget,
    ) -> Self {
        Self { description, database, profile, budget, identities: BTreeMap::new(), rows: Vec::new() }
    }

    pub fn admit(&mut self, original: &F, finding: F, evidence: FindingEvidence) -> Result<()> {
        if finding.id != original.id || finding.check != original.check {
            return Err(locate_error!(invalid()));
        }
        let mut projected = DerivedFinding {
            analysis_id: self.description.analysis_id.clone(),
            database: self.database.clone(),
            display: self.description.display.clone(),
            advice_engine: None,
            finding,
            inputs: evidence.inputs,
            query: evidence.query,
            cause: None,
            guidance: DerivedGuidance::HistoricalRequiresFreshVerification,
        };
        projected.project_links(self.profile);
        if let Some((previous, position)) = self.identities.get(&original.id) {
            if previous != original || self.rows[*position] != projected {
                return Err(locate_error!(invalid()));
            }
            return Ok(());
        }
        self.budget.admit(&projected)?;
        self.identities.insert(original.id.clone(), (original.clone(), self.rows.len()));
        self.rows.push(projected);
        Ok(())
    }

    pub fn finish(self) -> Vec<DerivedFinding<F>> {
        self.rows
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
    pub fn bind<D: RetainedRecord>(original: &OriginalProjection<'_, D>) -> Self {
        Self { capture: original.original().clone(), measured: Vec::new(), groups: BTreeMap::new() }
    }

    pub fn record(&mut self, cause: FindingCause, position: usize) {
        self.measured.push((cause, position));
    }

    pub(super) fn record_graph(&mut self, group: DeadlockGroup, position: usize) {
        self.groups.entry(group).or_default().push(position);
    }

    pub fn references<D: RetainedRecord>(
        &self,
        original: &OriginalProjection<'_, D>,
        facts: &FindingFacts,
        additional: impl IntoIterator<Item = usize>,
    ) -> Result<Vec<DiagnosticEvidenceRef>> {
        if original.original() != &self.capture {
            return Err(locate_error!(invalid()));
        }
        let measured =
            self.measured.iter().filter_map(|&(role, position)| (facts.cause == Some(role)).then_some(position));
        let graphs = facts.deadlock_group().and_then(|group| self.groups.get(group)).into_iter().flatten().copied();
        let selected = measured.chain(graphs).chain(additional).map(|position| {
            let row = original.records().get(position).ok_or_else(|| locate_error!(invalid()))?;
            let stream = row.row().record.stream();
            let input = original
                .selected_streams()
                .position(|selected| selected == stream)
                .ok_or_else(|| locate_error!(invalid()))?;
            Ok((input, row.row_ordinal(), position))
        });
        selected_positions(selected)?.into_iter().map(|(_, _, position)| original.reference(position)).collect()
    }
}

/// A finding preserves the declared input order, then native row order within
/// each input. A delivery position selects the receipt but cannot rank it.
pub(super) fn selected_positions<Input: Ord>(
    positions: impl Iterator<Item = Result<(Input, u32, usize)>>,
) -> Result<BTreeSet<(Input, u32, usize)>> {
    let mut selected = BTreeSet::new();
    for position in positions {
        selected.insert(position?);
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
    pub(super) fn record(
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
        let position = |ordinal: usize| Ok((0, ordinal as u32, MAX_DERIVED_REFERENCES - ordinal));
        let positions = selected_positions(all.clone().rev().chain([0, 1, 0]).map(position)).unwrap();
        assert!(positions.into_iter().map(|(_, ordinal, _)| ordinal as usize).eq(all));
        assert!(selected_positions((0..=MAX_DERIVED_REFERENCES).map(position)).is_err());
    }
}
