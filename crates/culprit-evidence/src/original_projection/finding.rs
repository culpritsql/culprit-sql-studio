//! Preserve every available receipt for a check's named queries. A single measured
//! contribution cannot supply the SQL of a finding about several queries.
use super::invalid;
use culprit_model::{Result, error_detail::DeliveryProblem, finding::QueryRef, locate_error};
use culprit_protocol::{
    DiagnosticEvidenceRef,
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
