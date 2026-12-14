//! Definition closure belongs to an observation; native IDs and optional plans have no engine-specific meaning here.
use super::{
    CollectionDescription, DIAGNOSTICS_SOURCE, DiagnosticCheckpoint, DiagnosticCheckpointPart, DiagnosticRevision,
    SourceObservation, TelemetryRecord,
};
use culprit_mssql::request_work::compiler::CompilerParticipants;
use culprit_mssql::request_work::compiler::focus::CompilerEvidence;
use culprit_mssql::request_work::memory::focus::GrantReferences;
use culprit_protocol::{ReferenceCoverage, capture_references::CaptureReferences};

#[derive(Default)]
pub struct ObservationReferences {
    references: CaptureReferences,
    pub diagnostic_revisions: Vec<DiagnosticRevision>,
    pub diagnostic_parts: Vec<DiagnosticCheckpointPart>,
    pub activity: super::ActivityRecords,
    memory: GrantReferences,
    compiler_admission: CompilerParticipants,
}
impl<'a> FromIterator<&'a TelemetryRecord> for ObservationReferences {
    fn from_iter<T: IntoIterator<Item = &'a TelemetryRecord>>(rows: T) -> Self {
        let mut references = Self::default();
        for row in rows {
            references.record(row);
        }
        references
    }
}

impl ObservationReferences {
    pub fn accepts_page(&self, records: &[TelemetryRecord]) -> bool {
        self.references.accepts_page(records.iter().filter_map(TelemetryRecord::measurement_key))
    }

    pub fn record(&mut self, record: &TelemetryRecord) {
        self.activity.record(record);
        self.references.record_payloads(record.definition_payloads());
        match record {
            TelemetryRecord::QueryDefinition(row) => self.references.record_query(&row.id, &row.identity),
            TelemetryRecord::PlanDefinition(row) => {
                self.references.record_plan(&row.id, &row.identity, row.query_definition_id.as_deref());
            }
            TelemetryRecord::Operational(row) => {
                if let Some(input) = row.compiler_input() {
                    input.record(&mut self.compiler_admission);
                }
                if let Some(grant) = row.body.execution_grant() {
                    self.memory.record(grant);
                }
                if let crate::ObservationBody::DiagnosticRevision(revision) = &row.body {
                    self.diagnostic_revisions.push((**revision).clone());
                }
                self.references.record_state_row(&row.source);
            }
            TelemetryRecord::DiagnosticCheckpoint(part) => {
                self.diagnostic_parts.push(part.clone());
            }
            TelemetryRecord::ObjectDefinition(row) => {
                self.references.record_state_row(&row.source);
            }
            TelemetryRecord::WaitCounter(row) => {
                self.references.record_state_row(&row.source);
            }
            TelemetryRecord::Replication(row) => {
                self.references.record_state_row(&row.source);
            }
            TelemetryRecord::Tuning(row) => {
                self.references.record_state_row(&row.source);
            }
            TelemetryRecord::Setting(row) => {
                self.references.record_state_row(&row.source);
            }
            _ => {
                if let Some(key) = record.measurement_key() {
                    self.references.record_measurement(key);
                }
            }
        }
    }

    fn grants_complete(&self, source: &CollectionDescription) -> bool {
        let Some((snapshot, result)) = source.focused_request_memory_result() else {
            return true;
        };
        result.point().is_some_and(|point| self.memory.complete(&point, snapshot.records))
    }

    pub(crate) fn mssql_focused_complete(&self, source: &CollectionDescription) -> bool {
        self.grants_complete(source)
            && source
                .focused_compilation_admission()
                .is_none_or(|result| result.matches_participants(&self.compiler_admission))
    }
    fn diagnostics_complete(&self, source: Option<&CollectionDescription>) -> bool {
        let Some(source) = source else {
            return self.diagnostic_parts.is_empty() && self.diagnostic_revisions.is_empty();
        };
        let SourceObservation::Diagnostics(description) = &source.observation else {
            return self.diagnostic_parts.is_empty() && self.diagnostic_revisions.is_empty();
        };
        if source.source != DIAGNOSTICS_SOURCE
            || self.diagnostic_revisions.len() != description.records as usize
            || self.diagnostic_parts.len() != description.checkpoint_records as usize
        {
            return false;
        }
        let Ok(checkpoint) = DiagnosticCheckpointPart::assemble(self.diagnostic_parts.clone()) else {
            return false;
        };
        checkpoint.controller_version == description.controller_version
            && checkpoint.target == source.target
            && checkpoint.input == description.parent
            && self.diagnostic_revisions.iter().all(|revision| {
                revision.is_valid()
                    && revision.episode.scope.target == source.target
                    && description.validate_revision(&source.target, revision).is_ok()
            })
    }
    pub fn diagnostic_checkpoint(&self) -> Option<DiagnosticCheckpoint> {
        (!self.diagnostic_parts.is_empty())
            .then(|| DiagnosticCheckpointPart::assemble(self.diagnostic_parts.clone()).ok())
            .flatten()
    }
    pub fn coverage(&self, source_rechecked: bool, source: Option<&CollectionDescription>) -> ReferenceCoverage {
        let verified = source_rechecked
            && self.diagnostics_complete(source)
            && source.is_none_or(|source| {
                <dyn crate::NativeEngineSpec>::with_engine(&source.target.engine(), |spec| {
                    spec.focused_references_complete(source, self)
                })
            });
        let observation = source.map(|source| &source.observation);
        let sources =
            observation.and_then(|observation| observation.snapshot()).map(|snapshot| snapshot.sources.as_slice());
        let activity =
            observation.and_then(|observation| observation.activity()).map(|snapshot| self.activity.coverage(snapshot));
        self.references.coverage(verified, sources, activity)
    }
}
