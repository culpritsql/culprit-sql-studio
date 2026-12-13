//! A shared owner is independently authenticated; it never replaces the database participant's original scope.
use super::{
    CollectionDescription, CollectionRequest, Deserialize, DiagnosticEpisode, DiagnosticFocus,
    DiagnosticInvestigationIntent, RecipeCostScope, Result, Serialize, SourceReadExecutionScope, TS, invalid,
};
use crate::telemetry::MssqlDiagnosticSignal;
use crate::telemetry::{
    ActivityCaptureHeader, CollectionSelection, DiagnosticSignal, ExportedRecord, RecordedExecutionFocus,
    SourceObservation, TelemetryCollection, TelemetryRecord,
};
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::{CollectionSubject, NativeRecordIdentity, SourcePartition, TelemetryStream};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum DiagnosticExecutionBinding {
    Database,
    NativeRead { execution: Box<SourceReadExecutionScope> },
    Shared { owner: Box<DiagnosticEvidenceRef> },
}

/// A caller-authenticated sealed row. The pure constructor checks consistency, not storage authenticity.
pub struct DiagnosticSharedOwner<'a> {
    pub source: &'a CollectionDescription,
    pub row: &'a ExportedRecord,
    pub reference: &'a DiagnosticEvidenceRef,
}

impl DiagnosticExecutionBinding {
    pub(super) fn matches_focus(&self, scope: &RecipeCostScope, focus: &DiagnosticFocus) -> bool {
        match (self, scope) {
            (Self::Database, RecipeCostScope::RecordedExecution(scope)) => {
                matches!(focus, DiagnosticFocus::RecordedExecution { focus } if &focus.scope == scope)
            }
            (Self::Database, RecipeCostScope::Activity(scope)) => {
                let Some(participant) = focus.activity_participant() else {
                    return false;
                };
                scope.source == participant.source
                    && scope.native_epoch.as_deref() == Some(participant.epoch.as_str())
                    && scope.partition == participant.partition
                    && scope.target.same_resource(&participant.target)
            }
            (Self::Shared { owner }, RecipeCostScope::SharedResource { target, .. }) => {
                let Some(participant) = focus.activity_participant() else {
                    return false;
                };
                owner.is_valid()
                    && owner.stream == TelemetryStream::OperationalSamples
                    && matches!(owner.native_key, NativeRecordIdentity::Operational { .. })
                    && focus.selector().permits_shared_execution()
                    && participant.is_valid_for(&CollectionSubject::Shared { resource: target.clone() })
            }
            (Self::NativeRead { execution }, RecipeCostScope::NativeRead(scope)) => {
                execution.is_valid()
                    && execution.as_ref() == scope
                    && matches!(focus, DiagnosticFocus::SourceRead { focus }
                        if execution.accepts_question(focus.question) && execution.matches_target(&focus.target))
            }
            _ => false,
        }
    }
}

impl DiagnosticInvestigationIntent {
    pub fn subject(&self) -> CollectionSubject {
        self.qualification.scope().subject()
    }

    pub fn selection(&self) -> Result<CollectionSelection> {
        Ok(match (&self.focus, &self.execution) {
            (DiagnosticFocus::Mssql(focus), DiagnosticExecutionBinding::Shared { .. }) => {
                DiagnosticFocus::mssql_selection(focus, Some(self.qualification.scope().partition()))
                    .ok_or_else(|| culprit_model::locate_error!(invalid()))?
            }
            (DiagnosticFocus::SourceRead { focus }, DiagnosticExecutionBinding::NativeRead { execution }) => {
                CollectionSelection::SourceRead { focus: focus.clone(), execution: execution.clone() }
            }
            _ => self.focus.activity_selection().ok_or_else(|| culprit_model::locate_error!(invalid()))?,
        })
    }

    /// A single consistency path for a caller-authenticated original. Non-request source questions still use
    /// a genuine incident receipt, without fabricating an ActivityRequestFocus or borrowing newer metadata.
    pub fn matches_parent_record(&self, source: &CollectionDescription, row: &ExportedRecord) -> bool {
        if !self.is_valid() {
            return false;
        }
        match (&self.focus, &self.execution) {
            (DiagnosticFocus::SourceRead { focus }, DiagnosticExecutionBinding::NativeRead { execution }) => {
                focus.matches_basis(source, row, execution)
            }
            (DiagnosticFocus::RecordedExecution { focus }, DiagnosticExecutionBinding::Database) => {
                RecordedExecutionFocus::from_record(source, row, &focus.parent).as_ref() == Some(focus.as_ref())
            }
            _ => matches!(&row.record, TelemetryRecord::Activity(original)
                if self.focus.matches_parent(source, original, self.focus.parent())),
        }
    }

    /// Recheck the exact owner artifact after the caller resolves its manifest, membership and row ordinal.
    pub fn matches_shared_owner(&self, source: &CollectionDescription, row: &ExportedRecord) -> bool {
        let DiagnosticExecutionBinding::Shared { owner } = &self.execution else {
            return false;
        };
        if !self.is_valid() || !self.qualification.scope().matches_source(source) {
            return false;
        }
        let TelemetryRecord::Operational(observation) = &row.record else {
            return false;
        };
        let Some(snapshot) = source.observation.snapshot() else {
            return false;
        };
        snapshot.records > 0
            && snapshot.sources.iter().any(|coverage| {
                coverage.source == observation.source
                    && coverage.records > 0
                    && matches!(
                        coverage.state,
                        culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::Partial
                    )
            })
            && DiagnosticEvidenceRef::from_export(source, &owner.manifest_sha256, row, owner.row_ordinal)
                .is_ok_and(|reference| reference == **owner)
    }

    /// A newer original episode may still owe this question; the execution resource does not become its scope.
    pub fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        self.is_valid()
            && episode.is_valid()
            && episode.id == self.episode_id
            && super::super::diagnostics::positive(&episode.revision)
                >= super::super::diagnostics::positive(&self.episode_revision)
            && episode.matches_focus(&self.focus)
            && match self.qualification.scope() {
                RecipeCostScope::Activity(scope) | RecipeCostScope::RecordedExecution(scope) => {
                    scope.same_scope(&episode.scope)
                }
                RecipeCostScope::SharedResource { .. } | RecipeCostScope::NativeRead(_) => true,
            }
    }

    /// A paired population may add independently authenticated task-point episodes from the same exact original
    /// frame. This is structural permission only; its actual raw page receipt and original row must still join.
    pub fn permits_result_episode(&self, episode: &DiagnosticEpisode) -> bool {
        if self.matches_episode(episode) {
            return true;
        }
        let Some(focus) = self.focus.population_participant() else {
            return false;
        };
        let RecipeCostScope::Activity(scope) = self.qualification.scope() else {
            return false;
        };
        self.is_valid()
            && episode.is_valid()
            && episode.scope == *scope
            && matches!(&episode.signal, DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { parent, .. })
                if parent.capture_ref() == focus.parent.capture_ref())
    }

    /// Native result facts must retain this exact question and the separately admitted execution generation.
    pub fn matches_result_source(&self, source: &CollectionDescription) -> bool {
        self.validate_result_source(source).is_ok()
    }

    pub(super) fn validate_result_source(&self, source: &CollectionDescription) -> Result<()> {
        if !self.is_valid() || !self.matches_result_owner(source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        source.matches_request(&CollectionRequest {
            subject: self.subject(),
            selection: self.selection()?,
            budget: self.budget.clone(),
        })
    }

    fn matches_result_owner(&self, source: &CollectionDescription) -> bool {
        match &self.execution {
            DiagnosticExecutionBinding::NativeRead { execution } => {
                execution.matches_target(&source.target)
                    && (if matches!(
                        &source.observation,
                        SourceObservation::Activity { header: Some(ActivityCaptureHeader::SourceRead(_)), .. }
                    ) {
                        matches!(
                            &self.focus,
                            DiagnosticFocus::SourceRead { focus }
                                if focus.question.collection() == TelemetryCollection::Activity && source.observation.source_read_question() == Some(focus.question)
                        ) && &source.partition == execution.partition()
                    } else {
                        source.partition == SourcePartition::Target
                    })
                    && source.observation.execution_context().is_some_and(|context| execution.matches_context(context))
            }
            _ => {
                source.target == self.qualification.scope().target()
                    && source.partition == *self.qualification.scope().partition()
            }
        }
    }
}
