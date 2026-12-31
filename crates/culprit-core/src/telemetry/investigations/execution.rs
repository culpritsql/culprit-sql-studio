//! A shared owner is independently authenticated; it never replaces the database participant's original scope.
use super::{
    CollectionDescription, CollectionRequest, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent,
    RecipeCostScope, Result, SourceReadExecutionScope, invalid,
};
use crate::telemetry::{
    ActivityCaptureHeader, CollectionSelection, ExportedRecord, RecordedExecutionFocus, SourceObservation,
    TelemetryCollection, TelemetryRecord,
};
use culprit_protocol::{
    CollectionSubject, DiagnosticEvidenceRef, NativeRecordIdentity, SourcePartition, TelemetryStream,
    diagnostic_revision::RevisionEpisode,
};

/// A caller-authenticated sealed row. The pure constructor checks consistency, not storage authenticity.
pub struct DiagnosticSharedOwner<'a> {
    pub source: &'a CollectionDescription,
    pub row: &'a ExportedRecord,
    pub reference: &'a DiagnosticEvidenceRef,
}

impl DiagnosticInvestigationIntent {
    /// A native read runs in the exact scope approved by its measured receipt or built-in policy.
    pub fn native_execution(&self) -> Option<&SourceReadExecutionScope> {
        match self.qualification.scope() {
            RecipeCostScope::NativeRead(scope) => Some(scope),
            _ => None,
        }
    }

    pub(super) fn matches_qualified_focus(&self) -> bool {
        let focus = &self.focus;
        match (self.qualification.scope(), self.shared_owner.as_deref()) {
            (RecipeCostScope::RecordedExecution(scope), None) => {
                matches!(focus, DiagnosticFocus::RecordedExecution { focus } if &focus.scope == scope)
            }
            (RecipeCostScope::Activity(scope), None) => {
                focus.activity_participant().is_some_and(|participant| scope.matches_participant(participant))
            }
            (RecipeCostScope::SharedResource { target, .. }, Some(owner)) => {
                let Some(participant) = focus.activity_participant() else {
                    return false;
                };
                owner.is_valid()
                    && owner.stream == TelemetryStream::OperationalSamples
                    && matches!(owner.native_key, NativeRecordIdentity::Operational { .. })
                    && focus.selector().permits_shared_execution()
                    && participant.is_valid_for(&CollectionSubject::Shared { resource: target.clone() })
            }
            (RecipeCostScope::NativeRead(execution), None) => {
                matches!(focus, DiagnosticFocus::SourceRead { focus }
                    if execution.accepts_question(focus.question) && execution.matches_target(&focus.target))
            }
            _ => false,
        }
    }

    pub fn subject(&self) -> CollectionSubject {
        self.qualification.scope().subject()
    }

    pub fn selection(&self) -> Result<CollectionSelection> {
        Ok(match (&self.focus, self.qualification.scope()) {
            (DiagnosticFocus::Engine(question), RecipeCostScope::SharedResource { .. }) => question
                .selection(Some(self.qualification.scope().partition()))
                .ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            (DiagnosticFocus::SourceRead { focus }, RecipeCostScope::NativeRead(execution)) => {
                CollectionSelection::SourceRead { focus: focus.clone(), execution: Box::new(execution.clone()) }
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
        match (&self.focus, self.qualification.scope()) {
            (DiagnosticFocus::SourceRead { focus }, RecipeCostScope::NativeRead(execution)) => {
                focus.matches_basis(source, row, execution)
            }
            (DiagnosticFocus::RecordedExecution { focus }, RecipeCostScope::RecordedExecution(_)) => {
                RecordedExecutionFocus::from_record(source, row, &focus.parent).as_ref() == Some(focus.as_ref())
            }
            _ => matches!(&row.record, TelemetryRecord::Activity(original)
                if self.focus.matches_parent(source, original, self.focus.parent())),
        }
    }

    /// Recheck the exact owner artifact after the caller resolves its manifest, membership and row ordinal.
    pub fn matches_shared_owner(&self, source: &CollectionDescription, row: &ExportedRecord) -> bool {
        let Some(owner) = &self.shared_owner else {
            return false;
        };
        if !self.is_valid() || !source.matches_recipe_scope(self.qualification.scope()) {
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
            && episode.revision >= self.episode_revision
            && episode.matches_focus(&self.focus)
            && match self.qualification.scope() {
                RecipeCostScope::Activity(scope) | RecipeCostScope::RecordedExecution(scope) => {
                    episode.history().is_known_in(scope)
                }
                RecipeCostScope::SharedResource { .. } | RecipeCostScope::NativeRead(_) => true,
            }
    }

    /// A read of a whole poll may open incidents about what only such a read shows, and go on with those that an earlier
    /// one opened, if it looked at their requests. This is structural permission only: the rows of this read and of the
    /// polls must still join.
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
            && episode.scope.same_scope(scope)
            && episode.signal.seen_by_read().is_some_and(|seen| {
                seen.request.belongs_to(&focus.parent.capture_ref()) || self.focus.asks_about(seen.key)
            })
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
            budget: self.qualification.budget().clone(),
        })
    }

    fn matches_result_owner(&self, source: &CollectionDescription) -> bool {
        match self.qualification.scope() {
            RecipeCostScope::NativeRead(execution) => {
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
                    && source
                        .observation
                        .execution_context()
                        .is_some_and(|context| execution.accepts_answer(context, source.observation.hidden_start()))
            }
            scope => source.target == scope.target() && source.partition == *scope.partition(),
        }
    }
}
