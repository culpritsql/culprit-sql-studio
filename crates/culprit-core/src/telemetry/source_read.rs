//! Finite source questions keep logical data identity separate from the qualified execution/cost owner.
use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, Deserialize, DiagnosticEpisode,
    DiagnosticOriginalCondition, DiagnosticOriginalRow, DiagnosticReport, DiagnosticSignal, DiagnosticSourceKind,
    EngineCondition, EngineIncident, EngineSignal, Error, ExportedRecord, ObjectDefinitionFact, ProviderIncident,
    QueryHistoryDescription, RequestFocusPolicy, Result, RuntimeMeasurement, Serialize, SourceObservation, TS,
    TelemetryRecord, diagnostic_original_source_kind,
};
use crate::facts::EngineFact;
use culprit_checks::work_share::incident::HourIncident;
use culprit_model::{SourceState, error_detail::CollectionStop, i18n::Message};
use culprit_protocol::{
    ActivityCondition, CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, QueryIdGeneration,
    own_followups::{
        AnswersQuestion, AskedSessions, FollowupCapture, FollowupCause, FollowupHost, FollowupIncident, FollowupRecord,
        FoundRequest, RecordsIncident, ShowsIncident, ShowsSignal, StartsFrom,
    },
    own_rows::Lends,
    secondary_recovery::SecondaryRecovery,
    source_read::AsksAboutRequest,
};

mod answer;
mod question;
mod stage;
pub use culprit_protocol::source_read::MAX_SOURCE_READ_STAGES;
pub(in crate::telemetry) use culprit_protocol::source_read::ObservationOrdinal;
pub(crate) use stage::shared_answer;

pub type SourceReadStageState = culprit_protocol::source_read::SourceReadStageState<SourceReadAnswer>;
pub type SourceReadStage = culprit_protocol::source_read::SourceReadStage<SourceReadFocus, SourceReadAnswer>;
pub type SourceReadStages = culprit_protocol::source_read::SourceReadStages<SourceReadFocus, SourceReadAnswer>;

mod followup;
mod lifecycle;
mod scope;
pub use scope::SourceReadExecutionScope;
mod preference;
pub use preference::SourceReadContextReuse;
mod readable_secondary_recovery;
pub use readable_secondary_recovery::ReadableSecondaryRecoveryAnswer;
pub(crate) use readable_secondary_recovery::{recovery_answer_is_valid, recovery_answer_matches_observation};

pub use question::SourceReadQuestion;
/// The journal of the incidents. It hosts the follow-up questions of every engine.
pub struct IncidentJournal;

impl FollowupHost for IncidentJournal {
    type Activity = ActivityObservation;
    type Capture = CollectionDescription;
    type Record = TelemetryRecord;
    type Fact = EngineFact;
    type Condition = EngineCondition;
    type Runs = RuntimeMeasurement;
    type Incident = DiagnosticEpisode;
}

pub(in crate::telemetry::source_read) type VerifiedRead<'a> =
    culprit_protocol::own_followups::VerifiedRead<'a, IncidentJournal>;

impl FollowupCapture<IncidentJournal> for CollectionDescription {
    fn read_context(&self) -> Result<NativeReadContext> {
        self.source_read_context()
    }

    fn own_condition(&self, record: &TelemetryRecord) -> Option<EngineCondition> {
        let condition = DiagnosticOriginalCondition::from_record(self, record)?;
        if let DiagnosticOriginalCondition::Engine(condition) = condition { Some(condition) } else { None }
    }

    fn incident_history(&self) -> Option<&QueryHistoryDescription> {
        let opens_incidents = diagnostic_original_source_kind(self) == Some(DiagnosticSourceKind::QueryHistory);
        self.query_history().filter(|_| opens_incidents)
    }

    fn found_request(&self, record: &TelemetryRecord) -> Result<Option<FoundRequest<'_, ActivityObservation>>> {
        let (Some((snapshot, result)), TelemetryRecord::Operational(row)) = (self.observation.request_result(), record)
        else {
            return Ok(None);
        };
        if !row.fits_request_read(self) {
            return Ok(None);
        }
        let request = result.found(snapshot)?;
        Ok(request.map(|request| FoundRequest { request, read_until: &snapshot.observed_until }))
    }

    fn answers_about(&self, observation: &DiagnosticEvidenceRef, rows: &[DiagnosticOriginalRow<'_>]) -> bool {
        self.own_answer_about(observation, rows).is_some()
    }
}

impl<Own> AnswersQuestion<Own> for CollectionDescription
where
    SourceReadQuestion: From<Own>,
{
    fn answered_read(&self, question: Own) -> Option<(&NativeReadContext, SourceState)> {
        let read = SourceObservation::bound_read_point(self, question.into());
        read.filter(|(context, _)| context.target == self.target)
    }

    fn was_asked(&self, question: Own) -> bool {
        self.observation.source_read_question() == Some(question.into())
    }
}

impl<Own> AskedSessions<Own> for CollectionDescription
where
    EngineFact: Lends<Own>,
{
    fn asked_scope(&self) -> Option<&Own> {
        let (_, _, scope) = self.asked_sessions()?;
        scope.lend()
    }
}

impl FollowupRecord<IncidentJournal> for TelemetryRecord {
    fn activity(&self) -> Option<&ActivityObservation> {
        if let Self::Activity(observation) = self { Some(observation) } else { None }
    }

    fn own_fact(&self) -> Option<&EngineFact> {
        match self {
            Self::Operational(row) => row.body.engine_fact(),
            Self::ObjectDefinition(row) => match &row.fact {
                ObjectDefinitionFact::Engine(fact) => Some(fact),
                _ => None,
            },
            _ => None,
        }
    }

    fn runs(&self) -> Option<&RuntimeMeasurement> {
        if let Self::QueryRuntime(runs) = self { Some(runs) } else { None }
    }
}

impl<Own> ShowsSignal<Own> for DiagnosticEpisode
where
    EngineSignal: Lends<Own>,
{
    fn own_signal(&self) -> Option<&Own> {
        if let DiagnosticSignal::Engine(signal) = &self.signal { signal.lend() } else { None }
    }
}

impl<Own: 'static> ShowsIncident<Own> for DiagnosticEpisode
where
    for<'a> Option<&'a Own>: From<&'a EngineIncident>,
{
    fn own_incident(&self) -> Option<&Own> {
        let condition = self.observed_condition()?;
        let DiagnosticOriginalCondition::Provider { incident: ProviderIncident::Engine(incident) } = condition else {
            return None;
        };
        incident.into()
    }
}

impl<Own: Clone + 'static> RecordsIncident<Own, TelemetryRecord> for CollectionDescription
where
    for<'a> Option<&'a Own>: From<&'a EngineIncident>,
{
    fn recorded_incident(&self, record: &TelemetryRecord) -> Option<Own> {
        let condition = DiagnosticOriginalCondition::from_record(self, record)?;
        let DiagnosticOriginalCondition::Provider { incident: ProviderIncident::Engine(incident) } = &condition else {
            return None;
        };
        Option::<&Own>::from(incident).cloned()
    }
}

impl DiagnosticEpisode {
    /// What the original rows show, once the incident has them.
    fn observed_condition(&self) -> Option<&DiagnosticOriginalCondition> {
        match (&self.signal, &self.report) {
            (
                DiagnosticSignal::OriginalObservation { condition, .. },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => Some(condition),
            _ => None,
        }
    }
}

impl FollowupIncident<IncidentJournal> for DiagnosticEpisode {
    fn first(&self) -> &DiagnosticEvidenceRef {
        &self.first
    }

    fn cause(&self) -> Option<FollowupCause<'_>> {
        Some(match (&self.signal, &self.report) {
            (DiagnosticSignal::LockWait { key, .. }, _) => FollowupCause::LockWait(key),
            (DiagnosticSignal::ClientResultOutput { key, statement_identity, .. }, _) => {
                FollowupCause::ClientOutput { key, statement: statement_identity.as_ref() }
            }
            (
                DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. },
                Some(DiagnosticReport::CurrentRequestWork { observation }),
            ) => FollowupCause::CurrentWork(observation),
            (DiagnosticSignal::Activity { key, condition: ActivityCondition::LongRunning, .. }, None) => {
                FollowupCause::UnseenWork(key)
            }
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::HeavyStatement { opened },
                    ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => FollowupCause::StatementHour {
                trigger: HourIncident::of(opened).trigger,
                query: opened.queries.first()?,
                query_ids: QueryIdGeneration::of_scope(&self.scope),
            },
            _ => return None,
        })
    }

    fn own_condition(&self) -> Option<&EngineCondition> {
        let DiagnosticOriginalCondition::Engine(condition) = self.observed_condition()? else { return None };
        Some(condition)
    }

    fn is_unanswered(&self) -> bool {
        self.report.is_none()
    }

    fn is_about(&self, request: &ActivityRequestFocus) -> bool {
        self.matches_recorded_request_origin(request)
    }

    fn request_in(
        &self,
        source: &CollectionDescription,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<ActivityRequestFocus>> {
        self.request_from_activity_export(source, reference, row)
    }
}

culprit_knowledge_roster::engine_followups! {
    IncidentJournal, SourceReadQuestion { ReadableSecondaryRecovery by SecondaryRecovery, }

    /// Only compilation history requires a prior gateway answer. A native log-governance wait is itself the
    /// original incident evidence; it cannot borrow or manufacture a compilation prerequisite.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
    #[serde(tag = "kind", content = "proof", rename_all = "kebab-case", deny_unknown_fields)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(owner = Self::owner)]
    pub enum SourceReadPrerequisite { ObservedReadableSecondaryReader, }

    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
    #[serde(tag = "kind", content = "answer", rename_all = "kebab-case", deny_unknown_fields)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(owner = Self::owner)]
    pub enum SourceReadAnswer { ReadableSecondaryRecovery, }
}

impl SourceReadPrerequisite {
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.own().references().into_iter()
    }

    /// The same canonical parent owner authenticates either implemented detail prerequisite.
    pub fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        self.own().observation()
    }

    /// Some native questions originate in a signal alone. A question that retains
    /// the request cannot substitute a different acquisition for that exact point.
    pub(crate) fn stored_request(&self) -> Option<&ActivityRequestFocus> {
        self.own().request()
    }

    /// What a report says about the reason for the question.
    pub(crate) fn history(&self) -> Vec<Message> {
        self.own().history()
    }
}

/// An exact genuine incident receipt justifies one finite context question. No Activity/request/SQL
/// envelope is invented for source-global evidence. The caller authenticates the original independently.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub struct SourceReadFocus {
    pub basis: Box<DiagnosticEvidenceRef>,
    /// Logical dataset namespace. An admitted native execution partition never replaces it.
    pub target: CollectionTarget,
    pub question: SourceReadQuestion,
    pub prerequisite: SourceReadPrerequisite,
}

impl AsksAboutRequest<ActivityObservation> for SourceReadFocus {
    fn asked_request(&self) -> Option<&ActivityRequestFocus> {
        self.prerequisite.stored_request().filter(|_| self.is_valid())
    }
}

impl SourceReadFocus {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.target.engine())
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(self.basis.as_ref()).chain(self.prerequisite.references())
    }

    pub fn is_valid(&self) -> bool {
        self.basis.is_valid()
            && self.target.is_valid()
            && SourceReadExecutionScope::supports_target(self.question, &self.target)
            && SourceReadQuestion::asked(&self.prerequisite) == self.question
            && self.prerequisite.own().justifies(&self.basis, &self.target)
    }

    /// A prior selected metadata point has its own completed canonical source proof, not an Activity focus.
    /// Other existing native prerequisites must still authenticate their actual focused participant.
    pub fn activity_participant<'a>(
        &self,
        source: &'a CollectionDescription,
    ) -> Result<Option<&'a ActivityRequestFocus>> {
        if self.prerequisite.own().starts_from() != StartsFrom::Continuation {
            return source.focus().map(Some).ok_or_else(|| culprit_model::locate_error!(invalid()));
        }
        let question = self.question;
        if source.observation.source_read_question() == Some(question)
            && source.observation.snapshot().is_some_and(|snapshot| Some(snapshot.dataset) == question.dataset())
        {
            return Ok(None);
        }
        Err(culprit_model::locate_error!(invalid()))
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        culprit_protocol::capture_id(&(
            "source-read-focus-v1",
            &self.basis,
            self.target.telemetry_id()?,
            self.question,
            &self.prerequisite,
        ))
    }
    /// Consistency over separately caller-authenticated original bodies. The existing native request key
    /// compares full source/request/statement ownership, without using display SQL, IDs alone or poll clocks.
    pub fn matches_prerequisite_input(
        &self,
        original_source: &CollectionDescription,
        original_row: &ExportedRecord,
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        self.matches_original(original_source, original_row)
            && self.prerequisite.matches_input((&self.basis, original_source, &original_row.record), source, rows)
    }
    /// Whether this row nominated the question. Another request with the same statement and plan doesn't fit.
    pub fn is_nominated_by(&self, source: &CollectionDescription, row: &DiagnosticOriginalRow<'_>) -> bool {
        self.prerequisite.nominated_by(source, row)
    }

    /// The request that waits for its client to take the result, if the question is about one.
    pub fn output_request(&self) -> Option<&ActivityRequestFocus> {
        self.prerequisite.own().output_wait().filter(|_| self.is_valid())
    }

    /// The existing canonical reader verifies every original row and byte before retaining this selection.
    /// Query-number candidates include changed incarnations, which the answer must explicitly refuse.
    pub fn retains_result_record(&self, record: &TelemetryRecord) -> bool {
        self.prerequisite.keeps(record)
    }
    pub fn selects_result_rows(&self) -> bool {
        self.prerequisite.own().selects_rows()
    }
    /// Bind the exact original row without classifying its native wait.
    pub fn matches_original_structure(&self, source: &CollectionDescription, row: &ExportedRecord) -> bool {
        self.is_valid()
            && self.target.same_resource(&source.target)
            && self.prerequisite.matches_original((&self.basis, &self.target), source, &row.record)
            && self.basis.validate_export(source, row).is_ok()
    }

    fn matches_original_with(
        &self,
        source: &CollectionDescription,
        row: &ExportedRecord,
        output_wait: impl FnOnce(&ActivityRequestFocus) -> bool,
    ) -> bool {
        self.matches_original_structure(source, row) && self.prerequisite.own().output_wait().is_none_or(output_wait)
    }

    /// Authenticate the exact retained prerequisite before interpreting its wait.
    pub fn matches_original(&self, source: &CollectionDescription, row: &ExportedRecord) -> bool {
        self.matches_original_with(source, row, ActivityRequestFocus::is_output_memory_focus)
    }

    pub fn matches_original_in(
        &self,
        source: &CollectionDescription,
        row: &ExportedRecord,
        owner: culprit_model::Engine,
    ) -> bool {
        owner.id() == source.target.engine()
            && self.matches_original_with(source, row, |request| request.is_output_memory_focus_in(owner))
    }

    /// Check the exact row and its execution scope before interpreting the original wait.
    pub fn matches_basis_structure(
        &self,
        source: &CollectionDescription,
        row: &ExportedRecord,
        execution: &SourceReadExecutionScope,
    ) -> bool {
        self.matches_original_structure(source, row) && self.authorized_original_context(source, execution).is_some()
    }

    pub fn matches_basis(
        &self,
        source: &CollectionDescription,
        row: &ExportedRecord,
        execution: &SourceReadExecutionScope,
    ) -> bool {
        self.matches_original(source, row) && self.authorized_original_context(source, execution).is_some()
    }

    fn authorized_original_context(
        &self,
        source: &CollectionDescription,
        execution: &SourceReadExecutionScope,
    ) -> Option<NativeReadContext> {
        if !execution.matches_target(&self.target) || !execution.accepts_question(self.question) {
            return None;
        }
        let context = source.source_read_context().ok()?;
        execution.matches_original_context(&context).then_some(context)
    }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

impl SourceReadFocus {
    pub fn requires_original_for_enrollment(&self) -> bool {
        self.prerequisite.own().starts_from() != StartsFrom::First
    }
}

#[cfg(test)]
pub(super) mod tests;
