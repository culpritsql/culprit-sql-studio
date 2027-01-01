//! Episode lifecycle, evidence joins and the questions eligible for a later observation.
use super::{
    ActivityCondition, ActivityRequestFocus, CollectionTarget, DiagnosticEpisode, DiagnosticFocus,
    DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticRecoveryProof, DiagnosticReport, DiagnosticRevision,
    DiagnosticScope, DiagnosticSignal, DiagnosticSourceKind, Result,
};
use crate::telemetry::{ActivityObservation, EngineDiagnosis, EngineSignal, ReplicationGauge};
use culprit_check_kit::incident_limit::Trouble;
use culprit_checks::blocking::quiet_before_the_end;
use culprit_model::{UtcInstant, i18n::Message, workload::family::StatementId};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::NativeRecordIdentity;
use culprit_protocol::diagnostic_revision::{
    AfterRestart, CountedAround, EpisodeHistory, IncidentRecovery, NativeIncident, OldMoment, OriginalSpan,
    RecoveryBasis, Recurrence, ReportOrigin, RevisionEpisode, RevisionEvidence, RevisionReport, RevisionSignal,
    TroubleOf,
};
use culprit_protocol::own_focus::{AskingIncident, OwnAnswer, SeenByRead};

impl RevisionSignal for DiagnosticSignal {
    type Gauge = ReplicationGauge;

    fn original_identity(&self) -> Option<&NativeRecordIdentity> {
        match self {
            Self::OriginalObservation { native_key, .. } => Some(native_key),
            _ => None,
        }
    }

    fn recovery_basis(&self) -> RecoveryBasis<'_, ReplicationGauge> {
        if self.original_span().is_some_and(OriginalSpan::is_point) {
            RecoveryBasis::PointOnly
        } else if self.heavy_statement().is_some() {
            RecoveryBasis::QuietHours
        } else if let Some(subject) = self.row_that_ends_it(|way| matches!(way, IncidentRecovery::HealthySubject(_))) {
            RecoveryBasis::Subject(subject)
        } else if let Some(subject) = self.row_that_ends_it(|way| matches!(way, IncidentRecovery::Listed(_))) {
            RecoveryBasis::Listed(subject)
        } else if self.row_that_ends_it(|way| matches!(way, IncidentRecovery::Compared(_))).is_some() {
            RecoveryBasis::Compared
        } else if let Some(trigger) = self.replication_pressure() {
            RecoveryBasis::Replication(trigger)
        } else {
            // Between two polls, the case itself knows how long it was quiet.
            let between_reads = match self {
                Self::OriginalObservation { condition, .. } => Some(condition.incident_limit()),
                _ => self.seen_by_read().map(|_| self.declared().limit),
            };
            RecoveryBasis::Population {
                quiet_for: between_reads.map(quiet_before_the_end).unwrap_or_default(),
                whole_at: self.native_incident().and_then(NativeIncident::whole_at),
            }
        }
    }

    fn seen_by_read(&self) -> Option<SeenByRead<'_>> {
        Self::seen_by_read(self)
    }

    fn original_span(&self) -> Option<OriginalSpan<'_>> {
        let Self::OriginalObservation { condition, .. } = self else { return None };
        Some(if let Some(trigger) = condition.replication_pressure() {
            OriginalSpan::Confirmed { confirmation: &trigger.confirmation.reference }
        } else {
            match condition.recovery_policy() {
                IncidentRecovery::Moment(_) | IncidentRecovery::FailedRun { .. } => OriginalSpan::Historical,
                IncidentRecovery::Compared(_)
                | IncidentRecovery::CompleteScope(_)
                | IncidentRecovery::HealthySubject(_)
                | IncidentRecovery::Listed(_) => OriginalSpan::Current,
            }
        })
    }

    fn old_moment(&self) -> Option<OldMoment> {
        let Self::OriginalObservation { condition, .. } = self else { return None };
        condition.recovery_policy().old_moment()
    }

    fn failed_run(&self) -> Option<&'static str> {
        let Self::OriginalObservation { condition, .. } = self else { return None };
        match condition.recovery_policy() {
            IncidentRecovery::FailedRun { listed_in, .. } => Some(listed_in),
            _ => None,
        }
    }

    fn after_restart(&self) -> Option<AfterRestart> {
        match self {
            // The hours that are read later show whether the statement still needs that much.
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::HeavyStatement { .. }, .. } => None,
            // Nobody works in a transaction like this, for example a prepared one, and it keeps its locks over a restart.
            Self::LockWait { head: Some(head), .. } if head.owner.has_no_session() => Some(AfterRestart::GoesOn),
            _ => self.declared().over.after_restart(),
        }
    }

    /// Behind a session that has only a number, it goes on with those who have waited before.
    fn follows_a_session(&self) -> bool {
        matches!(self, Self::LockWait { .. })
    }

    fn key(&self) -> Result<String> {
        Self::key(self)
    }

    fn statement(&self) -> Option<&StatementId> {
        self.heavy_statement().map(|opened| &opened.statement)
    }

    fn opened_by(&self) -> &'static str {
        self.declared().trigger.name()
    }

    fn trouble_of(&self) -> TroubleOf {
        self.declared().of
    }

    /// The next request that waits for the same can open the new incident, or the next hour of the same statement.
    fn is_same_trouble(&self, other: &Self) -> bool {
        self.opened_by() == other.opened_by()
            && (self.key().is_ok_and(|key| other.key().is_ok_and(|others| key == others))
                || self.statement().is_some_and(|statement| other.statement() == Some(statement))
                || self.contended().is_some_and(|thing| other.contended() == Some(thing))
                || self.shared_trouble().is_some_and(|trouble| other.shared_trouble() == Some(trouble)))
    }
}

impl RevisionReport<DiagnosticSignal> for DiagnosticReport {
    fn evidence(&self) -> &DiagnosticEvidenceRef {
        Self::evidence(self)
    }

    fn origin_for(&self, signal: &DiagnosticSignal) -> Option<ReportOrigin> {
        if !self.is_valid() {
            return None;
        }
        match (signal, self) {
            (
                DiagnosticSignal::OriginalObservation { .. },
                Self::OriginalObservation { verdict, compared_with, .. },
            ) if verdict.is_none_or(|verdict| verdict.applies_to(signal))
                && compared_with.is_some() == signal.counter_interval().is_some() =>
            {
                Some(ReportOrigin::Original)
            }
            (DiagnosticSignal::Engine(signal), Self::Native(answer)) if answer.answers(signal) => {
                Some(ReportOrigin::Analysis)
            }
            (DiagnosticSignal::LockWait { .. }, Self::Blocking { .. }) => Some(ReportOrigin::Analysis),
            (signal, Self::CurrentRequestWork { .. }) if signal.asks_about_its_work() => Some(ReportOrigin::Analysis),
            _ => None,
        }
    }
}

impl DiagnosticEpisode {
    pub fn is_valid(&self) -> bool {
        self.envelope_is_valid()
            && self.source_reads.is_valid()
            && self.source_reads.iter().all(|stage| stage.matches_episode(self))
    }

    /// Whether a server's log showed it, which has the errors of failed statements.
    pub fn is_from_failure_log(&self) -> bool {
        let population = &self.scope.population;
        matches!(population, DiagnosticPopulation::Source { source: DiagnosticSourceKind::NativeFailures, .. })
    }

    fn envelope_is_valid(&self) -> bool {
        let is_about_signal = match &self.recurrence {
            Some(Recurrence::Wait(seen)) => self.signal.contended().as_ref() == Some(&seen.waited_for),
            Some(Recurrence::Statement(_)) => self.signal.heavy_statement().is_some(),
            Some(Recurrence::Runs(_)) => self.signal.is_only_slow(),
            None => true,
        };
        let has_queue = || matches!(self.signal, DiagnosticSignal::LockWait { head: None, .. });
        let had_part = || self.signal.heavy_statement().is_some_and(|opened| opened.so_far.is_some());
        self.signal.is_valid()
            && is_about_signal
            && (self.queue.is_none() || has_queue())
            && (self.whole_hour.is_empty() || had_part())
            && self.signal.counter_interval().is_none_or(|opened| opened.evidence().after == &self.first)
            && self.observations_are_consistent()
            && self.analysis_is_consistent()
            && self.history().recovery_is_consistent()
    }

    /// The first hour in which its statement needed that much without a pause since then.
    pub fn heavy_since(&self) -> Option<&UtcInstant> {
        let opened = self.signal.heavy_statement()?;
        Some(self.came_back_at().unwrap_or(&opened.hour))
    }

    /// Of an open incident that nobody has fixed for so long that it became normal.
    pub fn normal_by_now(&self) -> Option<Message> {
        let since = self.heavy_since().filter(|_| !self.lifecycle.has_ended())?;
        culprit_checks::work_share::incident::normal_by_now(self.signal.heavy_statement()?, since, &self.last_seen_at)
    }

    /// The saved episode and a reopened source must agree on what can end this incident.
    pub(super) fn accepts_recovery_receipt(&self, proof: &DiagnosticRecoveryProof) -> bool {
        self.history().accepts_recovery(proof)
    }

    pub fn start(
        scope: DiagnosticScope,
        signal: DiagnosticSignal,
        observed_at: culprit_model::UtcInstant,
        evidence: DiagnosticEvidenceRef,
    ) -> Result<Self> {
        Self::from_history(EpisodeHistory::start(scope, signal, observed_at, evidence)?)
    }
    /// Whether a follow-up answered its general question. It can also have come too late and still show something.
    pub fn has_answer(&self) -> bool {
        self.report.as_ref().is_some_and(DiagnosticReport::came_in_time)
    }

    /// What a question of this engine found, if it's the engine that asks here.
    pub(in crate::telemetry) fn native_report<'a, Own>(&'a self) -> Option<&'a Own>
    where
        Option<&'a Own>: From<&'a EngineDiagnosis>,
    {
        let DiagnosticReport::Native(answer) = self.report.as_ref()? else { return None };
        answer.into()
    }

    /// The row that a further question starts from, if what an engine's own question found calls for one.
    pub fn leads_on_from(&self) -> Option<&DiagnosticEvidenceRef> {
        let DiagnosticReport::Native(answer) = self.report.as_ref()? else { return None };
        answer.leads_on_from()
    }

    pub fn matches_focus(&self, focus: &DiagnosticFocus) -> bool {
        match focus {
            DiagnosticFocus::RecordedExecution { focus } => {
                // Both are from the row that opened the incident, so not even what its read found out can differ.
                self.is_valid()
                    && focus.is_valid()
                    && self.scope == focus.scope
                    && self.first == focus.parent
                    && self.signal.recorded_execution_selector() == Some(focus.selector())
            }
            DiagnosticFocus::SourceRead { focus } => {
                self.is_valid()
                    && self
                        .source_reads
                        .get_focus(focus)
                        .is_some_and(|stage| stage.focus == **focus && stage.matches_episode(self))
            }
            DiagnosticFocus::Blocking { focus, .. } => self.matches_blocking_focus(focus),
            DiagnosticFocus::CurrentRequestWork { focus } => self.matches_current_request_work_focus(focus),
            DiagnosticFocus::Engine(question) => question.is_asked_by(self) && self.is_valid(),
        }
    }
    pub(in crate::telemetry) fn matches_request_origin(&self, focus: &ActivityRequestFocus) -> bool {
        self.is_valid() && self.matches_recorded_request_origin(focus)
    }
    /// Stage validation reuses the native-origin comparisons without recursively validating the episode.
    pub(in crate::telemetry) fn matches_recorded_request_origin(&self, focus: &ActivityRequestFocus) -> bool {
        focus.is_valid() && self.can_be_shown_by(&focus.original.key) && self.history().matches_request_source(focus)
    }
    pub fn goes_on(&self) -> bool {
        self.history().goes_on(self.has_owed_question())
    }

    /// The incident with a read of the query history that says more about its statements. It changes nothing else, so it
    /// can also belong to an incident that is over.
    pub fn with_query_history(&self, read: &DiagnosticCaptureRef, at: &str) -> Result<Option<DiagnosticRevision>> {
        let mut next = self.clone();
        next.query_history = Some(read.clone());
        DiagnosticRevision::between(Some(self), next, at)
    }

    /// The incident with the counters around its first moment. Like `with_query_history`, it changes nothing else.
    pub fn with_counted_around(&self, counted: CountedAround, at: &str) -> Result<Option<DiagnosticRevision>> {
        let mut next = self.clone();
        next.counted_around = Some(counted);
        DiagnosticRevision::between(Some(self), next, at)
    }

    pub fn retained_in_checkpoint(&self) -> bool {
        self.history().retained_in_checkpoint(self.has_owed_question())
    }
}

/// The caller separately authenticates the original row through its exact evidence receipt.
impl<Signal, Answer> AskingIncident<ActivityObservation, Signal, Answer> for DiagnosticEpisode
where
    for<'a> Option<&'a Signal>: From<&'a EngineSignal>,
    for<'a> Option<&'a Answer>: From<&'a EngineDiagnosis>,
{
    type Source = DiagnosticSourceKind;

    fn scope(&self) -> &DiagnosticScope {
        &self.scope
    }

    fn opened_by(&self) -> &DiagnosticEvidenceRef {
        &self.first
    }

    fn own_signal(&self) -> Option<&Signal> {
        self.signal.of_its_engine().and_then(Option::from)
    }

    fn own_answer(&self) -> Option<&Answer> {
        self.native_report()
    }

    fn is_slow_request(&self) -> bool {
        matches!(self.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
    }

    fn is_lock_wait(&self) -> bool {
        matches!(self.signal, DiagnosticSignal::LockWait { .. })
    }

    fn has_seen(&self, request: &ActivityRequestFocus) -> bool {
        self.history().matches_request_source(request)
    }

    fn is_about(&self, request: &ActivityRequestFocus) -> bool {
        self.matches_recorded_request_origin(request)
    }
}

impl culprit_protocol::CheckpointEpisode for DiagnosticEpisode {
    const CONTROLLER_VERSION: u32 = crate::telemetry::DIAGNOSTIC_CONTROLLER_VERSION;

    fn checkpoint_identity(&self) -> Option<(&str, &CollectionTarget)> {
        (self.is_valid() && self.retained_in_checkpoint()).then_some((&self.id, &self.scope.target))
    }

    fn visit_checkpoint_originals<'a>(&'a self, receipts: &mut RevisionEvidence<'a>) -> Result<()> {
        receipts.visit_episode(self, None)
    }
}
