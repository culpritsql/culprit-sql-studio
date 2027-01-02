//! The original evidence and its native clock survive acquisition, journal writes and reopened revisions.
use super::kept_answers::{self, KeptAnswer};
use super::{
    AfterRestart, CountedAround, DiagnosticRevision, EarlierIncident, FocusIntent, HiddenRun, Miss, Moments,
    NotFollowed, OldMoment, Recurrence, RevisionEpisode, StatementPause, Told, UnseenEnd,
};
use crate::{DiagnosticAnalysisStatus, collector_fleet::DiagnosticAnalysisIssue};
use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticRecoveryProof, SourcePartition,
    activity::ActivityRequestFocus,
    blocking::{CaseLink, KnownBy, SeenQueue},
    diagnostic_scope::DiagnosticScope,
    own_focus::SeenByRead,
};
use crate::{
    NativeRecordIdentity, capture_id,
    diagnostic_scope::DiagnosticSource,
    replication_pressure::{ReplicationMeasurement, ReplicationPressureTrigger},
};
use culprit_model::{
    UtcInstant, valid_digest,
    workload::{family::StatementId, heavy::HeavyWork},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use ts_rs::TS;

/// So long after the trouble a server that is too busy is still asked what the sessions ran.
const MINUTES_TO_ASK_AFTER_THE_END: i64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionViolation {
    PreviousRevision,
    EpisodeId,
    FirstObservation,
    Scope,
    Signal,
    FirstSeen,
    LastSeen,
    Recovery,
    Recurrence,
    QueryHistory,
    CountedAround,
    WholeHour,
    SourceRead,
    KeptAnswer,
    GoesOnIn,
    Queue,
    EarlierIncident,
    HiddenRun,
    RecordedRun,
    Investigation,
    Told,
}

/// The episode owns its original evidence, read stages and analysis. Every consumer
/// sees this same record, including a revision read independently from its checkpoint.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, owner = Self::admission_owner)]
pub struct EpisodeHistory<Source, Signal, Report, Stages> {
    pub id: String,
    pub scope: DiagnosticScope<Source>,
    pub signal: Signal,
    /// Exact decimal revision. A state transition cannot silently overwrite a previous revision.
    pub revision: super::EpisodeRevision,
    /// Which revisions a reader has.
    pub told: Told,
    pub lifecycle: DiagnosticLifecycle,
    pub analysis: DiagnosticAnalysisStatus,
    pub report: Option<Report>,
    /// Finite independently owed questions never replace the completed waiter/gateway answer.
    pub source_reads: Stages,
    pub issue: Option<DiagnosticAnalysisIssue>,
    pub first_seen_at: UtcInstant,
    pub last_seen_at: UtcInstant,
    pub first: DiagnosticEvidenceRef,
    pub peak: Option<DiagnosticEvidenceRef>,
    pub latest: DiagnosticEvidenceRef,
    /// Recovery is a qualified complete capture; absence does not have a native row receipt.
    pub recovery: Option<DiagnosticRecoveryProof>,
    /// How often the polls saw a wait that comes and goes, or how often the work of a statement was over and started
    /// again. Every other incident lasts until a poll misses it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recurrence: Option<Recurrence>,
    /// What a statement had of the hour that opened this, once that hour was over. Empty if it was over from the start, or
    /// if nobody has read its end.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<HeavyWork>>", optional)]
    pub whole_hour: Vec<HeavyWork>,
    /// The follow-ups that said something about the sessions that a poll had named, the earliest first. They can say it
    /// without a row, because the sessions were gone by then.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<KeptAnswer>>", optional)]
    pub answers: Vec<KeptAnswer>,
    /// A read before this incident that has the text of the same statements. It is known when the incident opens.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub earlier_texts: Option<DiagnosticCaptureRef>,
    /// The server's record of the one run that this happened to. It says who ran it, and with which text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recorded_run: Option<DiagnosticCaptureRef>,
    /// That read was moments before, and it has the text of everybody whom a question would name. A question that would
    /// bring only the texts doesn't ask for them again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub has_every_text: bool,
    /// The server can still say what the sessions ran after they stopped waiting. A question about it that hasn't had its
    /// turn yet goes on without them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub can_be_named_later: bool,
    /// The same wait has another incident, which follows the lock and names whoever takes part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub goes_on_in: Option<CaseLink>,
    /// Only of an incident about a lock that began when nobody knew for whom they waited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub queue: Option<SeenQueue>,
    /// When it happened. Only of a trouble that was a single moment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub moments: Option<Moments>,
    /// Only of an incident that ended because nobody could follow it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub not_followed: Option<NotFollowed>,
    /// Set when reads that looked for the trouble don't show it any more, and none of them could show that it's over.
    /// The incident is uncertain then, or it has ended with this as its reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unseen_end: Option<UnseenEnd>,
    /// The one before it about the same trouble, if that one ended without a proof. It is known when this incident
    /// opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub earlier: Option<EarlierIncident>,
    /// Set when polls of this incident didn't say when their server was started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub hidden_run: Option<Box<HiddenRun>>,
    /// The read of the query history that says most about the statements of this incident. It can come long after the
    /// incident is over.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub query_history: Option<DiagnosticCaptureRef>,
    /// The two reads of the statement counters around its first moment. The later one comes after the incident has opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub counted_around: Option<CountedAround>,
    /// Compact reference only; the complete event belongs to immutable revision history.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub investigation_event: Option<String>,
}
pub type HistoryOf<E> = EpisodeHistory<
    <E as RevisionEpisode>::Source,
    <E as RevisionEpisode>::Signal,
    <E as RevisionEpisode>::Report,
    crate::source_read::SourceReadStages<<E as RevisionEpisode>::Focus, <E as RevisionEpisode>::Answer>,
>;

pub trait RevisionSignal: PartialEq + Serialize + super::DiagnosticReferences {
    type Gauge: ReplicationMeasurement;
    fn recovery_basis(&self) -> RecoveryBasis<'_, Self::Gauge>;
    fn original_identity(&self) -> Option<&NativeRecordIdentity>;
    /// What it is about, if no poll shows that. A poll then only says whether the request is still there.
    fn seen_by_read(&self) -> Option<SeenByRead<'_>>;
    /// `None` unless it was a single moment and can't go on.
    fn old_moment(&self) -> Option<OldMoment>;
    fn is_moment(&self) -> bool {
        self.old_moment().is_some()
    }
    /// The source that lists all work of its kind, if a run of such work failed. The server also records when the same work
    /// goes well, so a failure after that is news.
    fn failed_run(&self) -> Option<&'static str>;
    /// What becomes of it when its server is started again. `None` for a moment, which was over before, and for what is
    /// counted in hours: its history says whether they go on.
    fn after_restart(&self) -> Option<AfterRestart>;
    /// Whether a later row can only show it again if one of its sessions is still there. That row can be of somebody else,
    /// for example of the next one who waits for the same session.
    fn follows_a_session(&self) -> bool;
    fn original_span(&self) -> Option<super::OriginalSpan<'_>>;
    fn key(&self) -> culprit_model::Result<String>;
    /// The statement whose work this is about, if the incident isn't about sessions or a resource.
    fn statement(&self) -> Option<&StatementId>;
    /// The kind of trouble, by the name of its trigger. It never says anything about the database.
    fn opened_by(&self) -> &'static str;
    fn trouble_of(&self) -> super::TroubleOf;
    /// Whether a new incident about this is about the same trouble as one with the other signal.
    fn is_same_trouble(&self, other: &Self) -> bool;
}

/// Original reports follow the source row. A separate analysis can have its own receipt.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReportOrigin {
    Original,
    Analysis,
}

pub trait RevisionReport<Signal>: PartialEq + super::DiagnosticReferences {
    fn evidence(&self) -> &DiagnosticEvidenceRef;
    fn origin_for(&self, signal: &Signal) -> Option<ReportOrigin>;
}

/// Native owners select the evidence that can settle their signal. The protocol enforces its clock and custody.
pub enum RecoveryBasis<'a, Gauge> {
    /// It was a single moment. Nothing goes on that could end.
    PointOnly,
    /// A complete read of its scope no longer has it, and nothing was seen of it for so long before that read.
    Population {
        quiet_for: Duration,
        /// See [`super::NativeIncident::whole_at`].
        whole_at: Option<u32>,
    },
    Subject(&'a NativeRecordIdentity),
    /// A complete read has a healthy row of it, or no longer has any.
    Listed(&'a NativeRecordIdentity),
    /// Two reads that follow each other show it, and the counters in them name the subject.
    Compared,
    Replication(&'a ReplicationPressureTrigger<Gauge>),
    /// It's over when it has been quiet for several hours. The hours in between don't have to be known.
    QuietHours,
}

impl<Source: DiagnosticSource, Signal: RevisionSignal, Report, Stages: Default>
    EpisodeHistory<Source, Signal, Report, Stages>
{
    pub fn start(
        scope: DiagnosticScope<Source>,
        signal: Signal,
        observed_at: UtcInstant,
        evidence: DiagnosticEvidenceRef,
    ) -> culprit_model::Result<Self> {
        let id = episode_id(&scope, &signal, &evidence)?;
        let lifecycle = observed_lifecycle(&signal);
        let mut new = Self {
            id,
            scope,
            signal,
            revision: super::EpisodeRevision::FIRST,
            told: Told::first(),
            lifecycle,
            analysis: DiagnosticAnalysisStatus::Pending,
            report: None,
            source_reads: Stages::default(),
            issue: None,
            first_seen_at: observed_at.clone(),
            last_seen_at: observed_at,
            first: evidence.clone(),
            peak: None,
            latest: evidence,
            recovery: None,
            recurrence: None,
            whole_hour: Vec::new(),
            answers: Vec::new(),
            earlier_texts: None,
            recorded_run: None,
            has_every_text: false,
            can_be_named_later: false,
            goes_on_in: None,
            queue: None,
            moments: None,
            not_followed: None,
            unseen_end: None,
            earlier: None,
            hidden_run: None,
            query_history: None,
            counted_around: None,
            investigation_event: None,
        };
        new.hidden_run = HiddenRun::of(&new.scope);
        Ok(new)
    }
}

pub(super) fn observed_lifecycle(signal: &impl RevisionSignal) -> DiagnosticLifecycle {
    if signal.is_moment() {
        DiagnosticLifecycle::Happened
    } else if signal.seen_by_read().is_some() {
        // The next poll can't tell whether it goes on.
        DiagnosticLifecycle::Uncertain
    } else {
        DiagnosticLifecycle::Active
    }
}

impl<Source, Signal: RevisionSignal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// The server's clock can go back. A sample with an earlier time can't extend the incident.
    pub(super) fn was_seen_after(&self, at: &UtcInstant) -> bool {
        !self.lifecycle.has_ended() && self.last_seen_at > *at
    }

    /// A complete scope without the participant ends the incident even while the server's clock is behind, because the
    /// collector knows which capture is the later one. So does another copy of the database, which has a clock of its own.
    /// Every other proof is only as good as its time.
    pub fn is_ended_by(&self, proof: &DiagnosticRecoveryProof, at: &UtcInstant) -> bool {
        self.last_seen_at <= *at
            || matches!(
                proof,
                DiagnosticRecoveryProof::CompleteScope { capture }
                | DiagnosticRecoveryProof::AnotherCopyTookOver { capture, .. }
                    if capture.capture.was_taken_after(&self.latest.capture)
            )
    }

    pub fn observe(&mut self, at: &UtcInstant, reference: &DiagnosticEvidenceRef) -> culprit_model::Result<()> {
        if self.lifecycle.has_ended()
            || self.last_seen_at > *at
            || self.latest == *reference && self.last_seen_at != *at
        {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        self.lifecycle = observed_lifecycle(&self.signal);
        self.unseen_end = None;
        self.latest.clone_from(reference);
        self.last_seen_at.clone_from(at);
        Ok(())
    }

    /// The incident goes on after the quiet hours that ended it. The caller decides whether it's still the same one.
    /// `resumed` is when the hour of this observation started.
    pub fn come_back(
        &mut self,
        resumed: &UtcInstant,
        at: &UtcInstant,
        reference: &DiagnosticEvidenceRef,
    ) -> culprit_model::Result<()> {
        let returned = self.returned(resumed).filter(|_| resumed < at && self.latest != *reference);
        self.recurrence = Some(returned.ok_or_else(|| culprit_model::locate_error!(crate::invalid_page()))?);
        (self.lifecycle, self.recovery) = (DiagnosticLifecycle::Active, None);
        self.latest.clone_from(reference);
        self.last_seen_at.clone_from(at);
        Ok(())
    }

    /// Recovery is permanent, except that quiet hours can be a pause. A later recurrence of anything else needs an
    /// independent opening receipt. `is_long` says whether reads have missed the trouble for so long that nobody waits
    /// for its end any more.
    pub fn mark_absent(
        &mut self,
        miss: Miss,
        at: &UtcInstant,
        is_long: impl Fn(&UtcInstant, &UtcInstant) -> bool,
    ) -> culprit_model::Result<()> {
        if self.lifecycle.has_ended() {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        (self.lifecycle, self.recovery) = (DiagnosticLifecycle::Uncertain, None);
        match miss {
            Miss::Over(proof) => {
                (self.lifecycle, self.recovery) = (DiagnosticLifecycle::Resolved, Some(proof));
                self.unseen_end = None;
            }
            Miss::Unseen(why) => self.unseen_end = Some(UnseenEnd::next(self.unseen_end.take(), why, at, is_long)),
            Miss::Open => (),
            Miss::RequestGoesOn => self.unseen_end = None,
        }
        Ok(())
    }

    /// It isn't over yet, or a question about it still needs its answer.
    pub fn goes_on(&self, owes_question: bool) -> bool {
        owes_question || !self.lifecycle.has_ended()
    }

    /// Whether nobody tries its general question again, because the server is still too busy long after the trouble.
    /// Until then it's worth it: a read can often still find what the sessions ran.
    pub fn stops_waiting_for_room(&self, now: &UtcInstant) -> bool {
        let over_for = now.datetime() - self.last_seen_at.datetime();
        self.lifecycle == DiagnosticLifecycle::Resolved
            && matches!(self.issue, Some(DiagnosticAnalysisIssue::PutOff { .. }))
            && over_for > chrono::TimeDelta::minutes(MINUTES_TO_ASK_AFTER_THE_END)
    }

    /// One that ended with quiet hours stays for a while, because it can come back. One that nobody could follow stays
    /// too, because the next one about the same trouble names it.
    pub fn retained_in_checkpoint(&self, owes_question: bool) -> bool {
        self.goes_on(owes_question) || self.ended_but_kept().is_some()
    }
}

/// The same wherever somebody asks: what the incident is about, and the row that opened it.
pub fn episode_id<Source: DiagnosticSource>(
    scope: &DiagnosticScope<Source>,
    signal: &impl Serialize,
    evidence: &DiagnosticEvidenceRef,
) -> culprit_model::Result<String> {
    capture_id(&("diagnostic-episode-v1", scope.key()?, signal, evidence.key()?))
}

impl<Source: DiagnosticSource, Signal: Serialize, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    pub fn expected_id(&self) -> culprit_model::Result<String> {
        episode_id(&self.scope, &self.signal, &self.first)
    }

    /// A focused point can have a separate result receipt. Its parent still belongs to the opening population.
    pub fn validates_observations(
        &self,
        origin: &DiagnosticEvidenceRef,
        matches_signal: impl Fn(&DiagnosticEvidenceRef) -> bool,
    ) -> bool
    where
        Signal: RevisionSignal,
    {
        self.holds_together()
            && self.signal.original_span().is_none_or(|span| span.accepts(self))
            && self.moments_are_consistent()
            && self.scope.accepts_receipt(&origin.source_scope_id)
            && self.expected_id().is_ok_and(|expected| expected == self.id)
            && matches_signal(&self.first)
            && [Some(&self.latest), self.peak.as_ref()]
                .into_iter()
                .flatten()
                .all(|other| self.spans_receipt(&other.source_scope_id) && other.is_valid() && matches_signal(other))
    }
}

impl<Source: Clone, Signal: Clone, Report: Clone, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// The same incident with its questions in another form. It names every field, so that a new one asks whoever adds it
    /// whether everybody may read it: the public copy of an incident is made here.
    pub fn with_questions<Questions>(
        &self,
        source_reads: Questions,
    ) -> EpisodeHistory<Source, Signal, Report, Questions> {
        let Self {
            id,
            scope,
            signal,
            revision,
            told,
            lifecycle,
            analysis,
            report,
            source_reads: _,
            issue,
            first_seen_at,
            last_seen_at,
            first,
            peak,
            latest,
            recovery,
            recurrence,
            whole_hour,
            answers,
            earlier_texts,
            recorded_run,
            has_every_text,
            can_be_named_later,
            goes_on_in,
            queue,
            moments,
            not_followed,
            unseen_end,
            earlier,
            hidden_run,
            query_history,
            counted_around,
            investigation_event,
        } = self;
        EpisodeHistory {
            id: id.clone(),
            scope: scope.clone(),
            signal: signal.clone(),
            revision: *revision,
            told: told.clone(),
            lifecycle: *lifecycle,
            analysis: *analysis,
            report: report.clone(),
            source_reads,
            issue: issue.clone(),
            first_seen_at: first_seen_at.clone(),
            last_seen_at: last_seen_at.clone(),
            first: first.clone(),
            peak: peak.clone(),
            latest: latest.clone(),
            recovery: recovery.clone(),
            recurrence: recurrence.clone(),
            whole_hour: whole_hour.clone(),
            answers: answers.clone(),
            earlier_texts: earlier_texts.clone(),
            recorded_run: recorded_run.clone(),
            has_every_text: *has_every_text,
            can_be_named_later: *can_be_named_later,
            goes_on_in: goes_on_in.clone(),
            queue: queue.as_ref().map(SeenQueue::for_everybody),
            moments: moments.clone(),
            not_followed: not_followed.clone(),
            unseen_end: unseen_end.clone(),
            earlier: earlier.clone(),
            hidden_run: hidden_run.clone(),
            query_history: query_history.clone(),
            counted_around: counted_around.clone(),
            investigation_event: investigation_event.clone(),
        }
    }
}

impl<Source, Signal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// Its signal belongs to the server that it is about. The public copy has to say that too, or nobody can read it.
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.scope.target.engine())
    }

    /// Whether none of its parts contradicts another one. The public copy has all of these too, so it's asked the same.
    pub(super) fn holds_together(&self) -> bool {
        self.has_valid_ids()
            && self.investigation_event.as_deref().is_none_or(valid_digest)
            && self.recurrence.as_ref().is_none_or(Recurrence::is_valid)
            && self.queue.as_ref().is_none_or(SeenQueue::is_valid)
            && self.following_is_consistent()
            && self.hidden_run_is_consistent()
            && kept_answers::are_valid(&self.answers)
            && self.first_seen_at <= self.last_seen_at
            && (self.first != self.latest || self.first_seen_at == self.last_seen_at)
    }

    /// Its own, and that of the incident that it goes on in.
    pub(super) fn has_valid_ids(&self) -> bool {
        valid_digest(&self.id) && self.goes_on_in.as_ref().is_none_or(|case| case.can_follow(&self.id))
    }

    pub fn report_evidence(&self) -> Option<&DiagnosticEvidenceRef>
    where
        Report: RevisionReport<Signal>,
    {
        self.report.as_ref().map(RevisionReport::evidence)
    }

    /// Whether a follow-up found the wait, or at least something about the sessions that the poll had named.
    pub fn brought_something(&self) -> bool {
        self.report.is_some() || !self.answers.is_empty()
    }

    pub fn analysis_is_consistent(&self) -> bool
    where
        Report: RevisionReport<Signal>,
    {
        (self.analysis != DiagnosticAnalysisStatus::Analyzed || self.report.is_some())
            && (!matches!(self.analysis, DiagnosticAnalysisStatus::Deferred | DiagnosticAnalysisStatus::Unresolved)
                || self.issue.is_some())
            && (self.analysis != DiagnosticAnalysisStatus::Recorded || self.issue.is_none())
            && (self.report.is_none() || self.report_origin().is_some())
    }

    pub(crate) fn report_origin(&self) -> Option<ReportOrigin>
    where
        Report: RevisionReport<Signal>,
    {
        self.report.as_ref()?.origin_for(&self.signal)
    }

    /// The caller checks the participant and authenticates the original row separately.
    /// A later revision may have displaced an intermediate observation from the header.
    pub fn matches_request_source<Row>(&self, focus: &ActivityRequestFocus<Row>) -> bool
    where
        Signal: RevisionSignal,
    {
        let is_of_its_run =
            self.scope.matches_participant(focus) && self.first.source_scope_id == focus.parent.source_scope_id;
        let is_of_the_next_run = || {
            self.signal.after_restart() == Some(AfterRestart::GoesOn)
                && self.scope.matches_participant_of_any_run(focus)
        };
        (is_of_its_run || is_of_the_next_run() || self.is_known_in_the_run_of(focus))
            && self.matches_activity_receipt(&focus.parent, &focus.original_observed_at)
    }

    /// Whether the run of the server that a poll with this scope comes from can be asked who waits. After a restart, one of
    /// its own polls has to have shown the trouble again, because whoever waited in the old run is gone. `poll` is the scope
    /// ID of its captures.
    pub fn can_ask_who_waits(&self, current: &DiagnosticScope<Source>, poll: &str) -> bool
    where
        Source: DiagnosticSource,
        Signal: RevisionSignal,
    {
        self.scope.same_scope(current) || self.is_known_in(current) && self.latest.source_scope_id == poll
    }

    /// The same for what no poll shows. A trouble on the disk or on another server is the next run's as well.
    pub fn can_ask_about_records(&self, run: &SourcePartition) -> bool
    where
        Signal: RevisionSignal,
    {
        self.scope.partition == *run
            || self.signal.after_restart() == Some(AfterRestart::GoesOn) && self.scope.partition.same_member(run)
    }

    fn matches_activity_receipt(&self, parent: &DiagnosticEvidenceRef, observed_at: &str) -> bool {
        let Ok(at) = culprit_model::parse_utc_instant(observed_at) else { return false };
        let first = self.first_seen_at.datetime();
        let last = self.last_seen_at.datetime();
        (first..=last).contains(&at)
            && (self.first.capture != parent.capture || &self.first == parent && at == first)
            && (self.latest.capture != parent.capture || &self.latest == parent && at == last)
            && self.peak.as_ref().is_none_or(|peak| peak.capture != parent.capture || peak == parent)
    }

    /// Whether it is about what this read saw, and says no more than such a read can: that it still lasts, only a poll
    /// could show.
    pub fn begins_with(&self, seen: &SeenByRead<'_>) -> bool {
        &self.first == seen.row
            && UtcInstant::parse(seen.observed_at).is_ok_and(|at| self.first_seen_at == at)
            && self.lifecycle != DiagnosticLifecycle::Active
    }
}

impl<Source, Signal: RevisionSignal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    pub fn recovery_is_consistent(&self) -> bool {
        match (self.lifecycle, &self.recovery) {
            (DiagnosticLifecycle::Resolved, Some(proof)) => self.accepts_recovery(proof),
            (DiagnosticLifecycle::Resolved, None) => false,
            (_, None) => true,
            (_, Some(_)) => false,
        }
    }

    /// The row at which it begins. If no poll shows it, that is the row of a later read, and the request belongs to the poll
    /// that this read was for.
    pub fn opened_in(&self) -> &DiagnosticEvidenceRef {
        self.signal.seen_by_read().map_or(&self.first, |seen| seen.request)
    }

    /// Whether a capture with this scope ID can belong to the incident. As for a scope that outlives a run, only the
    /// description of the capture proves it for a trouble that a restart doesn't end, and for a server that hides its start.
    fn spans_receipt(&self, id: &str) -> bool {
        // What only a later read shows can end in a poll and in a read of the same kind.
        [&self.first, self.opened_in()].iter().any(|first| self.scope.spans_receipts(&first.source_scope_id, id))
            || self.hidden_run.is_some()
            || self.signal.after_restart() == Some(AfterRestart::GoesOn)
    }

    /// The proof that the trouble went away with the process it lived in. `input` is a read of this scope, made at `read_at`:
    /// of the same server, which says that it was started again at `started_at`, or of the copy which takes the writes of
    /// the database now. A failed connection proves nothing.
    pub fn ended_by_new_process(
        &self,
        scope: &DiagnosticScope<Source>,
        input: &DiagnosticCaptureRef,
        read_at: &UtcInstant,
        started_at: Option<&UtcInstant>,
    ) -> Option<DiagnosticRecoveryProof>
    where
        Source: DiagnosticSource,
    {
        let capture = input.clone();
        let proof = if self.scope.can_be_another_run(scope) {
            DiagnosticRecoveryProof::ServerRestarted { capture, at: started_at?.clone() }
        } else if scope.takes_over_from(&self.scope) {
            DiagnosticRecoveryProof::AnotherCopyTookOver { capture, observed_at: read_at.clone() }
        } else {
            return None;
        };
        self.accepts_recovery(&proof).then_some(proof)
    }

    /// The original, most recent and peak captures are positive evidence. None can double as recovery.
    pub fn accepts_recovery(&self, proof: &DiagnosticRecoveryProof) -> bool {
        let follows_sessions = self.scope.follows_sessions() || self.hidden_run.is_some();
        if !(self.scope.partition.is_qualified() || follows_sessions)
            || !proof.qualifies(&self.first, |id| self.spans_receipt(id))
            || proof.capture().capture == self.opened_in().capture
            || proof.capture().capture == self.latest.capture
            || self.peak.as_ref().is_some_and(|peak| proof.capture().capture == peak.capture)
        {
            return false;
        }
        let has_epoch = self.scope.native_epoch.is_some();
        let lived_in_process = || self.signal.after_restart() == Some(AfterRestart::Over);
        match (self.signal.recovery_basis(), proof) {
            (_, DiagnosticRecoveryProof::ServerRestarted { at, .. }) => lived_in_process() && self.last_seen_at < *at,
            // The two copies have two clocks. Which read came first, only the collector knows.
            (_, DiagnosticRecoveryProof::AnotherCopyTookOver { capture, .. }) => {
                lived_in_process() && capture.capture.was_taken_after(&self.latest.capture)
            }
            (_, DiagnosticRecoveryProof::GoesOnAtTheServer { observed_at, .. }) => {
                self.signal.trouble_of() == super::TroubleOf::Server
                    && self.goes_on_in.as_ref().is_some_and(|other| other.known_by == KnownBy::Server)
                    && self.last_seen_at <= *observed_at
            }
            (
                RecoveryBasis::Subject(subject) | RecoveryBasis::Listed(subject),
                DiagnosticRecoveryProof::ObservedHealthySubject {
                    observation, compared_with: None, observed_at, ..
                },
            ) => subject == &observation.native_key && self.last_seen_at <= *observed_at,
            (
                RecoveryBasis::Compared,
                DiagnosticRecoveryProof::ObservedHealthySubject { compared_with: Some(_), observed_at, .. },
            ) => self.last_seen_at <= *observed_at,
            // The list belongs to its scope. If that has no run of the server, the time of the read has to do.
            (RecoveryBasis::Listed(_), DiagnosticRecoveryProof::CompleteScope { .. }) => true,
            (
                RecoveryBasis::Replication(trigger),
                DiagnosticRecoveryProof::ReplicationGaugeReturned { point, observed_at, .. },
            ) => has_epoch && self.last_seen_at <= *observed_at && trigger.accepts_recovery(point),
            (RecoveryBasis::Population { .. }, DiagnosticRecoveryProof::CompleteScope { .. }) => follows_sessions,
            (RecoveryBasis::QuietHours, DiagnosticRecoveryProof::QuietHours { since, .. }) => {
                self.last_seen_at <= *since
            }
            (RecoveryBasis::QuietHours, DiagnosticRecoveryProof::HistoryReplaced { at, .. }) => {
                has_epoch && self.last_seen_at <= *at
            }
            _ => false,
        }
    }
}

impl<Source: PartialEq, Signal: PartialEq, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// Historical candidates can arrive out of order. Every version must name the same original observation.
    pub fn check_origin(&self, next: &Self) -> Result<(), TransitionViolation> {
        if self.id != next.id {
            return Err(TransitionViolation::EpisodeId);
        }
        if self.first != next.first {
            return Err(TransitionViolation::FirstObservation);
        }
        if self.scope != next.scope {
            return Err(TransitionViolation::Scope);
        }
        if self.signal != next.signal {
            return Err(TransitionViolation::Signal);
        }
        if self.first_seen_at != next.first_seen_at {
            return Err(TransitionViolation::FirstSeen);
        }
        Ok(())
    }

    /// The pause is the only thing that is new, and it ended after the quiet hours and before the statement was seen again.
    fn came_back_as(&self, next: &Self) -> bool {
        let pause: Option<&StatementPause> =
            next.recurrence.as_ref().and_then(Recurrence::statement).and_then(|returned| returned.pauses.last());
        pause.is_some_and(|pause| {
            pause.until < next.last_seen_at && self.returned(&pause.until).as_ref() == next.recurrence.as_ref()
        })
    }

    /// Whether the next revision only adds a read that came later: one of the query history that says more about its
    /// statements, or the counters around its first moment.
    pub fn adds_only_a_later_read(&self, next: &Self) -> bool
    where
        Self: Clone + PartialEq,
    {
        let mut expected = self.clone();
        (expected.revision, expected.told) = (next.revision, next.told.clone());
        let is_history = next.query_history.is_some() && self.query_history != next.query_history;
        if is_history {
            expected.query_history.clone_from(&next.query_history);
        } else {
            expected.counted_around.clone_from(&next.counted_around);
        }
        let is_counted = self.counted_around.is_none() && next.counted_around.is_some();
        (is_history || is_counted) && expected == *next
    }

    pub(super) fn check_successor(&self, next: &Self) -> Result<(), TransitionViolation> {
        self.check_origin(next)?;
        if self.query_history.is_some() && next.query_history.is_none() {
            return Err(TransitionViolation::QueryHistory);
        }
        // There is one record of one run, so nothing can take its place.
        if self.recorded_run.is_some() && self.recorded_run != next.recorded_run {
            return Err(TransitionViolation::RecordedRun);
        }
        if self.counted_around.is_some() && self.counted_around != next.counted_around {
            return Err(TransitionViolation::CountedAround);
        }
        if self.last_seen_at > next.last_seen_at || self.latest == next.latest && self.last_seen_at != next.last_seen_at
        {
            return Err(TransitionViolation::LastSeen);
        }
        let seen_again = self.latest != next.latest;
        let came_back = self.quiet_hours().is_some() && next.lifecycle == DiagnosticLifecycle::Active;
        // The end of an hour can be read again, but nobody can take it back.
        if next.whole_hour.is_empty() && !self.whole_hour.is_empty() {
            return Err(TransitionViolation::WholeHour);
        }
        let recurrence_follows = match (&self.recurrence, &next.recurrence) {
            _ if came_back => self.came_back_as(next),
            (Some(Recurrence::Wait(before)), Some(Recurrence::Wait(after))) => before.may_become(after, seen_again),
            (Some(Recurrence::Runs(before)), Some(Recurrence::Runs(after))) => before.may_become(after, seen_again),
            (before, after) => before == after,
        };
        if !recurrence_follows {
            return Err(TransitionViolation::Recurrence);
        }
        let queue_follows = match (&self.queue, &next.queue) {
            (Some(before), Some(after)) => before.may_become(after, seen_again),
            (Some(_), None) => false,
            (None, after) => seen_again || after.is_none(),
        };
        if !queue_follows {
            return Err(TransitionViolation::Queue);
        }
        let happened_again = match (&self.moments, &next.moments) {
            (Some(before), Some(after)) if before.may_become(after, seen_again) => seen_again,
            (None, None) => false,
            _ => return Err(TransitionViolation::Recurrence),
        };
        if !kept_answers::follow(&self.answers, &next.answers) {
            return Err(TransitionViolation::KeptAnswer);
        }
        if self.goes_on_in.is_some() && next.goes_on_in.is_none() {
            return Err(TransitionViolation::GoesOnIn);
        }
        if self.earlier != next.earlier {
            return Err(TransitionViolation::EarlierIncident);
        }
        if !self.hidden_run_follows(next) {
            return Err(TransitionViolation::HiddenRun);
        }
        // Later analysis can settle a pending question. A recurrence needs its own opening receipt, unless the quiet hours
        // were a pause.
        let shows_nothing_new = self.latest == next.latest && self.peak == next.peak;
        let ends_differently = next.lifecycle != self.lifecycle
            || self.recovery != next.recovery
            || self.not_followed != next.not_followed
            || self.unseen_end != next.unseen_end;
        if self.lifecycle.has_ended() && !came_back && (ends_differently || !shows_nothing_new && !happened_again)
            || next.lifecycle.ended_without_proof() && !shows_nothing_new
        {
            return Err(TransitionViolation::Recovery);
        }
        Ok(())
    }
}

impl<Episode: RevisionEpisode<Intent = Intent>, Intent: FocusIntent<Episode = Episode>>
    DiagnosticRevision<Episode, Intent>
{
    /// Verify the join after each immutable revision has been authenticated independently.
    pub fn check_predecessor(&self, before: Option<&Episode>) -> Result<(), TransitionViolation> {
        let prior = before.map(Episode::history);
        let current = self.episode.history();
        if self.previous_revision != prior.map(|history| history.revision) {
            return Err(TransitionViolation::PreviousRevision);
        }
        if let Some((before, previous)) = before.zip(prior) {
            previous.check_successor(current)?;
            if !before.accepts_read_transition(&self.episode) {
                return Err(TransitionViolation::SourceRead);
            }
        }
        let event_changed =
            prior.and_then(|history| history.investigation_event.as_ref()) != current.investigation_event.as_ref();
        if event_changed != self.investigation.is_some()
            || self
                .investigation
                .as_ref()
                .is_some_and(|event| before.is_none_or(|episode| !event.matches_episode(episode)))
        {
            return Err(TransitionViolation::Investigation);
        }
        // Only the answer to the question about this run brings its record.
        let record = self.investigation.as_ref().and_then(|event| event.outcome.captured());
        let known = prior.and_then(|history| history.recorded_run.as_ref());
        if current.recorded_run.as_ref().is_some_and(|new| known != Some(new) && record != Some(new)) {
            return Err(TransitionViolation::RecordedRun);
        }
        let told = prior.map_or_else(Told::first, |prior| prior.told_after(current, self.investigation.as_deref()));
        if current.told != told {
            return Err(TransitionViolation::Told);
        }
        Ok(())
    }
}

#[cfg(test)]
mod record_tests;
#[cfg(test)]
mod restart_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActivityPopulation, CollectionTarget, SourcePartition,
        diagnostic_scope::{DiagnosticPeriod, DiagnosticPopulation},
        source_read::tests::{
            check_next,
            episode::{Episode, Signal, evidence},
            incident,
        },
    };
    use culprit_model::{
        ActivityKey, DatabaseIdentity, EngineId, NativeActivityIdentity, identity::ConfiguredConnectionIdentity,
    };

    #[derive(Clone, Debug, PartialEq, Serialize)]
    struct Polled;
    impl DiagnosticSource for Polled {
        fn period(&self) -> DiagnosticPeriod {
            DiagnosticPeriod::Current
        }
    }

    fn point() -> EpisodeHistory<Polled, (), (), ()> {
        let evidence: DiagnosticEvidenceRef = serde_json::from_value(serde_json::json!({
            "capture": { "observation_id": "source" }, "manifest_sha256": "", "source_scope_id": "",
            "stream": "operational-samples", "native_key": { "kind": "query-definition", "data": "task" },
            "batch_id": "", "record_id": "", "payload_sha256": "", "representation_version": 1, "row_ordinal": 0,
        }))
        .unwrap();
        let route = culprit_model::Digest::sha256(b"route");
        let route =
            ConfiguredConnectionIdentity::new("test", route.as_str(), "main", EngineId::from_static("postgres"))
                .unwrap();
        let scope = DiagnosticScope {
            target: CollectionTarget::ConfiguredConnection(route),
            partition: SourcePartition::Target,
            source: "waits".into(),
            population: DiagnosticPopulation::Activity { population: ActivityPopulation::ClientBackends },
            measurement_scope: culprit_model::MeasurementScope::Server,
            native_epoch: None,
            only_writer: false,
            hidden_start: None,
        };
        let seen = UtcInstant::parse("2026-10-01T10:00:00.120Z").unwrap();
        EpisodeHistory {
            id: String::new(),
            scope,
            signal: (),
            revision: super::super::EpisodeRevision::FIRST,
            told: Told::first(),
            lifecycle: DiagnosticLifecycle::Uncertain,
            analysis: DiagnosticAnalysisStatus::Pending,
            report: None,
            source_reads: (),
            issue: None,
            first_seen_at: seen.clone(),
            last_seen_at: seen,
            first: evidence.clone(),
            peak: None,
            latest: evidence.clone(),
            recovery: None,
            recurrence: None,
            whole_hour: Vec::new(),
            answers: Vec::new(),
            earlier_texts: None,
            recorded_run: None,
            can_be_named_later: false,
            has_every_text: false,
            goes_on_in: None,
            queue: None,
            moments: None,
            not_followed: None,
            unseen_end: None,
            earlier: None,
            hidden_run: None,
            query_history: None,
            counted_around: None,
            investigation_event: None,
        }
    }

    #[test]
    fn an_incident_begins_with_what_a_read_saw_however_its_clock_is_spelled() {
        let history = point();
        let key = ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "login".into() },
            request: None,
            transaction: None,
        };
        let request = DiagnosticEvidenceRef { row_ordinal: 1, ..history.first.clone() };
        let begins_with =
            |history: &EpisodeHistory<Polled, (), (), ()>, row: &DiagnosticEvidenceRef, observed_at: &str| {
                history.begins_with(&SeenByRead { request: &request, row, key: &key, waited: None, observed_at })
            };
        let at = "2026-10-01T10:00:00.120000000Z";
        assert!(begins_with(&history, &history.first, at));
        assert!(!begins_with(&history, &history.first, "2026-10-01T10:00:00.121Z"));
        assert!(!begins_with(&history, &request, at));
        let mut seen_again = history.clone();
        seen_again.latest = request.clone();
        assert!(begins_with(&seen_again, &history.first, at));
        let lasts = EpisodeHistory { lifecycle: DiagnosticLifecycle::Active, ..history.clone() };
        assert!(!begins_with(&lasts, &history.first, at), "no poll shows that it still lasts");
    }

    #[test]
    fn an_incident_has_the_same_name_whatever_its_first_row_hides_and_another_one_for_every_other_row() {
        let kept = |observation: &str, number: u32, original: &[u8]| {
            let mut history = point();
            let shop =
                DatabaseIdentity::server(EngineId::from_static("postgres"), "shop", "db.example.test", 5432, None);
            history.scope.target = CollectionTarget::Database(shop);
            history.first = serde_json::from_value(serde_json::json!({
                "capture": {
                    "observation_id": observation,
                    "revision": { "outbox_id": "box", "owner_epoch": "1", "sequence": "1" },
                },
                "manifest_sha256": culprit_model::Digest::sha256(original),
                "source_scope_id": culprit_model::Digest::sha256(b"scope"),
                "stream": "query-definitions",
                "native_key": { "kind": "query-definition", "data": culprit_model::Digest::sha256(b"query") },
                "batch_id": crate::batch_id(observation, crate::TelemetryStream::QueryDefinitions).unwrap(),
                "record_id": culprit_model::Digest::sha256(original),
                "payload_sha256": culprit_model::Digest::sha256(original),
                "representation_version": crate::REPRESENTATION_VERSION, "row_ordinal": number,
            }))
            .unwrap();
            history.expected_id().unwrap()
        };
        let first = kept("poll-1", 0, b"WHERE id = 41");
        assert_eq!(first, kept("poll-1", 0, b"WHERE id = 42"));
        assert_ne!(first, kept("poll-1", 1, b"WHERE id = 41"));
        assert_ne!(first, kept("poll-2", 0, b"WHERE id = 41"));
    }

    #[test]
    fn a_later_read_of_the_history_is_all_that_such_a_revision_changes() {
        let read = |id: &str| {
            let mut read = point().first.capture_ref();
            read.capture.observation_id = id.into();
            Some(read)
        };
        let before = point();
        let next = |query_history| EpisodeHistory {
            revision: before.revision.checked_next().unwrap(),
            query_history,
            ..before.clone()
        };
        let named = next(read("hour"));
        assert!(before.adds_only_a_later_read(&named));
        assert!(named.adds_only_a_later_read(&next(read("next hour"))));
        assert!(!named.adds_only_a_later_read(&named), "it has this read already");
        assert!(!before.adds_only_a_later_read(&next(None)));
        let mut ended = named.clone();
        ended.lifecycle = DiagnosticLifecycle::Active;
        assert!(!before.adds_only_a_later_read(&ended));

        assert_eq!(before.check_successor(&named), Ok(()));
        assert_eq!(named.check_successor(&next(None)), Err(TransitionViolation::QueryHistory));
    }

    #[test]
    fn the_record_of_a_run_stays_what_it_was() {
        let mut before = point();
        let record = before.first.capture_ref();
        let next = |before: &EpisodeHistory<Polled, (), (), ()>, recorded_run| EpisodeHistory {
            revision: before.revision.checked_next().unwrap(),
            recorded_run,
            ..before.clone()
        };
        assert_eq!(before.check_successor(&next(&before, Some(record.clone()))), Ok(()));
        before.recorded_run = Some(record.clone());
        assert_eq!(before.check_successor(&next(&before, Some(record.clone()))), Ok(()));
        let mut other = record;
        other.capture.observation_id = "another read".into();
        for changed in [None, Some(other)] {
            assert_eq!(before.check_successor(&next(&before, changed)), Err(TransitionViolation::RecordedRun));
        }
    }

    #[test]
    fn only_an_answer_brings_the_record_of_a_run_and_later_revisions_keep_it() {
        let recorded = |recorded_run| HistoryOf::<Episode> { recorded_run, ..incident(Signal::Waits) };
        let record = || recorded(Some(evidence("record").capture_ref()));
        assert_eq!(check_next(&recorded(None), record()), Err(TransitionViolation::RecordedRun), "nobody asked");
        assert_eq!(check_next(&record(), record()), Ok(()));
    }

    #[test]
    fn the_counters_around_its_moment_come_alone_and_stay() {
        let around = |id: &str| {
            let read = |id: String| {
                let mut read = point().first.capture_ref();
                read.capture.observation_id = id;
                read
            };
            Some(CountedAround { before: read(format!("{id}-before")), after: read(format!("{id}-after")) })
        };
        let before = point();
        let next = |counted_around| EpisodeHistory {
            revision: before.revision.checked_next().unwrap(),
            counted_around,
            ..before.clone()
        };
        let named = next(around("first"));
        assert!(before.adds_only_a_later_read(&named));
        assert_eq!(before.check_successor(&named), Ok(()));
        for other in [next(around("other")), next(None)] {
            assert!(!named.adds_only_a_later_read(&other));
            assert_eq!(named.check_successor(&other), Err(TransitionViolation::CountedAround));
        }
        let mut both = named.clone();
        both.query_history = Some(before.first.capture_ref());
        assert!(!before.adds_only_a_later_read(&both), "each of them is a step of its own");
        assert!(named.adds_only_a_later_read(&both));
    }
}
