//! An incident of an engine that asks two follow-up questions of its own.
use super::super::*;
use crate::{
    CollectionTarget, DatasetFields, DiagnosticEvidenceRef, DiagnosticInputs, NativeRecordIdentity,
    REPRESENTATION_VERSION, TelemetryStream, batch_id,
    custody::EvidenceOrigin,
    diagnostic_revision::{
        AfterRestart, DiagnosticInvestigationOutcome, DiagnosticReferences, DiagnosticReport, FocusIntent, HistoryOf,
        NativeAnswer, OldMoment, OriginalSpan, RecoveryBasis, ReportOrigin, RevisionEvidence, RevisionReport,
        RevisionSignal, TroubleOf,
    },
    diagnostic_scope::{DiagnosticPeriod, DiagnosticSource},
    own_focus::SeenByRead,
    replication_pressure::{ReplicationMeasurement, ReplicationPressurePoint, ReplicationPressureTrigger},
};
use culprit_model::{
    ActivityKey, CaptureIdentity, CaptureRevision, Counter, DatabaseIdentity, Digest, EngineId, NativeActivityIdentity,
    NativeIdentity, i18n::Message, workload::family::StatementId,
};
use std::sync::LazyLock;

const ENGINE: EngineId = EngineId::from_static("primary");

pub(crate) fn database() -> CollectionTarget {
    DatabaseIdentity::server(ENGINE, "orders", "db.invalid", 1000, None).into()
}
/// The row of this observation.
pub(crate) fn evidence(observation: &str) -> DiagnosticEvidenceRef {
    let digest = |name: &str| Digest::sha256(name.as_bytes()).into_string();
    let stream = TelemetryStream::OperationalSamples;
    let row = DiagnosticEvidenceRef {
        origin: EvidenceOrigin::Capture,
        capture: CaptureIdentity {
            observation_id: observation.into(),
            revision: Some(CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() }),
        },
        manifest_sha256: digest(observation).into(),
        source_scope_id: digest("waits"),
        stream,
        native_key: NativeRecordIdentity::Operational { source: "waits".into(), key: digest("task") },
        batch_id: batch_id(observation, stream).unwrap(),
        record_id: digest("row").into(),
        payload_sha256: digest("payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    };
    assert!(row.is_valid());
    row
}

/// What this engine never records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) enum Never {}

impl DiagnosticSource for Never {
    fn period(&self) -> DiagnosticPeriod {
        match *self {}
    }
}
impl DiagnosticReferences for Never {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::empty()
    }
}
/// How far a replica is behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Lag;
impl ReplicationMeasurement for Lag {
    fn accepts_identity(self, identity: &NativeRecordIdentity) -> bool {
        identity == &*TASK
    }
    fn accepts_empty_subject(self) -> bool {
        false
    }
    fn minimum_growth(self) -> u64 {
        1
    }
    fn change(self, _: &str, _: u64, _: u64) -> Message {
        self.verification()
    }
    fn verification(self) -> Message {
        culprit_model::message!("view.synthesis.verify")
    }
    fn missing(self) -> fn() -> Message {
        || Lag.verification()
    }
}

/// What the server said, and whether the request was still there when it was asked.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Answer {
    capture: DiagnosticCaptureRef,
    request_was_gone: bool,
    /// Whether it answers what was asked.
    pub(crate) fits: bool,
}

impl Answer {
    pub(crate) fn new(request_was_gone: bool) -> Self {
        Self { capture: evidence("answer").capture_ref(), request_was_gone, fits: true }
    }
}
impl DiagnosticReferences for Answer {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::empty()
    }
}
impl ReadAnswer for Answer {
    fn capture(&self) -> &DiagnosticCaptureRef {
        &self.capture
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) enum Question {
    /// About work that has to go on.
    Live,
    /// About what the server has recorded.
    Recorded,
}

impl ReadQuestion for Question {
    type Dataset = DatasetFields<Never>;
    fn admission_owner(&self) -> Option<EngineId> {
        Some(ENGINE)
    }
    fn contract(self) -> QuestionDefinition<Self::Dataset> {
        QuestionDefinition::Activity(ReadPolicy {
            order: self as usize,
            authority: ReadAuthority::Local,
            needs_same: SameAs::Run,
            source: ReadSource::Collection,
            needs_live_episode: self == Self::Live,
            prompt: None,
            missing_right: None,
            without_answer: |why| why,
        })
    }
    fn admit_before(self) -> Option<Self> {
        None
    }
}

/// A question together with the row that led to it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Asked(Question, pub(crate) DiagnosticEvidenceRef, CollectionTarget);

impl Asked {
    pub(crate) fn new(question: Question) -> Self {
        Self::about(question, "first")
    }

    /// The same question about the request that this observation shows.
    pub(crate) fn about(question: Question, observation: &str) -> Self {
        Self(question, evidence(observation), database())
    }
}
impl DiagnosticReferences for Asked {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.1)
    }
}
impl SelectedRead for Asked {
    type Dataset = Never;
    type Question = Question;
    type Scope = Never;
    fn question(&self) -> Question {
        self.0
    }
    fn basis(&self) -> &DiagnosticEvidenceRef {
        &self.1
    }
    fn target(&self) -> &CollectionTarget {
        &self.2
    }
    fn is_valid(&self) -> bool {
        self.1.is_valid()
    }
    fn selection_key(&self) -> Result<String> {
        Ok(format!("{:?}", self.0))
    }
    fn matches_activity_scope(&self, scope: &Never) -> bool {
        match *scope {}
    }
}
impl ReadFocus<Answer> for Asked {
    type Episode = Episode;
    const STAGE_LIMIT: usize = 2;
    fn observation_ordinal(&self) -> ObservationOrdinal {
        ObservationOrdinal::Initial
    }
    fn stage_key(&self, episode_id: &str) -> Result<String> {
        Ok(format!("{episode_id}/{:?}", self.0))
    }
    fn follows(&self, _: &SourceReadStages<Self, Answer>) -> bool {
        true
    }
    fn accepts_answer(&self, answer: &Answer) -> bool {
        answer.fits
    }
    fn shares_answer(&self, asked: &Self, _: &Answer) -> bool {
        self == asked
    }
    fn came_too_late(&self, answer: &Answer) -> bool {
        answer.request_was_gone
    }
    fn matches_prerequisite(&self, _: &Episode) -> bool {
        true
    }
    fn requires_latest_original(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub(crate) enum Signal {
    Waits,
    /// Only a later read shows it, for a request that a poll had seen.
    SeenByRead,
    /// Something that happened once.
    Moment,
    /// The same, and only its incident tells about it.
    LostMoment,
    /// A state that every complete read lists for as long as it lasts.
    Listed,
    /// A state that only two reads together show.
    Compared,
    /// A replica of the whole server that falls behind.
    Behind,
    /// The work of a statement, which is over after quiet hours.
    Work,
}
/// So long nothing may be seen of it.
pub(crate) const QUIET: std::time::Duration = std::time::Duration::from_secs(900);
/// The request in its poll. The two reads have different scopes.
pub(crate) static REQUEST: LazyLock<DiagnosticEvidenceRef> = LazyLock::new(|| DiagnosticEvidenceRef {
    source_scope_id: Digest::sha256(b"requests").into_string(),
    ..evidence("poll")
});
static FIRST: LazyLock<DiagnosticEvidenceRef> = LazyLock::new(|| evidence("first"));
static WHO: LazyLock<ActivityKey> = LazyLock::new(|| ActivityKey {
    session: NativeActivityIdentity { id: "42".into(), generation: "login".into() },
    request: None,
    transaction: None,
});
/// The row in which every read shows it.
pub(crate) static TASK: LazyLock<NativeRecordIdentity> = LazyLock::new(|| evidence("first").native_key);
/// It was at 10 before it fell behind.
static BEHIND: LazyLock<ReplicationPressureTrigger<Lag>> = LazyLock::new(|| {
    let point = |read, value| ReplicationPressurePoint { reference: evidence(read), value: Counter::new(value) };
    ReplicationPressureTrigger {
        gauge: Lag,
        binding: NativeIdentity::new("cluster"),
        subject: "replica".into(),
        database_writable: Some(true),
        baseline: point("before", 10),
        increase: point("rise", 20),
        confirmation: point("first", 30),
    }
});
impl DiagnosticReferences for Signal {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::empty()
    }
}
impl RevisionSignal for Signal {
    type Gauge = Lag;
    fn recovery_basis(&self) -> RecoveryBasis<'_, Lag> {
        match self {
            Self::Waits => RecoveryBasis::Population { quiet_for: std::time::Duration::ZERO, whole_at: Some(3) },
            Self::SeenByRead => RecoveryBasis::Population { quiet_for: QUIET, whole_at: None },
            Self::Moment | Self::LostMoment => RecoveryBasis::PointOnly,
            Self::Listed => RecoveryBasis::Listed(&TASK),
            Self::Compared => RecoveryBasis::Compared,
            Self::Behind => RecoveryBasis::Replication(&BEHIND),
            Self::Work => RecoveryBasis::QuietHours,
        }
    }
    fn after_restart(&self) -> Option<AfterRestart> {
        match self {
            Self::Waits | Self::SeenByRead => Some(AfterRestart::Over),
            Self::Listed | Self::Compared | Self::Behind | Self::Work => Some(AfterRestart::GoesOn),
            Self::Moment | Self::LostMoment => None,
        }
    }
    fn seen_by_read(&self) -> Option<SeenByRead<'_>> {
        matches!(self, Self::SeenByRead).then(|| SeenByRead {
            request: &REQUEST,
            row: &FIRST,
            key: &WHO,
            waited: None,
            observed_at: "2026-10-01T10:00:00Z",
        })
    }
    fn follows_a_session(&self) -> bool {
        false
    }
    fn old_moment(&self) -> Option<OldMoment> {
        match self {
            Self::Moment => Some(OldMoment::ShownElsewhere(())),
            Self::LostMoment => Some(OldMoment::OnlyInAnIncident),
            Self::Waits | Self::SeenByRead | Self::Listed | Self::Compared | Self::Behind | Self::Work => None,
        }
    }
    fn failed_run(&self) -> Option<&'static str> {
        matches!(self, Self::Moment).then_some("jobs")
    }
    fn original_identity(&self) -> Option<&NativeRecordIdentity> {
        matches!(self, Self::Waits | Self::Listed | Self::Compared).then_some(&*TASK)
    }
    fn original_span(&self) -> Option<OriginalSpan<'_>> {
        match self {
            Self::Listed | Self::Compared => Some(OriginalSpan::Current),
            Self::Moment => Some(OriginalSpan::Historical),
            Self::Waits | Self::SeenByRead | Self::LostMoment | Self::Behind | Self::Work => None,
        }
    }
    fn key(&self) -> Result<String> {
        Ok(Digest::sha256(b"waits").into_string())
    }
    fn statement(&self) -> Option<&StatementId> {
        None
    }
    fn opened_by(&self) -> &'static str {
        "MadeUp"
    }
    fn trouble_of(&self) -> TroubleOf {
        if matches!(self, Self::Behind) { TroubleOf::Server } else { TroubleOf::Database }
    }
    fn is_same_trouble(&self, other: &Self) -> bool {
        self == other
    }
}

/// The analysis has its own evidence.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Analysis(DiagnosticEvidenceRef);

impl NativeAnswer for Analysis {
    fn inputs(&self) -> DiagnosticInputs<'_> {
        DiagnosticInputs::from_observation(&self.0, &[])
    }
    fn roles_are_valid(&self) -> bool {
        true
    }
    fn came_in_time(&self) -> bool {
        true
    }
}

pub(crate) type Report = DiagnosticReport<(), Analysis>;
pub(crate) fn report(row: DiagnosticEvidenceRef) -> Report {
    Analysis(row).into()
}

impl RevisionReport<Signal> for Report {
    fn evidence(&self) -> &DiagnosticEvidenceRef {
        Self::evidence(self)
    }
    fn origin_for(&self, _: &Signal) -> Option<ReportOrigin> {
        Some(if matches!(self, Self::Native(_)) { ReportOrigin::Analysis } else { ReportOrigin::Original })
    }
}

/// Nothing is asked with it here.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub(crate) enum Intent {}

impl DiagnosticReferences for Intent {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::empty()
    }
}
impl FocusIntent for Intent {
    type Episode = Episode;
    fn is_valid(&self) -> bool {
        match *self {}
    }
    fn target(&self) -> &CollectionTarget {
        match *self {}
    }
    fn accepts_episode(&self, _: &Episode) -> bool {
        match *self {}
    }
    fn accepts_outcome(&self, _: &Episode, _: &DiagnosticInvestigationOutcome) -> bool {
        match *self {}
    }
    fn shared_owner(&self) -> Option<&DiagnosticEvidenceRef> {
        match *self {}
    }
    fn finding(&self, _: Option<u32>) -> Option<Message> {
        match *self {}
    }
    fn recorded_recipe(&self) -> (&str, u32) {
        match *self {}
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(transparent)]
pub(crate) struct Episode(pub(crate) HistoryOf<Self>);

impl crate::CheckpointEpisode for Episode {
    const CONTROLLER_VERSION: u32 = 1;
    fn checkpoint_identity(&self) -> Option<(&str, &CollectionTarget)> {
        // What was lost at that moment is still to be asked.
        let owes_question = matches!(self.0.signal, Signal::LostMoment);
        self.0.retained_in_checkpoint(owes_question).then_some((&self.0.id, &self.0.scope.target))
    }
    fn visit_checkpoint_originals<'a>(&'a self, _: &mut RevisionEvidence<'a>) -> Result<()> {
        Ok(())
    }
}
impl RevisionEpisode for Episode {
    type Intent = Intent;
    const MAX_INPUTS: usize = 8;
    type Source = Never;
    type Signal = Signal;
    type Report = Report;
    type Focus = Asked;
    type Answer = Answer;
    fn is_valid(&self) -> bool {
        true
    }
    fn from_history(history: HistoryOf<Self>) -> Result<Self> {
        Ok(Self(history))
    }
    fn history(&self) -> &HistoryOf<Self> {
        &self.0
    }
    fn history_mut(&mut self) -> &mut HistoryOf<Self> {
        &mut self.0
    }
    fn accepts_read_transition(&self, next: &Self) -> bool {
        let progress = |episode| ReadProgress::<Asked, Answer> { question: EpisodeQuestion::Primary, episode };
        progress(self).accepts_transition(&progress(next))
    }
    fn has_reusable_context(&self, _: &Asked) -> bool {
        false
    }
}
