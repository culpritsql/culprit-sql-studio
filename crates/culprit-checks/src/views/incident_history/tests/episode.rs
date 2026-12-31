//! An episode of an engine that keeps a waiting session as its evidence and asks no follow-up questions of its own.
use crate::views::incident_history::{Guidance, NativeLinks, ReportedEpisode};
use culprit_check_kit::test_support::profile::ID;
use culprit_model::{
    ActivityKey, ComponentVersion, DatabaseIdentity, EngineId, MeasurementScope, NativeActivityIdentity, Result,
    UtcInstant, i18n::Message, message, plan::digest, workload::family::StatementId,
};
use culprit_protocol::{
    ActivityPopulation, CheckpointEpisode, CollectionBudget, CollectionTarget, DatasetFields, DiagnosticEvidenceRef,
    NativeRecordIdentity, REPRESENTATION_VERSION, SourcePartition, TelemetryStream, batch_id,
    diagnostic_revision::{
        AfterRestart, DiagnosticInvestigationOutcome, DiagnosticReferences, DiagnosticRevision, EpisodeHistory,
        FocusIntent, HistoryOf, InputPositions, OldMoment, OriginalSpan, PublishedAdmission, PublishedExecution,
        PublishedInvestigation, PublishedLineage, PublishedRevision, RecoveryBasis, ReportOrigin, RevisionEpisode,
        RevisionEvidence, RevisionReport, RevisionSignal, TroubleOf, WithheldPart,
    },
    diagnostic_scope::{DiagnosticPeriod, DiagnosticPopulation, DiagnosticScope, DiagnosticSource},
    own_focus::SeenByRead,
    replication_pressure::ReplicationMeasurement,
    source_read::{
        ObservationOrdinal, QuestionDefinition, ReadAnswer, ReadFocus, ReadQuestion, SelectedRead, SourceReadStages,
    },
};
use serde::Serialize;

pub(super) type Revision = DiagnosticRevision<Episode, Question>;

/// What this engine never records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(super) enum Never {}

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
impl ReplicationMeasurement for Never {
    fn accepts_identity(self, _: &NativeRecordIdentity) -> bool {
        match self {}
    }
    fn accepts_empty_subject(self) -> bool {
        match self {}
    }
    fn minimum_growth(self) -> u64 {
        match self {}
    }
    fn change(self, _: &str, _: u64, _: u64) -> Message {
        match self {}
    }
    fn verification(self) -> Message {
        match self {}
    }
    fn missing(self) -> fn() -> Message {
        match self {}
    }
}
impl ReadQuestion for Never {
    type Dataset = DatasetFields<Never>;
    fn admission_owner(&self) -> Option<EngineId> {
        match *self {}
    }
    fn contract(self) -> QuestionDefinition<Self::Dataset> {
        match self {}
    }
    fn admit_before(self) -> Option<Self> {
        match self {}
    }
}
impl SelectedRead for Never {
    type Dataset = Never;
    type Question = Never;
    type Scope = Never;
    fn question(&self) -> Never {
        *self
    }
    fn basis(&self) -> &DiagnosticEvidenceRef {
        match *self {}
    }
    fn target(&self) -> &CollectionTarget {
        match *self {}
    }
    fn is_valid(&self) -> bool {
        match *self {}
    }
    fn selection_key(&self) -> Result<String> {
        match *self {}
    }
    fn matches_activity_scope(&self, _: &Never) -> bool {
        match *self {}
    }
}
impl ReadAnswer for Never {
    fn capture(&self) -> &culprit_protocol::DiagnosticCaptureRef {
        match *self {}
    }
}
impl ReadFocus<Never> for Never {
    type Episode = Episode;
    const STAGE_LIMIT: usize = 0;
    fn observation_ordinal(&self) -> ObservationOrdinal {
        match *self {}
    }
    fn stage_key(&self, _: &str) -> Result<String> {
        match *self {}
    }
    fn follows(&self, _: &SourceReadStages<Self, Never>) -> bool {
        match *self {}
    }
    fn accepts_answer(&self, _: &Never) -> bool {
        match *self {}
    }
    fn shares_answer(&self, _: &Self, _: &Never) -> bool {
        match *self {}
    }
    fn came_too_late(&self, _: &Never) -> bool {
        match *self {}
    }
    fn matches_prerequisite(&self, _: &Episode) -> bool {
        match *self {}
    }
    fn requires_latest_original(&self) -> bool {
        match *self {}
    }
}

/// A session that waits.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub(super) struct Waits {
    /// What its engine knows if the server no longer lists the session.
    pub(super) unlisted: Vec<Message>,
}

impl DiagnosticReferences for Waits {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::empty()
    }
}
impl RevisionSignal for Waits {
    type Gauge = Never;
    fn recovery_basis(&self) -> RecoveryBasis<'_, Never> {
        RecoveryBasis::Population { quiet_for: std::time::Duration::ZERO, whole_at: None }
    }
    fn after_restart(&self) -> Option<AfterRestart> {
        Some(AfterRestart::Over)
    }
    fn seen_by_read(&self) -> Option<SeenByRead<'_>> {
        None
    }
    fn follows_a_session(&self) -> bool {
        true
    }
    fn old_moment(&self) -> Option<OldMoment> {
        None
    }
    fn failed_run(&self) -> Option<&'static str> {
        None
    }
    fn original_identity(&self) -> Option<&NativeRecordIdentity> {
        None
    }
    fn original_span(&self) -> Option<OriginalSpan<'_>> {
        None
    }
    fn key(&self) -> Result<String> {
        Ok("waits".into())
    }
    fn statement(&self) -> Option<&StatementId> {
        None
    }
    fn opened_by(&self) -> &'static str {
        "MadeUp"
    }
    fn trouble_of(&self) -> TroubleOf {
        TroubleOf::Database
    }
    fn is_same_trouble(&self, other: &Self) -> bool {
        self == other
    }
}

/// The analysis has its own evidence.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub(super) struct Report(pub(super) DiagnosticEvidenceRef);

impl DiagnosticReferences for Report {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.0)
    }
}
impl RevisionReport<Waits> for Report {
    fn evidence(&self) -> &DiagnosticEvidenceRef {
        &self.0
    }
    fn origin_for(&self, _: &Waits) -> Option<ReportOrigin> {
        Some(ReportOrigin::Analysis)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(super) struct Question {
    pub(super) recipe: String,
    target: CollectionTarget,
}

impl Question {
    pub(super) fn new(recipe: &str) -> Self {
        Self { recipe: recipe.into(), target: database() }
    }
}
impl DiagnosticReferences for Question {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::empty()
    }
}
impl FocusIntent for Question {
    type Episode = Episode;
    fn is_valid(&self) -> bool {
        true
    }
    fn target(&self) -> &CollectionTarget {
        &self.target
    }
    fn accepts_episode(&self, _: &Episode) -> bool {
        true
    }
    fn accepts_outcome(&self, _: &Episode, _: &DiagnosticInvestigationOutcome) -> bool {
        true
    }
    fn shared_owner(&self) -> Option<&DiagnosticEvidenceRef> {
        None
    }
    fn finding(&self, _: Option<u32>) -> Option<Message> {
        None
    }
    fn recorded_recipe(&self) -> (&str, u32) {
        (&self.recipe, 3)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(transparent)]
pub(super) struct Episode(pub(super) HistoryOf<Self>);

impl CheckpointEpisode for Episode {
    const CONTROLLER_VERSION: u32 = 1;
    fn checkpoint_identity(&self) -> Option<(&str, &CollectionTarget)> {
        Some((&self.0.id, &self.0.scope.target))
    }
    fn visit_checkpoint_originals<'a>(&'a self, _: &mut RevisionEvidence<'a>) -> Result<()> {
        Ok(())
    }
}
impl RevisionEpisode for Episode {
    type Intent = Question;
    const MAX_INPUTS: usize = 8;
    type Source = Never;
    type Signal = Waits;
    type Report = Report;
    type Focus = Never;
    type Answer = Never;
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
    fn accepts_read_transition(&self, _: &Self) -> bool {
        true
    }
    fn has_reusable_context(&self, focus: &Never) -> bool {
        match *focus {}
    }
}
impl ReportedEpisode for Episode {
    fn unlisted(&self) -> Vec<Message> {
        self.0.signal.unlisted.clone()
    }
    fn native_links(&self) -> NativeLinks<'_> {
        NativeLinks { baselines: Vec::new(), replication: None, reused: Vec::new(), followups: Vec::new() }
    }
    fn native_guidance(&self) -> Guidance {
        Guidance {
            condition: message!("view.incident_history.title"),
            next_step: None,
            signal_reasons: Vec::new(),
            read_reasons: Vec::new(),
        }
    }
    fn missing_right(question: &Question) -> Option<Message> {
        (question.recipe != "needs-nothing").then(missing_right)
    }
}

/// What the archive shows everybody of a revision.
pub(super) type Published = PublishedRevision<Never, Waits, Report, (), ()>;

pub(super) fn published(revision: &Revision) -> Published {
    let history = &revision.episode.0;
    let investigation = revision.investigation.as_deref().map(|event| PublishedInvestigation {
        key: event.key().unwrap(),
        lineage: PublishedLineage {
            intent_key: digest(b"question"),
            episode_id: history.id.clone(),
            episode_revision: history.revision,
            recipe_id: event.intent.recipe.clone(),
            recipe_version: 3,
            budget: CollectionBudget::default(),
            component: ComponentVersion { component: "collector".into(), version: None, revision: None },
            admission: PublishedAdmission::Measured {
                qualification_key: digest(b"trial"),
                cost_evidence: Box::new(waiting_in("trial")),
            },
            execution: PublishedExecution::Database,
        },
        attempt: event.attempt.clone(),
        source_work: event.source_work,
        outcome: event.outcome.clone(),
        asked_from: InputPositions::default(),
        withheld: vec![WithheldPart::Focus, WithheldPart::Scope, WithheldPart::Trial],
    });
    PublishedRevision {
        id: revision.id.clone(),
        controller_version: revision.controller_version,
        episode: history.with_questions(Vec::new()),
        previous_revision: revision.previous_revision,
        inputs: revision.inputs.clone(),
        analyzed_at: revision.analyzed_at.clone(),
        investigation: investigation.map(Box::new),
    }
}

/// What a login of this engine needs for its questions.
pub(super) fn missing_right() -> Message {
    message!("view.incident_history.summary", count = "1")
}

fn database() -> CollectionTarget {
    DatabaseIdentity::server(ID, "orders", "db.invalid", 1000, None).into()
}

/// The row of a capture that this key names.
pub(super) fn reference(
    capture: &str,
    stream: TelemetryStream,
    native_key: NativeRecordIdentity,
) -> DiagnosticEvidenceRef {
    DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: crate::views::activity_fixture::capture(capture),
        manifest_sha256: digest(capture.as_bytes()).into(),
        source_scope_id: digest(b"scope"),
        stream,
        native_key,
        batch_id: batch_id(capture, stream).unwrap(),
        record_id: digest(b"row").into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    }
}

/// A capture that saw the session wait.
pub(super) fn waiting_in(capture: &str) -> DiagnosticEvidenceRef {
    let identity = |id: &str| NativeActivityIdentity { id: id.into(), generation: "first".into() };
    let key = ActivityKey { session: identity("7"), request: Some(identity("0")), transaction: None };
    reference(capture, TelemetryStream::ActivityObservations, NativeRecordIdentity::Activity(key))
}

pub(super) fn at(second: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2026-10-11T12:00:{second:02}Z")).unwrap()
}

/// The wait as it was first seen.
pub(super) fn opened() -> Revision {
    opened_as(Waits::default())
}

pub(super) fn opened_as(signal: Waits) -> Revision {
    let scope = DiagnosticScope {
        target: database(),
        partition: SourcePartition::Target,
        source: "activity".into(),
        population: DiagnosticPopulation::Activity { population: ActivityPopulation::ClientBackends },
        measurement_scope: MeasurementScope::Database,
        native_epoch: Some("started".into()),
        only_writer: false,
        hidden_start: None,
    };
    let history = EpisodeHistory::start(scope, signal, at(0), waiting_in("first")).unwrap();
    DiagnosticRevision::between(None, Episode(history), at(1).as_str()).unwrap().unwrap()
}

/// The same wait after this change to what is known about it.
pub(super) fn after(before: &Revision, change: impl FnOnce(&mut HistoryOf<Episode>)) -> Revision {
    let mut next = before.episode.clone();
    change(&mut next.0);
    DiagnosticRevision::between(Some(&before.episode), next, at(2).as_str()).unwrap().unwrap()
}
