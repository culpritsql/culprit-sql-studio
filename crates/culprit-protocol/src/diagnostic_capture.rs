//! Durable diagnostic frames. The analysis owner qualifies scopes and decides which episodes can be retained.
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{Result, SharedResourceIdentity, SharedResourceKind, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_DIAGNOSTIC_EPISODES, NativeReadContext,
    SourcePartition,
    blocking::{PollWatch, PollWatches},
    capture_digest, capture_id,
    diagnostic_revision::{EndedStatement, Recorded, RevisionEvidence, are_valid},
    invalid_page,
    replication_pressure::ReplicationPressurePoint,
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DiagnosticLifecycle {
    Active,
    Uncertain,
    Resolved,
    /// Nobody reads its database any more. Whether the trouble is over isn't known, and nobody will find out.
    NoLongerObserved,
    /// Each further step of it broke one of Culprit's own rules, so nobody follows it any more. Whether the trouble is
    /// over isn't known. If it goes on, it opens a new incident.
    NotFollowed,
    /// It was a single moment, such as a job that failed, so it was over before anybody read about it.
    Happened,
}
impl DiagnosticLifecycle {
    /// In the order of the type. The warehouse's views only show an incident whose state is in this list.
    pub const ALL: [Self; 6] =
        [Self::Active, Self::Uncertain, Self::Resolved, Self::NoLongerObserved, Self::NotFollowed, Self::Happened];

    /// Nobody can say whether the trouble is over. It is only that nothing more will be known about it here.
    pub fn ended_without_proof(self) -> bool {
        matches!(self, Self::NoLongerObserved | Self::NotFollowed)
    }

    /// It has no length, only a time at which it happened.
    pub fn is_moment(self) -> bool {
        self == Self::Happened
    }

    /// Nothing that is read later belongs to this incident. Only quiet hours can turn out to be a pause.
    pub fn has_ended(self) -> bool {
        matches!(self, Self::Resolved | Self::Happened) || self.ended_without_proof()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DiagnosticAnalysisStatus {
    Pending,
    Deferred,
    Collecting,
    Partial,
    Analyzed,
    /// The original event is the whole classification. Its follow-up reads keep their own results.
    Recorded,
    Unresolved,
}
impl DiagnosticAnalysisStatus {
    pub fn needs_work(self) -> bool {
        self.has_no_answer_yet() || self == Self::Partial
    }

    /// Whether its question waits or runs. A reader isn't told which of the two, because that changes within seconds.
    pub fn has_no_answer_yet(self) -> bool {
        matches!(self, Self::Pending | Self::Deferred | Self::Collecting)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model)]
pub enum DiagnosticInputQualification<Source> {
    Qualified { source: Source },
    Ineligible { reason: DiagnosticInputIneligibility },
}
impl<Source> DiagnosticInputQualification<Source> {
    pub fn source(self) -> Option<Source> {
        match self {
            Self::Qualified { source } => Some(source),
            Self::Ineligible { .. } => None,
        }
    }
    pub fn explanation(&self) -> String {
        match self {
            Self::Qualified { .. } => culprit_model::t!("view.incident_input.qualified"),
            Self::Ineligible { reason } => match reason {
                DiagnosticInputIneligibility::OriginalSourceUnavailable => {
                    culprit_model::t!("view.incident_input.original_unavailable")
                }
                DiagnosticInputIneligibility::SharedOwnershipUnavailable => {
                    culprit_model::t!("view.incident_input.shared_unavailable")
                }
                DiagnosticInputIneligibility::SharedOwnerMismatch => {
                    culprit_model::t!("view.incident_input.shared_mismatch")
                }
                DiagnosticInputIneligibility::NativeEpochUnavailable => {
                    culprit_model::t!("view.incident_input.epoch_unavailable")
                }
                DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable => {
                    culprit_model::t!("view.incident_input.read_owner_unavailable")
                }
                DiagnosticInputIneligibility::HistoricalNamespaceUnavailable => {
                    culprit_model::t!("view.incident_input.history_namespace_unavailable")
                }
                DiagnosticInputIneligibility::UnsupportedSource => culprit_model::t!("view.incident_input.unsupported"),
                DiagnosticInputIneligibility::InvalidSource => culprit_model::t!("view.incident_input.invalid"),
            },
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DiagnosticInputIneligibility {
    OriginalSourceUnavailable,
    SharedOwnershipUnavailable,
    SharedOwnerMismatch,
    NativeEpochUnavailable,
    DatabaseReadOwnerUnavailable,
    HistoricalNamespaceUnavailable,
    UnsupportedSource,
    InvalidSource,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DiagnosticRecoveryProof {
    CompleteScope {
        capture: DiagnosticCaptureRef,
    },
    ObservedHealthySubject {
        observation: Box<DiagnosticEvidenceRef>,
        /// The row of the read before, if only both together show that it's over.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        compared_with: Option<Box<DiagnosticEvidenceRef>>,
        capture: DiagnosticCaptureRef,
        observed_at: culprit_model::UtcInstant,
    },
    ReplicationGaugeReturned {
        capture: DiagnosticCaptureRef,
        observed_at: culprit_model::UtcInstant,
        point: Box<ReplicationPressurePoint>,
    },
    /// The statement needed little of several complete hours. The capture is the one of the last hour.
    QuietHours {
        capture: DiagnosticCaptureRef,
        /// When the first of them started.
        since: culprit_model::UtcInstant,
        /// When the last of them ended.
        until: culprit_model::UtcInstant,
    },
    /// The database was restored or made anew, so its queries have other IDs now, and nobody can follow the statement.
    HistoryReplaced {
        /// Of the first hour with the new IDs that was read.
        capture: DiagnosticCaptureRef,
        /// When this hour ended.
        at: culprit_model::UtcInstant,
    },
    /// The server was started again after the trouble was last seen, and the trouble lived in the process before. The
    /// capture can be one of another source of the same server.
    ServerRestarted {
        /// The first read of the new process.
        capture: DiagnosticCaptureRef,
        /// When the new process started, as the server says it.
        at: culprit_model::UtcInstant,
    },
    /// Another copy of the database takes its writes now, and the trouble lived in the server of the copy before. Nobody
    /// knows when exactly it took over, and its own server can have run long before.
    AnotherCopyTookOver {
        /// The first read of the copy that took over. The collector began it after the trouble was last seen.
        capture: DiagnosticCaptureRef,
        /// When this read was made, by the clock of the copy that took over.
        observed_at: culprit_model::UtcInstant,
    },
    /// The trouble isn't over. The incident of another target tells of it from now on, and `goes_on_in` names that one.
    GoesOnAtTheServer {
        /// This read still showed the trouble, and the other incident was open by then.
        capture: DiagnosticCaptureRef,
        observed_at: culprit_model::UtcInstant,
    },
}
impl DiagnosticRecoveryProof {
    pub fn capture(&self) -> &DiagnosticCaptureRef {
        match self {
            Self::CompleteScope { capture }
            | Self::ObservedHealthySubject { capture, .. }
            | Self::ReplicationGaugeReturned { capture, .. }
            | Self::QuietHours { capture, .. }
            | Self::HistoryReplaced { capture, .. }
            | Self::ServerRestarted { capture, .. }
            | Self::AnotherCopyTookOver { capture, .. }
            | Self::GoesOnAtTheServer { capture, .. } => capture,
        }
    }
    /// Whether the trouble ended with the process that it lived in. The header of any read of the new process shows that,
    /// whatever the read is about.
    pub fn is_by_new_process(&self) -> bool {
        matches!(self, Self::ServerRestarted { .. } | Self::AnotherCopyTookOver { .. })
    }
    pub fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        match self {
            Self::ObservedHealthySubject { observation, .. } => Some(observation),
            Self::ReplicationGaugeReturned { point, .. } => Some(&point.reference),
            _ => None,
        }
    }
    pub fn compared_with(&self) -> Option<&DiagnosticEvidenceRef> {
        if let Self::ObservedHealthySubject { compared_with, .. } = self { compared_with.as_deref() } else { None }
    }
    /// A positive observation cannot also witness its own disappearance, even under a different manifest. `spans` says
    /// whether a capture with this scope ID can belong to the incident.
    pub(crate) fn qualifies(&self, original: &DiagnosticEvidenceRef, spans: impl FnOnce(&str) -> bool) -> bool {
        let capture = self.capture();
        if !original.is_valid() || !capture.is_valid() || capture.capture == original.capture {
            return false;
        }
        if self.is_by_new_process() {
            return true;
        }
        if !spans(&capture.source_scope_id) {
            return false;
        }
        match self {
            Self::CompleteScope { .. }
            | Self::HistoryReplaced { .. }
            | Self::ServerRestarted { .. }
            | Self::AnotherCopyTookOver { .. }
            | Self::GoesOnAtTheServer { .. } => true,
            Self::QuietHours { since, until, .. } => since < until,
            Self::ObservedHealthySubject { observation, compared_with, .. } => {
                observation.is_valid()
                    && observation.belongs_to(capture)
                    && match compared_with {
                        None => observation.native_key == original.native_key,
                        // Whoever compared the two rows knows whose they are. One row can have several subjects.
                        Some(before) => before.is_valid() && before.capture != capture.capture,
                    }
            }
            Self::ReplicationGaugeReturned { point, .. } => {
                point.reference.is_valid() && point.reference.belongs_to(capture)
            }
        }
    }
}

impl SourcePartition {
    /// A shared resource must be the same member that served the read.
    /// A database target alone never establishes which process read the data.
    pub fn diagnostic_member(
        &self,
        target: &CollectionTarget,
        accepts: impl FnOnce(SharedResourceKind) -> bool,
    ) -> std::result::Result<&SharedResourceIdentity, DiagnosticInputIneligibility> {
        use DiagnosticInputIneligibility as Issue;
        if !self.is_valid_for(target) {
            return Err(Issue::InvalidSource);
        }
        let unavailable = match target {
            CollectionTarget::Shared(_) => Issue::SharedOwnershipUnavailable,
            CollectionTarget::Database(_) => Issue::DatabaseReadOwnerUnavailable,
            CollectionTarget::ConfiguredConnection(_) => return Err(Issue::UnsupportedSource),
        };
        let Self::InstanceLocal { member: Some(member), epoch } = self else {
            return Err(unavailable);
        };
        let owner = match target {
            CollectionTarget::Shared(owner) => owner,
            _ => member,
        };
        if !accepts(owner.kind) {
            return Err(unavailable);
        }
        if owner != member {
            return Err(Issue::SharedOwnerMismatch);
        }
        epoch.as_ref().map(|_| member).ok_or(Issue::NativeEpochUnavailable)
    }
}

/// The numbers of a query history name their database, but only the header of the read says who served them.
pub fn qualify_history_reader(
    target: &CollectionTarget,
    reader: Option<&NativeReadContext>,
) -> std::result::Result<(), DiagnosticInputIneligibility> {
    if reader.is_some_and(|reader| reader.names_its_database() && reader.target == *target) {
        return Ok(());
    }
    Err(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable)
}

/// A diagnostic owner derives a stable identity from its authenticated native scope.
pub trait DiagnosticScopeKey: PartialEq {
    fn scope_key(&self) -> Result<String>;
    /// Whether both are the same owner. What a poll found out about it besides can differ all the same.
    fn names_the_same(&self, other: &Self) -> bool;
}

/// Why the diagnosis of a sample has no findings, or not all of them. The sample itself stays in the archive.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DiagnosisRefusal {
    /// The server's clock was behind the last sighting of an ongoing incident.
    ClockWentBack,
    /// The archive has lost earlier evidence that this sample continues, so the sample can't be compared with it.
    HistoryMissing,
    /// The content broke a rule of the analysis.
    Content { rule: Option<String> },
    /// The sample was read as an answer, but it no longer fits what its question was asked about. The question ends, and
    /// its incident keeps what was found.
    Answer { rule: Option<String> },
    /// The capture is damaged and stays in quarantine under this rule, so nobody can diagnose it. No incident changes.
    Quarantined { rule: Option<String> },
    /// One follow-up question couldn't be planned. The incidents keep their answers, and the other questions are asked.
    Question { question: String, rule: Option<String> },
    /// The next step of one incident couldn't be planned. It keeps what was found, and the other incidents go on.
    Incident { incident: String, rule: Option<String> },
    /// The sample couldn't open one incident, or couldn't bring it up to date. An open one stays as it was, and the other
    /// incidents of the sample go on.
    Unfollowed {
        incident: String,
        /// The kind of its trouble, by the name of its trigger. It never says anything about the database.
        opened_by: String,
        rule: Option<String>,
    },
    /// The saved incidents or the steps of this sample take so much that there was no room for the step of this one. An
    /// open incident stays as it was, and a new one doesn't open. That says nothing against the incident, so the next
    /// sample tries again for as long as it takes.
    NoRoom {
        incident: String,
        /// As for one whose step broke a rule.
        opened_by: String,
    },
    /// The saved incidents had no room left, and this one had to go while the server was being asked about it. Nobody
    /// uses that answer. What was found before stays in the archive.
    Forgotten {
        incident: String,
        /// As for one that didn't take the sample.
        opened_by: String,
    },
    /// Too many servers have this database. What the last polls of one of them had seen is lost, although it is probably
    /// still polled. An incident there that takes two polls can open late, or end late.
    ServerForgotten,
}

impl DiagnosisRefusal {
    pub fn unfollowed(incident: String, opened_by: &str, error: &culprit_model::Error) -> Self {
        Self::Unfollowed { incident, opened_by: opened_by.to_owned(), rule: Self::rule_of(error) }
    }

    /// The rule that this error is about.
    pub fn rule_of(error: &culprit_model::Error) -> Option<String> {
        error.diagnostic().and_then(|diagnostic| diagnostic.locator()).map(|place| place.to_string())
    }

    /// A stable name for logs and metrics.
    pub fn reason(&self) -> &str {
        match self {
            Self::ClockWentBack => "clock-went-back",
            Self::HistoryMissing => "history-missing",
            Self::Content { rule } => rule.as_deref().unwrap_or("unknown"),
            Self::Answer { .. } => "answer-does-not-fit",
            Self::Quarantined { .. } => "capture-quarantined",
            Self::Question { question, .. } => question,
            Self::Incident { .. } => "incident-not-planned",
            Self::Unfollowed { .. } => "incident-not-followed",
            Self::NoRoom { .. } => "incident-without-room",
            Self::Forgotten { .. } => "incident-forgotten",
            Self::ServerForgotten => "server-forgotten",
        }
    }

    /// The rule that the content, the answer, the capture, the question or the incident broke.
    pub fn rule(&self) -> Option<&str> {
        match self {
            Self::Content { rule }
            | Self::Answer { rule }
            | Self::Quarantined { rule }
            | Self::Question { rule, .. }
            | Self::Incident { rule, .. }
            | Self::Unfollowed { rule, .. } => rule.as_deref(),
            Self::ClockWentBack
            | Self::HistoryMissing
            | Self::NoRoom { .. }
            | Self::Forgotten { .. }
            | Self::ServerForgotten => None,
        }
    }

    /// Nothing of the sample was used. Any other refusal costs only one question or one step of one incident.
    pub fn loses_sample(&self) -> bool {
        match self {
            Self::ClockWentBack
            | Self::HistoryMissing
            | Self::Content { .. }
            | Self::Answer { .. }
            | Self::Quarantined { .. } => true,
            Self::Question { .. }
            | Self::Incident { .. }
            | Self::Unfollowed { .. }
            | Self::NoRoom { .. }
            | Self::Forgotten { .. }
            | Self::ServerForgotten => false,
        }
    }

    /// The question of the sample can't be proven from what it was asked about, so the diagnosis only ends it and names
    /// nothing of either.
    pub fn leaves_question_unproven(&self) -> bool {
        match self {
            Self::HistoryMissing | Self::Answer { .. } => true,
            Self::ClockWentBack
            | Self::Content { .. }
            | Self::Quarantined { .. }
            | Self::Question { .. }
            | Self::Incident { .. }
            | Self::Unfollowed { .. }
            | Self::NoRoom { .. }
            | Self::Forgotten { .. }
            | Self::ServerForgotten => false,
        }
    }

    /// What kind of trouble the incident is about that didn't take its step or had to go.
    pub fn opened_by(&self) -> Option<&str> {
        match self {
            Self::Unfollowed { opened_by, .. } | Self::NoRoom { opened_by, .. } | Self::Forgotten { opened_by, .. } => {
                Some(opened_by)
            }
            Self::ClockWentBack
            | Self::HistoryMissing
            | Self::Content { .. }
            | Self::Answer { .. }
            | Self::Quarantined { .. }
            | Self::Question { .. }
            | Self::Incident { .. }
            | Self::ServerForgotten => None,
        }
    }

    /// Whether the sample misses the step of an incident because this would break a rule.
    pub fn is_unfollowed(&self) -> bool {
        matches!(self, Self::Unfollowed { .. })
    }

    /// The incident whose step the sample misses, for whatever reason.
    pub fn missed_incident(&self) -> Option<&str> {
        match self {
            Self::Unfollowed { incident, .. } | Self::NoRoom { incident, .. } => Some(incident),
            Self::ClockWentBack
            | Self::HistoryMissing
            | Self::Content { .. }
            | Self::Answer { .. }
            | Self::Quarantined { .. }
            | Self::Question { .. }
            | Self::Incident { .. }
            | Self::Forgotten { .. }
            | Self::ServerForgotten => None,
        }
    }

    pub fn cause(&self) -> RefusalCause {
        RefusalCause {
            reason: self.reason().to_owned(),
            rule: self.rule().map(str::to_owned),
            opened_by: self.opened_by().map(str::to_owned),
        }
    }
}

/// What a collector counts refusals by for as long as it runs. There are only as many as Culprit has questions, rules
/// and kinds of incidents. The incident itself isn't part of it, because new ones never stop coming.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RefusalCause {
    reason: String,
    rule: Option<String>,
    opened_by: Option<String>,
}

impl RefusalCause {
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

const NAMED_FOR_A_CAUSE: usize = 32;

/// What the header of a diagnosis says of all that it is missing. The header has a fixed size, and a storm can leave
/// out more incidents than fit there. So it names the first ones for each cause.
pub fn named_refusals(refusals: &BTreeSet<DiagnosisRefusal>) -> BTreeSet<DiagnosisRefusal> {
    let mut named = BTreeMap::<_, usize>::new();
    let is_named = |refusal: &&DiagnosisRefusal| {
        let of_its_cause = named.entry(refusal.cause()).or_default();
        *of_its_cause += 1;
        *of_its_cause <= NAMED_FOR_A_CAUSE
    };
    refusals.iter().filter(is_named).cloned().collect()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DiagnosticCaptureDescription<Scope> {
    pub controller_version: u32,
    pub parent: DiagnosticCaptureRef,
    pub step_id: String,
    /// Analysis time on the collector; native observation clocks remain in referenced evidence.
    pub analyzed_at: culprit_model::UtcInstant,
    pub records: u32,
    pub checkpoint_records: u32,
    /// Private recovery bindings for every native scope referenced by this update, including older epochs.
    /// Warehouse projections expose only these keys; exact native identities remain authenticated here. They only say who
    /// it is. What the poll that opened an incident found out besides is in that incident, because several can have one key.
    pub scope_bindings: BTreeMap<String, Scope>,
    /// What this diagnosis is missing, as [`named_refusals`] shortens it.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    #[ts(as = "Option<BTreeSet<DiagnosisRefusal>>", optional)]
    pub refusals: BTreeSet<DiagnosisRefusal>,
}
impl<Scope: DiagnosticScopeKey> DiagnosticCaptureDescription<Scope> {
    pub fn accepts_scope(&self, scope: &Scope) -> bool {
        let bound = scope.scope_key().ok().and_then(|key| self.scope_bindings.get(&key));
        bound.is_some_and(|bound| bound.names_the_same(scope))
    }
    pub fn is_valid(&self) -> bool {
        self.controller_version > 0
            && self.parent.is_valid()
            && valid_digest(&self.step_id)
            && self.records <= MAX_DIAGNOSTIC_EPISODES as u32
            && self.checkpoint_records > 0
            && self.checkpoint_records <= MAX_DIAGNOSTIC_EPISODES as u32
            && self.scope_bindings.len() <= MAX_DIAGNOSTIC_EPISODES
            && self.scope_bindings.iter().all(|(key, scope)| scope.scope_key().is_ok_and(|expected| &expected == key))
    }
    pub fn work_key(&self) -> Result<String> {
        capture_id(&(&self.parent, self.controller_version, &self.step_id))
    }
}

impl<S: crate::diagnostic_scope::DiagnosticSource>
    DiagnosticCaptureDescription<crate::diagnostic_scope::DiagnosticScope<S>>
{
    pub fn validate_revision<E: crate::diagnostic_revision::RevisionEpisode<Source = S>>(
        &self,
        target: &CollectionTarget,
        revision: &crate::diagnostic_revision::DiagnosticRevision<E, E::Intent>,
    ) -> Result<()> {
        let scope = &revision.episode.history().scope;
        self.validate_step(target, revision.controller_version, &revision.analyzed_at, scope)
    }

    /// The public copy belongs to this update by the same marks as its original.
    pub fn validate_published<Signal, Report, Question, Selector>(
        &self,
        target: &CollectionTarget,
        revision: &crate::diagnostic_revision::PublishedRevision<S, Signal, Report, Question, Selector>,
    ) -> Result<()> {
        self.validate_step(target, revision.controller_version, &revision.analyzed_at, &revision.episode.scope)
    }

    /// Analysis time belongs to the controller update, independently of the episode's
    /// observation clocks. A revision ID alone does not bind it to that update.
    fn validate_step(
        &self,
        target: &CollectionTarget,
        controller_version: u32,
        analyzed_at: &culprit_model::UtcInstant,
        scope: &crate::diagnostic_scope::DiagnosticScope<S>,
    ) -> Result<()> {
        if controller_version != self.controller_version {
            return Err(culprit_model::locate_error!(invalid_page(), "telemetry.export.revision_controller_matches"));
        }
        if *analyzed_at != self.analyzed_at {
            return Err(culprit_model::locate_error!(
                invalid_page(),
                "telemetry.export.revision_analysis_time_matches"
            ));
        }
        if scope.target.telemetry_id()? != target.telemetry_id()? {
            return Err(culprit_model::locate_error!(invalid_page(), "telemetry.export.revision_target_matches"));
        }
        if !self.accepts_scope(scope) {
            return Err(culprit_model::locate_error!(invalid_page(), "telemetry.export.revision_scope_matches"));
        }
        Ok(())
    }
}

/// Only validated, retained episodes can supply their checkpoint identity.
pub trait CheckpointEpisode {
    const CONTROLLER_VERSION: u32;

    fn checkpoint_identity(&self) -> Option<(&str, &CollectionTarget)>;
    fn visit_checkpoint_originals<'a>(&'a self, receipts: &mut RevisionEvidence<'a>) -> Result<()>;
}

fn valid_checkpoint<Episode: CheckpointEpisode>(
    version: u32,
    target: &CollectionTarget,
    input: &DiagnosticCaptureRef,
    episodes: &[Episode],
) -> bool {
    if version == 0 || !input.is_valid() || target.telemetry_id().is_err() || episodes.len() > MAX_DIAGNOSTIC_EPISODES {
        return false;
    }
    let mut ids = BTreeSet::new();
    episodes.iter().all(|episode| {
        episode.checkpoint_identity().is_some_and(|(id, _)| ids.insert(id)) && fits_checkpoint(target, input, episode)
    })
}

/// Whether the checkpoint of this input can hold this episode, whatever else is in it.
pub(crate) fn fits_checkpoint<Episode: CheckpointEpisode>(
    target: &CollectionTarget,
    input: &DiagnosticCaptureRef,
    episode: &Episode,
) -> bool {
    // Each retained episode can span many earlier captures. Bound the inventory to one episode
    // while checking every role that names the checkpoint input against that exact receipt.
    let Some(mut receipts) = RevisionEvidence::for_checkpoint(input) else { return false };
    let is_of_target = |other: &CollectionTarget| {
        target.telemetry_id().is_ok_and(|owner| other.telemetry_id().is_ok_and(|candidate| candidate == owner))
    };
    episode.checkpoint_identity().is_some_and(|(_, own)| is_of_target(own))
        && episode.visit_checkpoint_originals(&mut receipts).is_ok()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticCheckpoint<Episode> {
    pub controller_version: u32,
    pub target: CollectionTarget,
    pub input: DiagnosticCaptureRef,
    /// Empty before the first activity poll.
    pub watches: PollWatches,
    /// The statements whose incident ended last, the newest at the end.
    pub ended: Vec<EndedStatement>,
    /// What the reads that no poll makes leave to the next ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<Recorded>>", optional)]
    pub recorded: Vec<Recorded>,
    pub episodes: Vec<Episode>,
}
impl<Episode: CheckpointEpisode> DiagnosticCheckpoint<Episode> {
    /// What the next checkpoint takes over, unless its own read says something newer.
    pub fn remembered(&self) -> (PollWatches, Vec<EndedStatement>, Vec<Recorded>) {
        (self.watches.clone(), self.ended.clone(), self.recorded.clone())
    }

    /// Pin or retain exactly the evidence behind the current episodes and what the polls remember. The checkpoint input
    /// and the controller output have their own lifetimes and are tracked by the caller.
    pub fn visit_episode_captures(&self, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
        for episode in &self.episodes {
            let mut seen = BTreeSet::new();
            for link in RevisionEvidence::episode_links(episode)? {
                let observation_id = link.observation_id();
                if seen.insert(observation_id) {
                    visit(observation_id)?;
                }
            }
        }
        for capture in self.watches.iter().flat_map(PollWatch::captures) {
            visit(&capture.capture.observation_id)?;
        }
        Ok(())
    }

    /// Validate the complete observation even when no episode needs a revision.
    pub fn check_observation(
        previous: Option<&Self>,
        target: &CollectionTarget,
        input: &DiagnosticCaptureRef,
        analyzed_at: &str,
    ) -> Result<()> {
        if !input.is_valid() || culprit_model::parse_utc_instant(analyzed_at).is_err() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let admitted = match previous {
            Some(checkpoint) => {
                checkpoint.controller_version == Episode::CONTROLLER_VERSION
                    && checkpoint.target.same_resource(target)
                    && checkpoint.is_valid()
            }
            None => target.telemetry_id().is_ok(),
        };
        if !admitted {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        self.watches.is_valid_for(&self.target)
            && are_valid(&self.ended)
            && Recorded::are_valid(&self.recorded)
            && valid_checkpoint(self.controller_version, &self.target, &self.input, &self.episodes)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        diagnostic_checkpoint_key(&self.target, self.controller_version)
    }
}

/// Every checkpoint of a target replaces the one before.
pub fn diagnostic_checkpoint_key(target: &CollectionTarget, controller_version: u32) -> Result<String> {
    capture_digest(&("diagnostic-checkpoint-v1", target.telemetry_id()?, controller_version))
}

/// Bounded recovery-only checkpoint rows; assembly must establish the complete working set before state restoration.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DiagnosticCheckpointPart<Episode> {
    pub id: String,
    pub controller_version: u32,
    pub target: CollectionTarget,
    pub input: DiagnosticCaptureRef,
    pub part: u32,
    pub parts: u32,
    /// Only the first part has this, `ended` and `recorded`. So how much they take changes nothing about how large an
    /// incident can be.
    pub watches: PollWatches,
    pub ended: Vec<EndedStatement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<Recorded>>", optional)]
    pub recorded: Vec<Recorded>,
    pub episodes: Vec<Episode>,
}
impl<Episode: CheckpointEpisode> DiagnosticCheckpointPart<Episode> {
    pub fn is_valid(&self) -> bool {
        self.expected_id().is_ok_and(|id| id == self.id)
            && self.parts > 0
            && self.parts <= MAX_DIAGNOSTIC_EPISODES as u32
            && self.part < self.parts
            && (self.part == 0 || !self.episodes.is_empty() && !self.remembers_something())
            && self.watches.is_valid_for(&self.target)
            && are_valid(&self.ended)
            && Recorded::are_valid(&self.recorded)
            && valid_checkpoint(self.controller_version, &self.target, &self.input, &self.episodes)
    }
    fn remembers_something(&self) -> bool {
        !self.watches.is_empty() || !self.ended.is_empty() || !self.recorded.is_empty()
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(self.id.clone())
    }
    pub fn expected_id(&self) -> Result<String> {
        capture_digest(&(
            "diagnostic-checkpoint-part-v1",
            self.target.telemetry_id()?,
            self.controller_version,
            self.part,
        ))
    }
    pub fn assemble(mut parts: Vec<Self>) -> Result<DiagnosticCheckpoint<Episode>> {
        if parts.is_empty() || parts.len() > MAX_DIAGNOSTIC_EPISODES {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        parts.sort_by_key(|part| part.part);
        let first = parts.first().ok_or_else(|| culprit_model::locate_error!(invalid_page()))?;
        let mut checkpoint = DiagnosticCheckpoint {
            controller_version: first.controller_version,
            target: first.target.clone(),
            input: first.input.clone(),
            watches: first.watches.clone(),
            ended: first.ended.clone(),
            recorded: first.recorded.clone(),
            episodes: Vec::new(),
        };
        let count = parts.len() as u32;
        for (index, part) in parts.into_iter().enumerate() {
            if !part.is_valid()
                || part.part != index as u32
                || part.parts != count
                || part.controller_version != checkpoint.controller_version
                || part.target != checkpoint.target
                || part.input != checkpoint.input
            {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
            if part.episodes.len() > MAX_DIAGNOSTIC_EPISODES - checkpoint.episodes.len() {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
            checkpoint.episodes.extend(part.episodes);
        }
        if !checkpoint.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(checkpoint)
    }
}

#[cfg(test)]
mod tests;
