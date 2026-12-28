//! Original source signals reuse the incident journal without inventing an Activity participant or event lifetime.

use super::{
    CollectionDescription, CollectionTarget, DIAGNOSTICS_SOURCE, Deserialize, DiagnosticEpisode, DiagnosticReport,
    DiagnosticRevision, DiagnosticScope, DiagnosticSignal, NativeRecordIdentity, Result, Serialize, SourcePartition,
    TS, TelemetryRecord, invalid,
};
use culprit_check_kit::incident_limit::{IncidentLimit, LimitedIncident, RecordedTrouble};
use culprit_check_kit::{own_conditions::ConditionTitle, who};
use culprit_checks::work_share::incident;
use culprit_model::{
    Digest, UtcInstant,
    i18n::{Message, MessageValue},
    ids::valid_evidence_key,
    message,
    time::ObservationBounds,
    workload::heavy::HeavyStatement,
};
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::diagnostic_revision::{
    AfterRestart, IncidentRecovery, Moment, NativeIncident, OldMoment, OriginalAcquisition, RecoveryInventory,
    RevisionEpisode, WorkRow, episode_id,
};
use culprit_protocol::recipes::{SharedTrigger, Trigger};
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticEvidenceRef, collector_fleet::DiagnosticAnalysisIssue};

use crate::telemetry::{CounterIncidentInterval, ReplicationPressureTrigger, SnapshotDataset, TelemetryCollection};
mod classifier;
pub(in crate::telemetry) use classifier::OriginalCaptureClassifier;
mod conditions;
pub use conditions::{EngineCondition, EngineConditionSource};
pub(crate) use conditions::{logged_failure, recorded_meaning, selects_execution};
mod provider;
pub(crate) use provider::capture_context;
use provider::{ByRow, shared_extent};
pub use provider::{EngineIncident, OriginalObservationVerdict, ProviderIncident, ProviderIncidentSource};
mod qualification;
pub use qualification::{DiagnosticInputQualification, diagnostic_original_input_qualification};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(validate = Self::validate_admission_source)]
pub enum DiagnosticSourceKind {
    Provider(ProviderIncidentSource),
    NativeFailures,
    QueryHistory,
    Deadlocks,
    StatementCounters,
    #[serde(untagged)]
    Engine(EngineConditionSource),
}
impl DiagnosticSourceKind {
    fn validate_admission_source(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        if matches!(self, Self::QueryHistory) {
            use culprit_model::engine_owners::SourceCheck;
            static QUERY_HISTORY: SourceCheck<culprit_model::EngineId> =
                SourceCheck { name: "query history", check: DiagnosticSourceKind::source_produces_query_history };
            visitor.check_admitted_source(&QUERY_HISTORY)?;
        }
        Ok(())
    }

    fn source_produces_query_history(id: &culprit_model::EngineId) -> bool {
        crate::own_policies(id).sources.query_history.is_some()
    }

    /// Eligible collection families only; native original headers/rows still establish actual applicability.
    pub fn supports_collection(collection: TelemetryCollection) -> bool {
        match collection {
            TelemetryCollection::Snapshot(SnapshotDataset::Native(dataset)) => dataset.admits_incident_original(),
            _ => matches!(
                collection,
                TelemetryCollection::QueryHistory
                    | TelemetryCollection::DeadlockHistory
                    | TelemetryCollection::Snapshot(
                        SnapshotDataset::StatementCounters
                            | SnapshotDataset::Operational
                            | SnapshotDataset::Sequences
                            | SnapshotDataset::Replication
                            | SnapshotDataset::Jobs
                            | SnapshotDataset::Cleanup
                            | SnapshotDataset::NativeFailures
                    )
            ),
        }
    }
}
pub type DiagnosticPopulation = culprit_protocol::diagnostic_scope::DiagnosticPopulation<DiagnosticSourceKind>;

impl culprit_protocol::diagnostic_scope::DiagnosticSource for DiagnosticSourceKind {
    fn period(&self) -> culprit_protocol::diagnostic_scope::DiagnosticPeriod {
        use culprit_protocol::diagnostic_scope::DiagnosticPeriod;
        match self {
            Self::QueryHistory => DiagnosticPeriod::NativeInterval,
            Self::Deadlocks => DiagnosticPeriod::TimeWindow,
            Self::Provider(_) | Self::Engine(_) | Self::NativeFailures | Self::StatementCounters => {
                DiagnosticPeriod::Current
            }
        }
    }
}

/// Native failure records and historical counts remain captured observations, not current/global incident counts.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum DiagnosticOriginalCondition {
    Provider {
        incident: ProviderIncident,
    },
    /// Retained deadlock graph occurrence from a qualified shared or database deadlock source.
    DeadlockEvent,
    /// The same failure of the same statement again and again in a server's log, where a single one means nothing.
    RepeatedFailure {
        /// The server's own code or name for it.
        error: String,
        /// The digest of the statement without its values.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        statement: Option<Digest>,
    },
    /// A statement needed a large part of an hour, or failed in a part of its runs, far more than it usually does. That
    /// lasts until it has been quiet for several hours.
    HeavyStatement {
        /// The hour that opened it.
        opened: Box<HeavyStatement>,
    },
    /// What only the engine itself knows from its server's records.
    #[serde(untagged)]
    Engine(EngineCondition),
}
impl DiagnosticOriginalCondition {
    /// Only a provider's incident is explained by its own report. Any other event is complete once it is recorded.
    pub(super) fn settled_analysis(
        &self,
        reported: bool,
    ) -> (DiagnosticAnalysisStatus, Option<DiagnosticAnalysisIssue>) {
        match (self, reported) {
            (Self::Provider { .. }, true) => (DiagnosticAnalysisStatus::Analyzed, None),
            (Self::Provider { .. }, false) => {
                (DiagnosticAnalysisStatus::Unresolved, Some(DiagnosticAnalysisIssue::Unsupported))
            }
            _ => (DiagnosticAnalysisStatus::Recorded, None),
        }
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::Engine(condition) => Some(condition.owner()),
            Self::Provider { .. }
            | Self::DeadlockEvent
            | Self::RepeatedFailure { .. }
            | Self::HeavyStatement { .. } => None,
        }
    }

    /// Each engine declares what it recorded itself. What every engine can record is declared here.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn declared(&self) -> RecordedTrouble {
        let (limit, responsible, trigger) = match self {
            Self::Provider { incident } => {
                let native = incident.native();
                (incident.incident_limit(), native.responsible(), native.trigger())
            }
            Self::Engine(condition) => return condition.known().declared(),
            Self::DeadlockEvent => (
                IncidentLimit::Once("the server ended the work of one of them"),
                who::DEADLOCK,
                Trigger::Shared(SharedTrigger::Deadlock),
            ),
            Self::RepeatedFailure { .. } => {
                return RecordedTrouble { limit: IncidentLimit::SAME_EVENT, ..RecordedTrouble::LOGGED_FAILURE };
            }
            Self::HeavyStatement { opened } if opened.is_about_failures() => (
                IncidentLimit::Decided("it failed far more often in an hour than in the hours before"),
                who::STOPPED_STATEMENT,
                Trigger::Shared(SharedTrigger::FailingStatement),
            ),
            Self::HeavyStatement { .. } => (
                IncidentLimit::Decided("it needed far more of an hour than in the hours before"),
                who::HEAVY_STATEMENT,
                Trigger::Shared(SharedTrigger::HeavyStatement),
            ),
        };
        RecordedTrouble { limit, responsible, trigger }
    }

    pub(crate) fn incident_limit(&self) -> IncidentLimit {
        self.declared().limit
    }

    pub(super) fn responsible(&self) -> Responsibility {
        self.declared().responsible
    }

    pub(super) fn trigger(&self) -> Trigger {
        self.declared().trigger
    }

    pub fn investigation_label(&self) -> Message {
        let of = |kind| message!("view.incident_history.condition", kind = MessageValue::keyword(kind));
        match self {
            Self::Provider { incident } => incident.native().title(),
            Self::Engine(condition) => match condition.known().title() {
                ConditionTitle::Own(title) => title,
                ConditionTitle::Failure => of("failure"),
                ConditionTitle::Other => of("other"),
            },
            Self::HeavyStatement { opened } => incident::title(opened).unwrap_or_else(|| of("other")),
            Self::DeadlockEvent => of("deadlock"),
            Self::RepeatedFailure { .. } => of("failure"),
        }
    }

    pub fn counter_interval(&self) -> Option<CounterIncidentInterval<'_>> {
        match self {
            Self::Provider { incident } => incident.counter_interval(),
            _ => None,
        }
    }
    pub fn replication_pressure(&self) -> Option<&ReplicationPressureTrigger> {
        match self {
            Self::Provider { incident: ProviderIncident::ReplicationPressure { trigger } } => Some(trigger),
            _ => None,
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Engine(condition) => condition.known().is_valid(),
            Self::Provider { incident } => incident.native().is_valid(),
            Self::HeavyStatement { opened } => opened.is_valid(),
            Self::RepeatedFailure { error, .. } => valid_evidence_key(error),
            Self::DeadlockEvent => true,
        }
    }

    /// Like `accepts_identity`, for the row that opened the incident. The incident can name that one.
    pub(super) fn can_open_from(&self, key: &NativeRecordIdentity) -> bool {
        let is_the_named_one = match self {
            Self::Provider { incident } => incident.native().can_open_from(key),
            Self::Engine(_) | Self::RepeatedFailure { .. } | Self::DeadlockEvent | Self::HeavyStatement { .. } => true,
        };
        is_the_named_one && self.accepts_identity(key)
    }

    pub(super) fn accepts_identity(&self, key: &NativeRecordIdentity) -> bool {
        if !self.is_valid() || !key.is_valid() {
            return false;
        }
        match (self, key) {
            (Self::Provider { incident }, key) => incident.native().accepts_identity(key),
            (Self::DeadlockEvent, NativeRecordIdentity::Deadlock { .. })
            | (
                Self::HeavyStatement { .. },
                NativeRecordIdentity::Runtime(_) | NativeRecordIdentity::Operational { .. },
            ) => true,
            (Self::Engine(_) | Self::RepeatedFailure { .. }, NativeRecordIdentity::Operational { .. }) => true,
            _ => false,
        }
    }

    /// An owner may group multiple rows under one typed subject. Counter crossings
    /// retain the exact row, except for a replication trend's qualified span.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn group_namespace(&self) -> Option<&'static str> {
        match self {
            Self::Engine(condition) => condition.known().group_namespace(),
            Self::Provider { incident } => incident.native().group_namespace(),
            Self::RepeatedFailure { .. } | Self::DeadlockEvent | Self::HeavyStatement { .. } => None,
        }
    }

    pub(super) fn groups_originals(&self) -> bool {
        self.group_namespace().is_some()
            || self.recovery_policy().is_named_by_its_subject() && self.happens_to().is_some()
            || self.replication_pressure().is_some()
            || self.counter_interval().is_some_and(|change| change.evidence().is_missing())
            || matches!(self, Self::HeavyStatement { .. })
    }

    /// What the incident is about, if that isn't everything that the condition says. Whatever lasts keeps its row, if this
    /// has nothing else in it.
    #[cfg_attr(
        not(engine_owns = "incidents"),
        expect(unreachable_code, reason = "The native incident family has no variants.")
    )]
    pub(super) fn group_digest(&self, row: &NativeRecordIdentity) -> Option<Result<String>> {
        if let Some(trigger) = self.replication_pressure() {
            return Some(culprit_protocol::capture_digest(&(
                "diagnostic-replication-pressure-v1",
                trigger.gauge,
                &trigger.binding,
                trigger.database_writable,
            )));
        }
        if let Self::HeavyStatement { opened } = self {
            let failures = opened.is_about_failures();
            let same = ("diagnostic-heavy-statement-v2", &opened.statement, opened.text_rules, failures);
            return Some(culprit_protocol::capture_digest(&same));
        }
        if let Some(subject) = self.happens_to() {
            let trouble = (self.trigger().name(), subject);
            let policy = self.recovery_policy();
            return Some(if let (IncidentRecovery::FailedRun { .. }, Self::Provider { incident }) = (policy, self) {
                incident.source().work_digest(&trouble.1)
            } else if policy.is_moment() {
                culprit_protocol::capture_digest(&("diagnostic-moment-v1", trouble.0, trouble.1))
            } else if policy.is_named_by_its_subject() {
                culprit_protocol::capture_digest(&("diagnostic-change-v1", trouble.0, trouble.1))
            } else {
                culprit_protocol::capture_digest(&("diagnostic-state-v1", trouble.0, trouble.1, row))
            });
        }
        self.group_namespace().map(|namespace| culprit_protocol::capture_digest(&(namespace, self)))
    }

    /// To what it happens. `None` if nothing of it can change, and for a deadlock: in each of them others take part.
    fn happens_to(&self) -> Option<Vec<&str>> {
        match self {
            Self::Engine(condition) => condition.known().happens_to(),
            Self::Provider { incident } => incident.native().happens_to(),
            Self::RepeatedFailure { error, statement } => {
                Some(["repeated", error].into_iter().chain(statement.as_ref().map(Digest::as_str)).collect())
            }
            Self::DeadlockEvent | Self::HeavyStatement { .. } => None,
        }
    }

    /// Whether a row that shows `other` belongs to the same trouble. The next time of a moment has a time of its own, and
    /// what lasts can have other numbers by then.
    pub(in crate::telemetry) fn is_same_trouble(&self, other: &Self) -> bool {
        match (self.happens_to(), other.happens_to()) {
            (Some(one), Some(another)) => one == another && self.trigger().name() == other.trigger().name(),
            _ => self == other,
        }
    }

    /// When this row says that it happened. `None` for everything that lasts.
    pub(in crate::telemetry) fn moment(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Moment> {
        match (self, record) {
            (Self::DeadlockEvent, TelemetryRecord::Deadlock(event)) => {
                Some(Moment::at(&UtcInstant::parse(&event.at).ok()?))
            }
            (Self::Engine(condition), TelemetryRecord::Operational(row)) => conditions::moment(condition, source, row),
            (Self::RepeatedFailure { .. }, TelemetryRecord::Operational(row)) => conditions::logged_at(source, row),
            (Self::Provider { incident }, record) => incident.moment(source, record),
            _ => None,
        }
    }

    /// Whether it was a single moment, or how a later read shows that it's over.
    pub(super) fn recovery_policy(&self) -> IncidentRecovery {
        match self {
            Self::Engine(condition) => condition.known().recovery_policy(),
            Self::Provider { incident } => incident.native().recovery_policy(),
            // Its history says itself when the statement has been quiet for long enough.
            Self::HeavyStatement { .. } => IncidentRecovery::CompleteScope(AfterRestart::GoesOn),
            // The log says when each of them was, and not whether there will be another one. The report lists all of them.
            Self::DeadlockEvent | Self::RepeatedFailure { .. } => IncidentRecovery::Moment(OldMoment::ShownElsewhere),
        }
    }
    /// This classification is shared by the observer and authenticated journal validation.
    /// It cannot grant source admission or restore an unavailable body.
    pub fn from_record(source: &CollectionDescription, record: &TelemetryRecord) -> Option<Self> {
        let source_kind = diagnostic_original_source_kind(source)?;
        OriginalCaptureClassifier::single(source_kind, source).ok()?.condition(record)
    }
    fn from_qualified_record(
        source_kind: DiagnosticSourceKind,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Self> {
        let condition = match (source_kind, record) {
            (DiagnosticSourceKind::Provider(input), record) => {
                Self::Provider { incident: ProviderIncident::from_record(input, source, record)? }
            }
            (DiagnosticSourceKind::Deadlocks, TelemetryRecord::Deadlock(row)) if row.is_valid() => Self::DeadlockEvent,
            (DiagnosticSourceKind::Engine(family), TelemetryRecord::Operational(row)) => {
                Self::Engine(family.condition(source, row)?)
            }
            _ => return None,
        };
        condition.is_valid().then_some(condition)
    }
}
/// One native acquisition owner is necessary; a name or ordinary target-only snapshot is insufficient.
/// The target identifies the original database route, not ownership of shared error-log/OOM resources.
pub fn diagnostic_original_source_kind(source: &CollectionDescription) -> Option<DiagnosticSourceKind> {
    diagnostic_original_input_qualification(Some(source)).source()
}
pub(in crate::telemetry) fn scope(source: &CollectionDescription) -> Result<DiagnosticScope> {
    let (kind, measurement_scope) =
        qualification::qualify(source).map_err(|_| culprit_model::locate_error!(invalid()))?;
    let scope = DiagnosticScope {
        target: source.target.clone(),
        partition: source.partition.clone(),
        source: source.source.clone(),
        population: DiagnosticPopulation::Source { source: kind, range: source.observation.range()?.canonical()? },
        measurement_scope,
        // Query history remains in its data namespace. The present acquisition process is not a historical executor.
        native_epoch: match source.query_history() {
            Some(history) => history.query_ids.id(),
            None => source.partition.native_epoch(),
        }
        .map(str::to_owned),
        only_writer: source.is_from_only_writer(),
    };
    scope.is_valid().then_some(scope).ok_or_else(|| culprit_model::locate_error!(invalid()))
}
impl DiagnosticSignal {
    /// An incident that only its own engine knows.
    pub(crate) fn native_incident(&self) -> Option<&dyn NativeIncident> {
        match self {
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { incident }, .. } => {
                Some(incident.native())
            }
            _ => None,
        }
    }

    /// The statement that an engine's incident names.
    pub fn incident_statement(&self) -> Option<&culprit_model::NativeQueryIdentity> {
        self.native_incident()?.statement()
    }

    /// What opened the incident of a statement.
    pub fn heavy_statement(&self) -> Option<&HeavyStatement> {
        match self {
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::HeavyStatement { opened }, .. } => {
                Some(opened)
            }
            _ => None,
        }
    }
    /// Whether this is an incident of the same statement, as far as the same rules made both IDs. That it fails is another
    /// trouble than that it needs much time.
    pub(in crate::telemetry) fn is_about(&self, heavy: &HeavyStatement) -> bool {
        self.heavy_statement().is_some_and(|opened| {
            opened.statement == heavy.statement
                && opened.text_rules == heavy.text_rules
                && opened.is_about_failures() == heavy.is_about_failures()
        })
    }
    /// The row in which a later read can show that it's over, if it ends in this way.
    pub(super) fn row_that_ends_it(
        &self,
        is_the_way: impl FnOnce(IncidentRecovery) -> bool,
    ) -> Option<&NativeRecordIdentity> {
        match self {
            Self::OriginalObservation { condition, native_key } if is_the_way(condition.recovery_policy()) => {
                Some(native_key)
            }
            _ => None,
        }
    }
}
impl DiagnosticEpisode {
    /// The ID of the incident that a saved row opens all by itself, as a deadlock does. `None` if it opens none, also
    /// because it was long over, and if it takes other rows to open one.
    pub(crate) fn opened_by_row(
        source: &CollectionDescription,
        record: &TelemetryRecord,
        evidence: &DiagnosticEvidenceRef,
    ) -> Result<Option<Digest>> {
        let is_enough = |condition: &DiagnosticOriginalCondition| {
            matches!(condition.incident_limit(), IncidentLimit::Once(_)) && !condition.groups_originals()
        };
        let Some(condition) = DiagnosticOriginalCondition::from_record(source, record).filter(is_enough) else {
            return Ok(None);
        };
        if let Some(old) = condition.recovery_policy().old_moment() {
            let read_at = diagnostic_original_observed_until(source).map(UtcInstant::parse).transpose()?;
            let moment = condition.moment(source, record).zip(read_at);
            if !moment.is_some_and(|(moment, read_at)| moment.is_news(old, &read_at)) {
                return Ok(None);
            }
        }
        let signal = DiagnosticSignal::OriginalObservation { condition, native_key: evidence.native_key.clone() };
        Digest::parse(&episode_id(&source.diagnostic_scope()?, &signal, evidence)?).map(Some)
    }

    /// Finish local classification after the one question-planning pass. Native question state is independent
    /// and still owes its admitted work; the original observation does not become an established cause.
    pub fn finish_original_observation_planning(&self) -> Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut settled = self.clone();
        if let DiagnosticSignal::OriginalObservation { condition, .. } = &self.signal
            && settled.analysis == DiagnosticAnalysisStatus::Pending
        {
            let reported = matches!(self.report, Some(DiagnosticReport::OriginalObservation { .. }));
            (settled.analysis, settled.issue) = condition.settled_analysis(reported);
        }
        if !settled.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(settled)
    }
    /// Reconciliation is limited to authenticated historical observations of one source group.
    pub fn original_group_key(&self) -> Result<Option<String>> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.history().original_group_key()
    }
    /// Whether this row belongs to the counters that the incident is about.
    fn is_counted_in(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        let DiagnosticSignal::OriginalObservation { condition, .. } = &self.signal else { return false };
        condition.accepts_identity(&row.native_identity())
            && condition.counter_interval().is_some_and(|opened| opened.is_counted_in(source))
    }

    /// Whether the report compares two rows of the same counters. The whole reads show what they say.
    pub(crate) fn report_compares(
        &self,
        now: (&CollectionDescription, &TelemetryRecord),
        before: (&CollectionDescription, &TelemetryRecord),
    ) -> bool {
        self.report.as_ref().is_some_and(|report| report.compared_with().is_some())
            && [now, before].into_iter().all(|(source, row)| self.is_counted_in(source, row))
    }

    pub fn original_observation_matches(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        let DiagnosticSignal::OriginalObservation { condition, native_key } = &self.signal else {
            return false;
        };
        condition.accepts_identity(&row.native_identity())
            && (condition.groups_originals() || native_key == &row.native_identity())
            && source.can_show(self)
            && match condition {
                // The row says what its counters were. That they show the same again takes the row before as well.
                DiagnosticOriginalCondition::Provider { incident } => {
                    incident.matches_point(source, row) || self.latest != self.first && self.is_counted_in(source, row)
                }
                // Which statement a row belongs to is known to the analysis of the whole hour.
                DiagnosticOriginalCondition::HeavyStatement { .. } => true,
                _ => DiagnosticOriginalCondition::from_record(source, row)
                    .is_some_and(|shown| condition.is_same_trouble(&shown)),
            }
    }
}

/// Acquisition bounds qualify when Culprit observed the original; they are never the event or query interval.
pub fn diagnostic_original_observed_until(source: &CollectionDescription) -> Option<&str> {
    diagnostic_original_source_kind(source)?;
    source.observation.snapshot().map(|snapshot| snapshot.observed_until.as_str()).or_else(|| point_observed_at(source))
}

fn point_observed_at(source: &CollectionDescription) -> Option<&str> {
    if let Some(events) = source.observation.events() {
        return Some(&events.observed_at);
    }
    let history = source.query_history()?;
    let (ended_at, read_at) = (&history.interval.until, &history.acquisition_owner.as_deref()?.observed_until);
    // What ran in an interval was last seen in it, however late somebody reads it.
    Some(if ObservationBounds::new(ended_at, read_at).is_some() { ended_at } else { read_at })
}

impl DiagnosticSourceKind {
    /// Whether this row shows that what it is about has no trouble of this kind any more.
    pub(in crate::telemetry) fn observes_healthy(
        self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        match self {
            Self::Provider(family) => family.observes_healthy(source, record),
            Self::Engine(family) => record.operational().is_some_and(|row| family.is_over(source, row)),
            _ => false,
        }
    }

    /// What this row says about work that can fail, with the digest that a failure of the same work has.
    pub(in crate::telemetry) fn work(
        self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<(Result<String>, WorkRow)> {
        let Self::Provider(family) = self else { return None };
        family.work(source, record)
    }

    pub(in crate::telemetry) fn acquisition(
        self,
        originals: &culprit_protocol::DiagnosticOriginals<'_, TelemetryRecord>,
    ) -> Result<OriginalAcquisition> {
        let source = originals.source();
        let Some(snapshot) = source.observation.snapshot() else {
            let at = point_observed_at(source).map(culprit_model::UtcInstant::parse).transpose()?;
            return Ok(OriginalAcquisition::Point(at));
        };
        let mut inventory = RecoveryInventory::from_snapshot(snapshot)?;
        if let Self::Engine(family) = self {
            let records: Vec<_> = originals.rows().iter().map(|row| row.record).collect();
            inventory = inventory.with_cleared_source(family.cleared(source, &records));
        }
        Ok(OriginalAcquisition::Snapshot(inventory))
    }
}

pub fn original_revision(record: &TelemetryRecord) -> Option<&DiagnosticRevision> {
    let TelemetryRecord::Operational(crate::Observation {
        source,
        key,
        body: crate::ObservationBody::DiagnosticRevision(revision),
        ..
    }) = record
    else {
        return None;
    };
    (source == DIAGNOSTICS_SOURCE
        && key == &revision.id
        && revision.is_valid()
        && matches!(revision.episode.signal, DiagnosticSignal::OriginalObservation { .. }))
    .then_some(revision.as_ref())
}

impl culprit_protocol::OriginalHistoryRow for TelemetryRecord {
    fn original_group_key(&self) -> Result<Option<String>> {
        match original_revision(self) {
            Some(revision) => revision.episode.original_group_key(),
            None => Ok(None),
        }
    }
}
