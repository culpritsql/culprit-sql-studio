//! Fleet request and schedule contracts over portable values.
use chrono::{DateTime, Utc};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, Error, ErrorCode, OriginalDigest, Result, TelemetryInterval,
    error::{PressureReading, SourceRefusal},
    ids::valid_evidence_key,
    parse_utc_instant, t,
    time::canonical_time,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use ts_rs::TS;

use crate::{
    CollectionBudget, CollectionStop, CollectionSubject, FleetHealthInventory, FleetHealthSchedule, MAX_CURSOR_BYTES,
    MAX_HISTORY_WINDOW_SECONDS, SourcePartition,
};

mod reasons;

pub const MIN_ACTIVITY_POLL_SECONDS: u32 = 60;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ActivityPolicy {
    pub blocked_after_ms: u32,
    /// Only what an operator chose. `None` leaves it to [`Self::running_limit_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub running_after_ms: Option<u32>,
}

/// A request that can't go on for this long is blocked.
pub const BLOCKED_AFTER_MS: u32 = 30_000;
/// From when on a request runs for long if nobody chose a value and nobody knows how long it usually takes.
pub const UNKNOWN_RUN_MS: u32 = 5 * 60 * 1_000;
impl Default for ActivityPolicy {
    fn default() -> Self {
        Self { blocked_after_ms: BLOCKED_AFTER_MS, running_after_ms: None }
    }
}
impl ActivityPolicy {
    pub fn validate(&self) -> Result<()> {
        if !(1_000..=604_800_000).contains(&self.blocked_after_ms)
            || self.running_after_ms.is_some_and(|after| !(1_000..=604_800_000).contains(&after))
        {
            return Err(Error::invalid(t!("collection.invalid_budget")));
        }
        Ok(())
    }

    /// From when on the duration of a request is worth an incident. `known_limit_ms` comes from its earlier runs. `None` if
    /// it never is: a backup or an index build takes as long as the data is large. If it blocks somebody, that opens the
    /// incident.
    pub fn running_limit_ms(&self, is_maintenance: bool, known_limit_ms: Option<u32>) -> Option<u32> {
        self.running_after_ms.or((!is_maintenance).then_some(known_limit_ms.unwrap_or(UNKNOWN_RUN_MS)))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum MonitoringPolicy {
    Explicit,
    Standard {
        /// The limit that somebody configured for every read. Without it, each collection has its own standard.
        #[serde(default, deserialize_with = "configured", skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        budget: Option<CollectionBudget>,
    },
}
/// A budget that is there has to be complete. `null` isn't the same as leaving it out.
fn configured<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<CollectionBudget>, D::Error> {
    CollectionBudget::deserialize(deserializer).map(Some)
}
impl Default for MonitoringPolicy {
    fn default() -> Self {
        Self::Standard { budget: None }
    }
}
impl MonitoringPolicy {
    pub fn validate<D: Eq>(&self, inventory: &FleetInventory<D>, shard: &str) -> Result<()> {
        match self {
            Self::Explicit => inventory.validate(shard),
            Self::Standard { budget } => {
                budget.iter().try_for_each(CollectionBudget::validate)?;
                inventory.validate_assignments(shard)
            }
        }
    }
}

/// No schedule reads less often, and its jitter adds at most half of its period.
pub const MAX_SCHEDULE_SECONDS: u32 = 86_400;
pub const MAX_INTERVAL_DISCOVERY_ROWS: u32 = 128;
pub const MAX_INTERVAL_DISCOVERY_SECONDS: u32 = 7 * 86_400;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct IntervalDiscoveryRequest {
    pub from: String,
    pub until: String,
    pub cursor: Option<String>,
    pub limit: u32,
    pub budget: CollectionBudget,
}
impl IntervalDiscoveryRequest {
    pub fn bounds(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        bounded_history_bounds(&self.from, &self.until, MAX_INTERVAL_DISCOVERY_SECONDS, || {
            Error::invalid(t!("collection.invalid_discovery_interval"))
        })
    }
    pub fn validate(&self) -> Result<()> {
        self.bounds()?;
        self.budget.validate()?;
        if self.limit == 0
            || self.limit > MAX_INTERVAL_DISCOVERY_ROWS
            || self.limit > self.budget.page_rows
            || self.cursor.as_ref().is_some_and(|cursor| cursor.is_empty() || cursor.len() > MAX_CURSOR_BYTES)
        {
            return Err(Error::invalid(t!("collection.invalid_budget")));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct IntervalDiscoveryPage {
    pub database: DatabaseIdentity,
    pub partition: SourcePartition,
    pub source: String,
    /// Fixed at the first page; intervals closing during pagination belong to a subsequent discovery.
    pub observed_at: String,
    /// Earliest native interval metadata still present. It does not establish that runtime or waits were retained.
    pub metadata_from: Option<String>,
    /// Whether the source records at the moment. `None` if it doesn't say.
    pub records: Option<bool>,
    pub intervals: Vec<TelemetryInterval>,
    pub next_cursor: Option<String>,
}
impl IntervalDiscoveryPage {
    pub fn matches_request(&self, request: &IntervalDiscoveryRequest) -> bool {
        if request.validate().is_err() || !self.partition.qualifies_database(&self.database) {
            return false;
        }
        let Ok((from, until)) = request.bounds() else { return false };
        let Ok(observed) = parse_utc_instant(&self.observed_at) else { return false };
        let mut ids = std::collections::BTreeSet::new();
        let mut preceding = None;
        valid_evidence_key(&self.source)
            && self.intervals.len() <= request.limit as usize
            && self.metadata_from.as_deref().is_none_or(|at| canonical_time(at).is_ok())
            && self.next_cursor.as_ref().is_none_or(|cursor| {
                !cursor.is_empty() && cursor.len() <= MAX_CURSOR_BYTES && request.cursor.as_ref() != Some(cursor)
            })
            && (self.next_cursor.is_none() || self.intervals.len() == request.limit as usize)
            && self.intervals.iter().all(|interval| {
                let times = parse_utc_instant(&interval.from).ok().zip(parse_utc_instant(&interval.until).ok());
                let Some((start, end)) = times else { return false };
                let ordered = preceding.is_none_or(|previous| previous <= (end, start));
                preceding = Some((end, start));
                valid_evidence_key(&interval.native_id)
                    && ids.insert(&interval.native_id)
                    && start < end
                    && end > from
                    && start < until
                    && end <= until
                    && end <= observed
                    && ordered
            })
            && culprit_model::serialization::json_size(self, request.budget.page_bytes as usize).is_ok()
    }
}

pub use crate::request::bounded_history_bounds;

pub const MAX_FLEET_TARGETS: usize = 1_024;
pub const MAX_TARGET_SCHEDULES: usize = 32;
pub const MAX_HISTORY_LOOKBACK_SECONDS: u32 = MAX_INTERVAL_DISCOVERY_SECONDS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[ts(rename = "FleetInventoryFields", export_to = "protocol/")]
pub struct FleetInventory<D> {
    pub targets: Vec<FleetTarget<D>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[ts(rename = "FleetTargetFields", export_to = "protocol/")]
pub struct FleetTarget<D> {
    /// Stable logical assignment, separate from its connection route and native resource identity.
    pub id: String,
    pub connection: String,
    pub subject: CollectionSubject,
    pub shard: String,
    /// Configured physical-resource group. All members must belong to the same static shard.
    /// This is an admission policy, never evidence that a native measurement has this scope.
    pub admission_group: String,
    /// Empty configuration delegates selection to Standard policy; Explicit validation still requires schedules.
    #[serde(default = "Vec::new")]
    pub schedules: Vec<FleetSchedule<D>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[ts(rename = "FleetScheduleFields", export_to = "protocol/")]
pub struct FleetSchedule<D> {
    pub id: String,
    pub every_seconds: u32,
    /// Added to the minimum period; jitter never accelerates a configured cadence.
    pub jitter_seconds: u32,
    pub collection: ScheduledCollection<D>,
    #[serde(default)]
    pub budget: CollectionBudget,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[serde(deny_unknown_fields)]
#[ts(rename = "ScheduledCollectionFields", export_to = "protocol/")]
pub enum ScheduledCollection<D> {
    QueryHistory {
        lookback_seconds: u32,
        reconcile_seconds: u32,
    },
    ResourceHistory {
        window_seconds: u32,
        overlap_seconds: u32,
    },
    DeadlockHistory {
        window_seconds: u32,
        overlap_seconds: u32,
    },
    Activity {
        #[serde(default)]
        policy: ActivityPolicy,
    },
    Snapshot {
        dataset: D,
    },
}
impl<D: Copy> ScheduledCollection<D> {
    pub fn collection(&self) -> crate::TelemetryCollection<D> {
        use crate::TelemetryCollection;
        match self {
            Self::QueryHistory { .. } => TelemetryCollection::QueryHistory,
            Self::ResourceHistory { .. } => TelemetryCollection::ResourceHistory,
            Self::DeadlockHistory { .. } => TelemetryCollection::DeadlockHistory,
            Self::Activity { .. } => TelemetryCollection::Activity,
            Self::Snapshot { dataset } => TelemetryCollection::Snapshot(*dataset),
        }
    }
}

#[derive(PartialEq, Eq)]
enum ScheduleKind<'a, D> {
    QueryHistory,
    ResourceHistory,
    DeadlockHistory,
    Activity,
    Snapshot(&'a D),
}

impl<D> ScheduledCollection<D> {
    fn kind(&self) -> ScheduleKind<'_, D> {
        match self {
            Self::QueryHistory { .. } => ScheduleKind::QueryHistory,
            Self::ResourceHistory { .. } => ScheduleKind::ResourceHistory,
            Self::DeadlockHistory { .. } => ScheduleKind::DeadlockHistory,
            Self::Activity { .. } => ScheduleKind::Activity,
            Self::Snapshot { dataset } => ScheduleKind::Snapshot(dataset),
        }
    }
}

impl<D: Eq> FleetInventory<D> {
    pub fn validate(&self, shard: &str) -> Result<()> {
        self.validate_assignments(shard)?;
        if self.targets.iter().any(|target| target.schedules.is_empty()) {
            return Err(invalid_inventory());
        }
        Ok(())
    }

    /// Validate configured owners and any explicit schedules before standard enrollment fills empty schedules.
    /// Empty assignments confer neither native identity nor source admission.
    pub fn validate_assignments(&self, shard: &str) -> Result<()> {
        let mut targets = std::collections::BTreeSet::new();
        let mut owners = std::collections::BTreeSet::new();
        let mut groups = std::collections::BTreeMap::new();
        let mut routes = std::collections::BTreeMap::new();
        if !identifier(shard) || self.targets.is_empty() || self.targets.len() > MAX_FLEET_TARGETS {
            return Err(invalid_inventory());
        }
        let mut selected = false;
        for target in &self.targets {
            let owner = target.subject.assignment_key(&target.connection)?;
            if matches!(target.subject, CollectionSubject::ConfiguredConnection { .. }) {
                return Err(invalid_inventory());
            }
            let assignment = (&target.shard, &target.admission_group);
            if !identifier(&target.id)
                || !identifier(&target.connection)
                || !identifier(&target.shard)
                || !identifier(&target.admission_group)
                || !targets.insert(&target.id)
                || !owners.insert(owner)
                || target.schedules.len() > MAX_TARGET_SCHEDULES
                || groups.insert(&target.admission_group, &target.shard).is_some_and(|owner| owner != &target.shard)
                || routes.insert(&target.connection, assignment).is_some_and(|owner| owner != assignment)
            {
                return Err(invalid_inventory());
            }
            selected |= target.shard == shard;
            let mut ids = std::collections::BTreeSet::new();
            let mut collections = Vec::new();
            for schedule in &target.schedules {
                schedule.validate()?;
                let collection = schedule.collection.kind();
                if !ids.insert(&schedule.id) || collections.contains(&collection) {
                    return Err(invalid_inventory());
                }
                // Native interval discovery is explicitly a database API. Shared histories require their own route.
                if collection == ScheduleKind::QueryHistory
                    && matches!(target.subject, CollectionSubject::Shared { .. })
                {
                    return Err(invalid_inventory());
                }
                collections.push(collection);
            }
        }
        if !selected {
            return Err(invalid_inventory());
        }
        Ok(())
    }
}
impl<D> FleetSchedule<D> {
    /// Two reads were due by then. A source that is silent for longer is late.
    pub fn longest_silence(&self) -> Duration {
        let seconds = u64::from(self.every_seconds) * 2 + u64::from(self.jitter_seconds);
        Duration::from_secs(seconds) + Duration::from_millis(self.budget.total_timeout_ms.into())
    }

    pub fn validate(&self) -> Result<()> {
        if !identifier(&self.id)
            || !(MIN_ACTIVITY_POLL_SECONDS..=MAX_SCHEDULE_SECONDS).contains(&self.every_seconds)
            || self.jitter_seconds > self.every_seconds / 2
        {
            return Err(invalid_inventory());
        }
        self.budget.validate()?;
        match &self.collection {
            ScheduledCollection::QueryHistory { lookback_seconds, reconcile_seconds } => {
                if !(3_600..=MAX_HISTORY_LOOKBACK_SECONDS).contains(lookback_seconds)
                    || *reconcile_seconds < self.every_seconds
                    || reconcile_seconds > lookback_seconds
                {
                    return Err(invalid_inventory());
                }
            }
            ScheduledCollection::ResourceHistory { window_seconds, overlap_seconds }
            | ScheduledCollection::DeadlockHistory { window_seconds, overlap_seconds } => {
                if *window_seconds < self.every_seconds
                    || *window_seconds > MAX_HISTORY_WINDOW_SECONDS
                    || *overlap_seconds > *window_seconds
                    || window_seconds.saturating_add(*overlap_seconds) > MAX_HISTORY_WINDOW_SECONDS
                {
                    return Err(invalid_inventory());
                }
            }
            ScheduledCollection::Activity { policy } => policy.validate()?,
            ScheduledCollection::Snapshot { .. } => {}
        }
        Ok(())
    }
}
fn identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}
fn invalid_inventory() -> Error {
    Error::invalid(t!("fleet.invalid_inventory"))
}

impl<D: Eq> FleetHealthInventory for FleetInventory<D> {
    fn visit_health_schedules(
        &self,
        shard: &str,
        require_schedules: bool,
        visit: &mut dyn FnMut(FleetHealthSchedule<'_>) -> Result<()>,
    ) -> Result<()> {
        if require_schedules {
            self.validate(shard)?;
        } else {
            self.validate_assignments(shard)?;
        }
        for target in self.targets.iter().filter(|target| target.shard == shard) {
            for schedule in &target.schedules {
                visit(FleetHealthSchedule {
                    target: &target.id,
                    connection: &target.connection,
                    admission_group: &target.admission_group,
                    schedule: &schedule.id,
                    finds_incidents: matches!(schedule.collection, ScheduledCollection::Activity { .. }),
                    longest_silence: schedule.longest_silence(),
                })?;
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DiagnosticAttemptReceipt {
    pub capture: CaptureIdentity,
    /// Absent when exact manifest bytes could not be attested.
    pub manifest_sha256: Option<OriginalDigest>,
}

impl DiagnosticAttemptReceipt {
    pub fn is_valid(&self) -> bool {
        self.capture.is_valid() && self.manifest_sha256.as_ref().is_none_or(OriginalDigest::is_valid)
    }
}

/// The first part of an identity that an observation didn't record. A later read can't supply it for an earlier
/// row, because by then the same number can belong to another session.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MissingIdentity {
    /// The native generation, such as the start time of the server.
    Epoch,
    /// The server or replica that answered.
    Member,
    /// Whether that server held the writable database or a readable copy.
    Role,
    /// The saved row of the participant itself.
    Original,
    /// The generation of the session, such as its login time.
    Session,
    /// The database that the request ran in.
    Database,
    /// The statement. A request between statements has none.
    Statement,
    /// The wait that the question is about.
    Wait,
    /// The task that held the page.
    Holder,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DiagnosticAnalysisIssue {
    /// Accepted and waiting for its turn. Nothing has been read yet, so no evidence is missing.
    Queued,
    /// The polls take so much of the time that the follow-up never fits between two of them.
    NoGapBetweenPolls,
    /// Nothing is read from the pool of its database, because these two databases of it gave no answer.
    PoolRests {
        since: String,
        databases: [String; 2],
    },
    /// This try broke a rule: while the question was planned, or because its answer was damaged or is about something
    /// else. The collector tries again after a pause.
    NotPlanned {
        rule: Option<String>,
    },
    /// The same, after so many tries that nobody asks it any more.
    GivenUp {
        rule: String,
        tries: u32,
    },
    CostUnqualified,
    PolicyChanged,
    MissingNativeIdentity {
        part: MissingIdentity,
    },
    NativeContextGone,
    /// The wait was over, and the read still brought statements that the poll had named.
    OnlyStatements,
    SourceChanged,
    SourceUnavailable {
        code: Option<ErrorCode>,
        stopped: Option<CollectionStop>,
    },
    /// A check of the server's load put it off, before the read or between two parts of it. The load says what was
    /// measured, or what is missing.
    PutOff {
        load: PressureReading,
    },
    /// The server is healthy, and it says what keeps it from answering this one question.
    Refused {
        refusal: SourceRefusal,
    },
    BudgetExhausted,
    Unsupported,
    EvidenceUnavailable,
    /// Nothing on the collector's own disk shows that the connection recorded the original, as after the loss of that
    /// disk. The archive doesn't say so either, and without the proof nobody may ask a server about it.
    ConnectionUnproven,
    /// None of the saved connections has led to the place of the incident for some time, so there is nobody to ask.
    NoRoute,
    /// The incident turned out to be about the same as another one, which has the question.
    AskedByAnother,
    Interrupted,
    Capacity,
}

impl DiagnosticAnalysisIssue {
    /// A read, or a part of it, ran into its time limit, and the server confirmed that it stopped.
    pub fn not_in_time() -> Self {
        Self::SourceUnavailable { code: Some(ErrorCode::Timeout), stopped: Some(CollectionStop::TimedOut) }
    }

    pub fn is_not_in_time(&self) -> bool {
        matches!(self, Self::SourceUnavailable { stopped: Some(CollectionStop::TimedOut), .. })
    }

    /// The source refused the login itself. A failed login, a timeout or a busy server is not this.
    pub fn lacks_permission(&self) -> bool {
        matches!(
            self,
            Self::SourceUnavailable { code: Some(ErrorCode::PermissionDenied), .. }
                | Self::Refused { refusal: SourceRefusal::MissingRight { .. } }
        )
    }
}

#[cfg(test)]
mod tests;
