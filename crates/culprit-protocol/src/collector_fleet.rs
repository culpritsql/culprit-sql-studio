//! Fleet request and schedule contracts over portable values.
use chrono::{DateTime, Utc};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, Error, ErrorCode, Result, TelemetryInterval, ids::valid_evidence_key, t,
    time::canonical_time, valid_digest,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    CapturedRange, CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, FleetHealthInventory,
    FleetHealthSchedule, MAX_CURSOR_BYTES, MAX_HISTORY_WINDOW_SECONDS,
};

pub const MIN_ACTIVITY_POLL_SECONDS: u32 = 60;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ActivityPolicy {
    pub blocked_after_ms: u32,
    pub running_after_ms: u32,
}
impl Default for ActivityPolicy {
    fn default() -> Self {
        Self { blocked_after_ms: 30_000, running_after_ms: 60_000 }
    }
}
impl ActivityPolicy {
    pub fn validate(&self) -> Result<()> {
        if !(1_000..=604_800_000).contains(&self.blocked_after_ms)
            || !(1_000..=604_800_000).contains(&self.running_after_ms)
        {
            return Err(Error::invalid(t!("collection.invalid_budget")));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum MonitoringPolicy {
    Explicit,
    Standard {
        #[serde(default)]
        budget: CollectionBudget,
    },
}
impl Default for MonitoringPolicy {
    fn default() -> Self {
        Self::Standard { budget: CollectionBudget::default() }
    }
}
impl MonitoringPolicy {
    pub fn validate<D: Eq, S: FleetSubject>(&self, inventory: &FleetInventory<D, S>, shard: &str) -> Result<()> {
        match self {
            Self::Explicit => inventory.validate(shard),
            Self::Standard { budget } => {
                budget.validate()?;
                inventory.validate_assignments(shard)
            }
        }
    }
}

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
#[ts(rename = "IntervalDiscoveryPageFields", export_to = "protocol/")]
pub struct IntervalDiscoveryPage<P> {
    pub database: DatabaseIdentity,
    pub partition: P,
    pub source: String,
    /// Fixed at the first page; intervals closing during pagination belong to a subsequent discovery.
    pub observed_at: String,
    /// Earliest native interval metadata still present. It does not establish that runtime or waits were retained.
    pub metadata_from: Option<String>,
    pub intervals: Vec<TelemetryInterval>,
    pub next_cursor: Option<String>,
}
impl<P: DiscoveryPartition + Serialize> IntervalDiscoveryPage<P> {
    pub fn matches_request(&self, request: &IntervalDiscoveryRequest) -> bool {
        if request.validate().is_err() || !self.partition.qualifies(&self.database) {
            return false;
        }
        let Ok((from, until)) = request.bounds() else { return false };
        let Ok(observed) = DateTime::parse_from_rfc3339(&self.observed_at) else { return false };
        let mut ids = std::collections::BTreeSet::new();
        let mut preceding = None;
        valid_evidence_key(&self.source)
            && self.observed_at.len() <= 64
            && self.intervals.len() <= request.limit as usize
            && self.metadata_from.as_deref().is_none_or(|at| canonical_time(at).is_ok())
            && self.next_cursor.as_ref().is_none_or(|cursor| {
                !cursor.is_empty() && cursor.len() <= MAX_CURSOR_BYTES && request.cursor.as_ref() != Some(cursor)
            })
            && (self.next_cursor.is_none() || self.intervals.len() == request.limit as usize)
            && self.intervals.iter().all(|interval| {
                let times = DateTime::parse_from_rfc3339(&interval.from)
                    .ok()
                    .zip(DateTime::parse_from_rfc3339(&interval.until).ok());
                let Some((start, end)) = times else { return false };
                let ordered = preceding.is_none_or(|previous| previous <= (end, start));
                preceding = Some((end, start));
                valid_evidence_key(&interval.native_id)
                    && ids.insert(&interval.native_id)
                    && interval.from.len() <= 64
                    && interval.until.len() <= 64
                    && start < end
                    && end > from
                    && start < until
                    && end <= until
                    && end <= observed
                    && ordered
            })
            && serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= request.budget.page_bytes as usize)
    }
}

pub fn bounded_history_bounds(
    from: &str,
    until: &str,
    maximum_seconds: u32,
    invalid: fn() -> Error,
) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let parse = |value: &str| {
        if value.len() > 64 {
            return Err(invalid());
        }
        DateTime::parse_from_rfc3339(value).map(|time| time.with_timezone(&Utc)).map_err(|_| invalid())
    };
    let (from, until) = (parse(from)?, parse(until)?);
    if from >= until || until - from > chrono::Duration::seconds(i64::from(maximum_seconds)) {
        return Err(invalid());
    }
    Ok((from, until))
}

/// Bind a discovered interval to the same qualified scope used by its retained capture.
pub trait DiscoveryPartition {
    fn qualifies(&self, database: &DatabaseIdentity) -> bool;

    fn captured_interval(
        &self,
        database: &DatabaseIdentity,
        source: &str,
        interval: &TelemetryInterval,
    ) -> Result<CapturedRange>;
}

pub const MAX_FLEET_TARGETS: usize = 1_024;
pub const MAX_TARGET_SCHEDULES: usize = 32;
pub const MAX_HISTORY_LOOKBACK_SECONDS: u32 = MAX_INTERVAL_DISCOVERY_SECONDS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[ts(rename = "FleetInventoryFields", export_to = "protocol/")]
pub struct FleetInventory<D, S> {
    pub targets: Vec<FleetTarget<D, S>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[ts(rename = "FleetTargetFields", export_to = "protocol/")]
pub struct FleetTarget<D, S> {
    /// Stable logical assignment, separate from its connection route and native resource identity.
    pub id: String,
    pub connection: String,
    pub subject: S,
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
/// The host maps configured datasets to its admitted collection vocabulary.
pub trait ScheduledDataset: Sized {
    type Collection;

    fn collection(schedule: &ScheduledCollection<Self>) -> Self::Collection;
}

impl<D: ScheduledDataset> ScheduledCollection<D> {
    pub fn collection(&self) -> D::Collection {
        D::collection(self)
    }
}

/// Assignment metadata needs only a route kind and its stable key.
pub trait FleetSubject {
    fn validate(&self) -> Result<()>;
    fn is_configured_connection(&self) -> bool;
    fn is_shared(&self) -> bool;
    fn assignment_key(&self, connection: &str) -> Result<String>;
}

impl FleetSubject for CollectionSubject {
    fn validate(&self) -> Result<()> {
        CollectionSubject::validate(self)
    }

    fn is_configured_connection(&self) -> bool {
        matches!(self, Self::ConfiguredConnection { .. })
    }

    fn is_shared(&self) -> bool {
        matches!(self, Self::Shared { .. })
    }

    fn assignment_key(&self, connection: &str) -> Result<String> {
        self.validate()?;
        match self {
            Self::Database => serde_json::to_vec(&("database-route", connection))
                .map(|wire| culprit_model::plan::digest(&wire))
                .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
            Self::Shared { resource } => CollectionTarget::Shared(resource.clone()).telemetry_id(),
            Self::ConfiguredConnection { connection } => Ok(connection.id.clone()),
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

impl<D: Eq, S: FleetSubject> FleetInventory<D, S> {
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
            target.subject.validate()?;
            if target.subject.is_configured_connection() {
                return Err(invalid_inventory());
            }
            let assignment = (&target.shard, &target.admission_group);
            if !identifier(&target.id)
                || !identifier(&target.connection)
                || !identifier(&target.shard)
                || !identifier(&target.admission_group)
                || !targets.insert(&target.id)
                || !owners.insert(target.subject.assignment_key(&target.connection)?)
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
                if collection == ScheduleKind::QueryHistory && target.subject.is_shared() {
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
    pub fn validate(&self) -> Result<()> {
        if !identifier(&self.id)
            || !(MIN_ACTIVITY_POLL_SECONDS..=86_400).contains(&self.every_seconds)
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

impl<D: Eq, S: FleetSubject> FleetHealthInventory for FleetInventory<D, S> {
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
                    schedule: &schedule.id,
                    every_seconds: schedule.every_seconds,
                    jitter_seconds: schedule.jitter_seconds,
                    timeout_ms: schedule.budget.total_timeout_ms,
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
    pub manifest_sha256: Option<String>,
}

impl DiagnosticAttemptReceipt {
    pub fn is_valid(&self) -> bool {
        self.capture.is_valid() && self.manifest_sha256.as_deref().is_none_or(valid_digest)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DiagnosticAnalysisIssue {
    CostUnqualified,
    PolicyChanged,
    MissingNativeIdentity,
    NativeContextGone,
    SourceChanged,
    SourceUnavailable { code: Option<ErrorCode>, stopped: Option<CollectionStop> },
    BudgetExhausted,
    Unsupported,
    EvidenceUnavailable,
    Interrupted,
    Capacity,
}
