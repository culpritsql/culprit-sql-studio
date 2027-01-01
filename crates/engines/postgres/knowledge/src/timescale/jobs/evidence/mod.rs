//! Native Timescale scheduler evidence, independent of the host's capture envelope.
use std::collections::{BTreeMap, BTreeSet};

use crate::facts::rows::{FactIn, OwnRow};
use chrono::DateTime;
use culprit_model::{
    Counter, Error, MeasurementScope, NativeIdentity, ObservationBounds, Result, SourceState, StateSourceCoverage,
    plan::digest, time::canonical_time, valid_digest,
};
use culprit_postgres_portable::ID;
use culprit_protocol::{
    CollectionStop, SourcePartition,
    declared_reads::{ReadRow, Shared, Texts},
    own_rows::StoredRow,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod continuous_aggregates;
pub mod decode;
mod freshness;
pub mod incidents;
mod original;
mod points;
#[cfg(test)]
mod tests;
pub use continuous_aggregates::{
    MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS, TimescaleContinuousAggregate, TimescaleInvalidation,
    TimescaleMaterialization, TimescaleRelationLabel,
};
pub use freshness::TimescaleMaterializationObjective;
pub use original::{FailedJobRun, SchedulerIncident, TimescaleOriginal};
pub use points::{
    TimescaleJobLastRun, TimescaleJobProcedure, TimescaleJobProcedureOrigin, TimescaleJobRun, TimescaleJobState,
    TimescaleJobStatistics, TimescaleJobTimestamp, TimescaleReportedJobProcedure, TimescaleReportedJobState,
};

#[derive(Clone, Copy)]
pub enum TimescaleJobPoint<'a> {
    State(&'a TimescaleJobState),
    Run(&'a TimescaleJobRun),
    Aggregate(&'a TimescaleContinuousAggregate),
}

fn counter(value: &str) -> bool {
    Counter::parse(value).is_ok()
}
fn oid(value: &str) -> bool {
    counter(value) && value.parse::<u32>().is_ok_and(|value| value > 0)
}
fn label(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.contains('\0')
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

pub const TIMESCALE_JOBS_SOURCE: &str = super::JOBS.name;
pub const TIMESCALE_JOB_RUNS_SOURCE: &str = super::JOB_RUNS.name;
pub const TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE: &str = super::CONTINUOUS_AGGREGATES.name;
pub const MAX_JOB_STATE_ROWS: u32 = 256;
pub const MAX_JOB_RUN_ROWS: u32 = 256;
/// Each of the three lists has places of its own.
pub const MAX_TIMESCALE_JOB_OBSERVATIONS: usize =
    (MAX_JOB_STATE_ROWS + MAX_JOB_RUN_ROWS + MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS) as usize;
pub const MAX_TIMESCALE_JOB_LABEL_BYTES: usize = 1024;
pub const TIMESCALE_JOB_HISTORY_HOURS: i64 = 24;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum TimescaleJobViewKind {
    Jobs,
    Statistics,
    History,
    Errors,
    ContinuousAggregates,
}
impl TimescaleJobViewKind {
    /// Every login has it until somebody takes it away.
    pub fn right(self) -> String {
        format!("SELECT ON timescaledb_information.{}", self.native_name())
    }

    pub fn native_name(self) -> &'static str {
        match self {
            Self::Jobs => "jobs",
            Self::Statistics => "job_stats",
            Self::History => "job_history",
            Self::Errors => "job_errors",
            Self::ContinuousAggregates => "continuous_aggregates",
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum TimescaleJobViewState {
    Available,
    Missing,
    PermissionDenied,
    UnsupportedColumns,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct TimescaleJobViewCapability {
    pub kind: TimescaleJobViewKind,
    pub state: TimescaleJobViewState,
    /// OID and discovered column fingerprint belong to this extension/database capture, not a global incarnation.
    pub identity: Option<NativeIdentity>,
}
impl TimescaleJobViewCapability {
    fn is_valid(&self, extension: Option<&NativeIdentity>) -> bool {
        match (&self.identity, self.state) {
            (None, TimescaleJobViewState::Missing) => true,
            (Some(identity), state) if state != TimescaleJobViewState::Missing => {
                identity.is_valid()
                    && oid(&identity.id)
                    && identity.qualifiers.len() == 3
                    && identity.qualifiers.get("view").map(String::as_str) == Some(self.kind.native_name())
                    && identity.qualifiers.get("columns").is_some_and(|value| valid_digest(value))
                    && extension
                        .is_some_and(|extension| identity.qualifiers.get("extension_oid") == Some(&extension.id))
            }
            _ => false,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum TimescaleJobRunVisibility {
    DatabaseOwner,
    JobOwners,
    Unknown,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct TimescaleJobRunWindow {
    pub from: String,
    pub until: String,
}
impl TimescaleJobRunWindow {
    pub fn contains(&self, at: &str) -> bool {
        ObservationBounds::new(&self.from, &self.until).is_some_and(|bounds| bounds.contains(at))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = ID)]
pub struct TimescaleJobsMetadata {
    /// Extension OID, database OID and installed version; none means the extension was not present.
    pub extension: Option<NativeIdentity>,
    pub views: Vec<TimescaleJobViewCapability>,
    pub run_view: Option<TimescaleJobViewKind>,
    pub run_visibility: TimescaleJobRunVisibility,
    pub successful_runs_logged: Option<bool>,
    /// The selected native start-time window is not a guaranteed retention period.
    pub run_window: TimescaleJobRunWindow,
    pub database_writable: Option<bool>,
}
impl TimescaleJobsMetadata {
    pub fn view(&self, kind: TimescaleJobViewKind) -> Option<&TimescaleJobViewCapability> {
        self.views.iter().find(|view| view.kind == kind)
    }
    pub fn available(&self, kind: TimescaleJobViewKind) -> bool {
        self.view(kind).is_some_and(|view| view.state == TimescaleJobViewState::Available)
    }
    /// The server shows the runs of a job to its owner and to the owner of the database.
    pub fn shows_runs_of(&self, state: &TimescaleJobState) -> bool {
        self.run_visibility == TimescaleJobRunVisibility::DatabaseOwner || state.runs_shown
    }
    pub fn is_valid(&self) -> bool {
        if self.views.len() != 5 || ObservationBounds::new(&self.run_window.from, &self.run_window.until).is_none() {
            return false;
        }
        let mut kinds = BTreeSet::new();
        if !self.views.iter().all(|view| kinds.insert(view.kind) && view.is_valid(self.extension.as_ref())) {
            return false;
        }
        match &self.extension {
            None => {
                self.views.iter().all(|view| view.state == TimescaleJobViewState::Missing)
                    && self.run_view.is_none()
                    && self.run_visibility == TimescaleJobRunVisibility::Unknown
                    && self.successful_runs_logged.is_none()
            }
            Some(extension) => {
                extension.is_valid()
                    && oid(&extension.id)
                    && extension.qualifiers.len() == 2
                    && extension.qualifiers.get("database_oid").is_some_and(|value| oid(value))
                    && extension.qualifiers.get("version").is_some_and(|value| label(value, 128))
                    && self.run_view.is_none_or(|kind| {
                        matches!(kind, TimescaleJobViewKind::History | TimescaleJobViewKind::Errors)
                            && self.available(kind)
                    })
            }
        }
    }
    pub fn accepts(&self, from: &str, until: &str, source: &str, row: TimescaleJobPoint<'_>) -> bool {
        let bounds = ObservationBounds::new(from, until);
        match row {
            TimescaleJobPoint::State(point) => {
                source == TIMESCALE_JOBS_SOURCE
                    && self.available(TimescaleJobViewKind::Jobs)
                    && bounds.is_some_and(|bounds| bounds.contains(&point.observed_at))
                    && (point.statistics.is_none() || self.available(TimescaleJobViewKind::Statistics))
            }
            TimescaleJobPoint::Run(point) => {
                source == TIMESCALE_JOB_RUNS_SOURCE
                    && bounds.is_some_and(|bounds| bounds.contains(&point.observed_at))
                    && self.run_window.contains(&point.started_at)
                    && point.procedure.as_ref().is_none_or(|procedure| {
                        procedure.origin == TimescaleJobProcedureOrigin::Unknown
                            || self
                                .run_view
                                .zip(self.extension.as_ref().and_then(|extension| extension.qualifiers.get("version")))
                                .is_some_and(|(view, version)| {
                                    procedure.origin == TimescaleJobProcedureOrigin::for_view(version, view)
                                })
                    })
                    && match self.run_view {
                        Some(TimescaleJobViewKind::History) => point.native_run_id.is_some(),
                        Some(TimescaleJobViewKind::Errors) => {
                            point.native_run_id.is_none() && point.succeeded.is_none()
                        }
                        _ => false,
                    }
            }
            TimescaleJobPoint::Aggregate(point) => {
                source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE
                    && self.available(TimescaleJobViewKind::ContinuousAggregates)
                    && point.objective().is_none_or(|objective| {
                        self.extension.as_ref().and_then(|ext| ext.key().ok()).as_ref() == Some(&objective.extension)
                    })
                    && bounds.is_some_and(|bounds| bounds.contains(&point.observed_at))
            }
        }
    }
    pub fn matches_population(&self, from: &str, records: u32, sources: &[StateSourceCoverage]) -> bool {
        self.is_valid()
            && records as usize <= MAX_TIMESCALE_JOB_OBSERVATIONS
            && sources.len() == 3
            && sources.iter().all(|source| {
                source.source != TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE
                    || source.records <= MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS
            })
            && sources.iter().map(|source| source.source.as_str()).collect::<BTreeSet<_>>()
                == BTreeSet::from([
                    TIMESCALE_JOBS_SOURCE,
                    TIMESCALE_JOB_RUNS_SOURCE,
                    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
                ])
            && canonical_time(&self.run_window.until).ok() == canonical_time(from).ok()
    }
}

/// The scheduler runs in one server process, so its rows belong to that run of the server.
pub(crate) fn names_its_server(partition: &SourcePartition) -> bool {
    matches!(partition, SourcePartition::InstanceLocal { epoch: Some(_), .. })
}

/// The host identifies the original row and supplies the already validated native point.
pub trait SchedulerRow {
    fn scheduler_point(&self) -> Option<(&str, &str, TimescaleJobPoint<'_>)>;
}

impl<Row: OwnRow> SchedulerRow for Row {
    fn scheduler_point(&self) -> Option<(&str, &str, TimescaleJobPoint<'_>)> {
        if !StoredRow::is_valid(self) {
            return None;
        }
        let sample = self.sample();
        let own: &FactIn<Row> = self.lend()?;
        Some((sample.source.as_str(), sample.key, own.as_scheduler_point()?))
    }
}

pub type TimescaleJobsSnapshot<Row> = culprit_protocol::scheduler::SchedulerSnapshot<TimescaleJobsMetadata, Row>;

impl<Row: SchedulerRow> culprit_protocol::scheduler::SchedulerMetadata<Row> for TimescaleJobsMetadata {
    fn accepts_snapshot(snapshot: &TimescaleJobsSnapshot<Row>, read_complete: bool) -> bool {
        if snapshot.sources.len() != 3
            || snapshot.sources.iter().any(|source| source.records as usize > MAX_TIMESCALE_JOB_OBSERVATIONS)
        {
            return false;
        }
        let records = snapshot.sources.iter().map(|source| source.records).sum();
        if !snapshot.context.is_valid()
            || snapshot.context.target.engine() != ID
            || snapshot.context.target.database().is_none()
            || !names_its_server(&snapshot.context.partition)
            || snapshot.context.database_writable != snapshot.metadata.database_writable
            || snapshot.context.observed_from.len() > 64
            || snapshot.context.observed_until.len() > 64
            || !snapshot.sources.iter().all(StateSourceCoverage::is_valid)
            || !snapshot.metadata.matches_population(&snapshot.context.observed_from, records, &snapshot.sources)
            || snapshot.observations.len() > MAX_TIMESCALE_JOB_OBSERVATIONS
        {
            return false;
        }
        let mut counts: BTreeMap<_, _> =
            snapshot.sources.iter().map(|source| (source.source.as_str(), (source, 0usize))).collect();
        let mut keys = BTreeSet::new();
        for row in &snapshot.observations {
            let Some((source, key, point)) = row.scheduler_point() else { return false };
            let Some((coverage, count)) = counts.get_mut(source) else { return false };
            if !snapshot.metadata.accepts(
                &snapshot.context.observed_from,
                &snapshot.context.observed_until,
                source,
                point,
            ) || !keys.insert((source, key))
                || !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
            {
                return false;
            }
            *count += 1;
        }
        counts.values().all(|(source, count)| {
            *count <= source.records as usize && (!read_complete || *count == source.records as usize)
        })
    }
}
