//! Closed per-engine fact catalogs across live scans, background captures, and warehouse storage.
//!
//! Each engine defines **one** fact enum (`MssqlFact`, `PostgresFact`, `MysqlFact`, `YugabyteFact`, `ClickhouseFact`,
//! `SqliteFact`), carried inside [`EngineFact`]. Shared code may inspect portable [`crate::ObservationBody`] variants;
//! only `<engine>` modules (`providers/culprit-<engine>`, `checks/<engine>`, `views/<engine>`) may name or match any
//! per-engine fact enum.

pub mod clickhouse;
pub mod mssql;
pub mod mysql;
pub mod postgres;
pub mod sqlite;
pub mod yugabyte;

pub use clickhouse::ClickhouseFact;
pub use mssql::MssqlFact;
pub use mysql::MysqlFact;
pub use postgres::PostgresFact;
pub use sqlite::SqliteFact;
pub use yugabyte::YugabyteFact;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::operations::{
    ClusterHealth, FreezeAge, IndexUsageScope, LoggedFailure, OperationalCounter, SequenceCapacity, SpaceUsage,
    SqliteFileHealth,
};
use crate::telemetry::DefinitionReference;
use crate::{ObservationBody, Snapshot};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "engine", content = "fact", rename_all = "lowercase")]
#[ts(export)]
pub enum EngineFact {
    Mssql(MssqlFact),
    Postgres(PostgresFact),
    Mysql(MysqlFact),
    Yugabyte(YugabyteFact),
    Clickhouse(ClickhouseFact),
    Sqlite(SqliteFact),
}

impl EngineFact {
    pub fn engine(&self) -> crate::Engine {
        match self {
            Self::Mssql(_) => crate::Engine::Mssql,
            Self::Postgres(_) => crate::Engine::Postgres,
            Self::Mysql(_) => crate::Engine::Mysql,
            Self::Yugabyte(_) => crate::Engine::Yugabyte,
            Self::Clickhouse(_) => crate::Engine::Clickhouse,
            Self::Sqlite(_) => crate::Engine::Sqlite,
        }
    }

    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_sample(),
            Self::Postgres(fact) => fact.is_valid_sample(),
            Self::Mysql(fact) => fact.is_valid_sample(),
            Self::Yugabyte(fact) => fact.is_valid_sample(),
            Self::Clickhouse(fact) => fact.is_valid_sample(),
            Self::Sqlite(fact) => fact.is_valid_sample(),
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_sample_key(key),
            Self::Postgres(fact) => fact.matches_sample_key(key),
            Self::Mysql(fact) => fact.matches_sample_key(key),
            Self::Yugabyte(fact) => fact.matches_sample_key(key),
            Self::Clickhouse(fact) => fact.matches_sample_key(key),
            Self::Sqlite(fact) => fact.matches_sample_key(key),
        }
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_sample_source(source),
            Self::Postgres(fact) => fact.matches_sample_source(source),
            Self::Mysql(fact) => fact.matches_sample_source(source),
            Self::Yugabyte(fact) => fact.matches_sample_source(source),
            Self::Clickhouse(fact) => fact.matches_sample_source(source),
            Self::Sqlite(fact) => fact.matches_sample_source(source),
        }
    }

    pub(crate) fn redact_sample(&mut self, engine: crate::Engine) {
        match self {
            Self::Mssql(fact) => fact.redact_sample(engine),
            Self::Postgres(fact) => fact.redact_sample(engine),
            Self::Mysql(fact) => fact.redact_sample(),
            Self::Yugabyte(_) | Self::Sqlite(_) => {}
            Self::Clickhouse(fact) => fact.redact_sample(),
        }
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::Mssql(fact) => fact.definition_fields(prefix),
            Self::Postgres(fact) => fact.definition_fields(prefix),
            Self::Clickhouse(fact) => fact.definition_fields(prefix),
            Self::Mysql(_) | Self::Yugabyte(_) | Self::Sqlite(_) => Vec::new(),
        }
    }

    pub(crate) fn default_sample_scope(&self) -> crate::MeasurementScope {
        use crate::MeasurementScope;
        match self {
            Self::Mssql(
                MssqlFact::MssqlInstanceResources(_)
                | MssqlFact::MssqlWorkerStarvation(_)
                | MssqlFact::MssqlOutOfMemory(_)
                | MssqlFact::MssqlExtendedEvent(_)
                | MssqlFact::MssqlAgentJob(_)
                | MssqlFact::MssqlAgentStep(_)
                | MssqlFact::MssqlAgentHistory(_)
                | MssqlFact::MssqlAgentContext(_)
                | MssqlFact::CompilerWaiter(_)
                | MssqlFact::TaskSpace(_),
            )
            | Self::Postgres(PostgresFact::PostgresLog(_))
            | Self::Mysql(
                MysqlFact::MysqlErrorLog(_) | MysqlFact::MysqlGroupReplication(_) | MysqlFact::MariadbGalera(_),
            )
            | Self::Yugabyte(YugabyteFact::Termination(_))
            | Self::Clickhouse(_) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    pub fn jobs_from_source(
        source: &crate::telemetry::CollectionDescription,
        observations: Vec<crate::Observation>,
        read_complete: bool,
    ) -> crate::Result<Self> {
        use crate::telemetry::{
            CollectionStop, MssqlAgentJobsSnapshot, MysqlEventsSnapshot, SourceObservation, TimescaleJobsSnapshot,
        };
        let SourceObservation::EngineSnapshot { scope, .. } = &source.observation else {
            return Err(CollectionStop::InvalidPage.error());
        };
        match scope {
            Self::Mssql(MssqlFact::MssqlAgentJobsScope { .. }) => {
                let snapshot = MssqlAgentJobsSnapshot::from_source(source, observations)?;
                if !snapshot.is_valid_read(read_complete) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Self::Mssql(MssqlFact::AgentJobs { snapshot: Box::new(snapshot), read_complete }))
            }
            Self::Postgres(PostgresFact::TimescaleJobsScope { .. }) => {
                let snapshot = TimescaleJobsSnapshot::from_source(source, observations)?;
                if !snapshot.is_valid_read(read_complete) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Self::Postgres(PostgresFact::TimescaleJobs { snapshot: Box::new(snapshot), read_complete }))
            }
            Self::Mysql(MysqlFact::MysqlEventsScope { .. }) => {
                let snapshot = MysqlEventsSnapshot::from_source(source, observations)?;
                if !snapshot.is_valid_read(read_complete) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Self::Mysql(MysqlFact::ScheduledEvents { snapshot: Box::new(snapshot), read_complete }))
            }
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }

    pub fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::Mssql(MssqlFact::AgentJobs { snapshot, read_complete }) => snapshot.is_valid_read(*read_complete),
            Self::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete }) => {
                snapshot.is_valid_read(*read_complete)
            }
            Self::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete }) => {
                snapshot.is_valid_read(*read_complete)
            }
            _ => false,
        }
    }

    pub fn jobs_context(&self) -> Option<&crate::telemetry::NativeReadContext> {
        match self {
            Self::Mssql(MssqlFact::AgentJobs { snapshot, .. }) => Some(&snapshot.context),
            Self::Postgres(PostgresFact::TimescaleJobs { snapshot, .. }) => Some(&snapshot.context),
            Self::Mysql(MysqlFact::ScheduledEvents { snapshot, .. }) => Some(&snapshot.context),
            _ => None,
        }
    }

    pub fn native_failures_from_observations(
        engine: crate::Engine,
        source: String,
        observed_from: String,
        observed_until: String,
        resource: Option<crate::telemetry::SharedResourceIdentity>,
        observations: &[crate::Observation],
    ) -> crate::Result<Self> {
        use crate::telemetry::{
            CollectionStop, MssqlExtendedEventsSnapshot, MysqlErrorLogSnapshot, PostgresLogFailuresSnapshot,
        };
        let invalid = || CollectionStop::InvalidPage.error();
        match engine {
            crate::Engine::Mssql => {
                let mut rows = observations
                    .iter()
                    .map(|obs| match &obs.body {
                        ObservationBody::Engine(Self::Mssql(MssqlFact::MssqlExtendedEvent(row))) => {
                            Ok(row.as_ref().clone())
                        }
                        _ => Err(invalid()),
                    })
                    .collect::<crate::Result<Vec<_>>>()?;
                rows.sort_by_key(|row| row.position);
                let snapshot =
                    MssqlExtendedEventsSnapshot { source, observed_from, observed_until, resource, observations: rows };
                snapshot
                    .is_valid()
                    .then(|| Self::Mssql(MssqlFact::ExtendedEvents(Box::new(snapshot))))
                    .ok_or_else(invalid)
            }
            crate::Engine::Postgres => {
                let mut rows = observations
                    .iter()
                    .map(|obs| match &obs.body {
                        ObservationBody::Engine(Self::Postgres(PostgresFact::PostgresLog(row))) => {
                            Ok(row.as_ref().clone())
                        }
                        _ => Err(invalid()),
                    })
                    .collect::<crate::Result<Vec<_>>>()?;
                rows.sort_by_key(|row| row.position);
                let snapshot =
                    PostgresLogFailuresSnapshot { source, observed_from, observed_until, resource, observations: rows };
                snapshot
                    .is_valid()
                    .then(|| Self::Postgres(PostgresFact::LogFailures(Box::new(snapshot))))
                    .ok_or_else(invalid)
            }
            crate::Engine::Mysql => {
                let mut rows = observations
                    .iter()
                    .map(|obs| match &obs.body {
                        ObservationBody::Engine(Self::Mysql(MysqlFact::MysqlErrorLog(row))) => Ok(row.as_ref().clone()),
                        _ => Err(invalid()),
                    })
                    .collect::<crate::Result<Vec<_>>>()?;
                rows.sort_by_key(|row| row.position);
                let snapshot =
                    MysqlErrorLogSnapshot { source, observed_from, observed_until, resource, observations: rows };
                snapshot.is_valid().then(|| Self::Mysql(MysqlFact::ErrorLog(Box::new(snapshot)))).ok_or_else(invalid)
            }
            _ => Err(invalid()),
        }
    }

    pub fn is_valid_native_failures_read(&self) -> bool {
        match self {
            Self::Mssql(MssqlFact::ExtendedEvents(s)) => s.is_valid(),
            Self::Postgres(PostgresFact::LogFailures(s)) => s.is_valid(),
            Self::Mysql(MysqlFact::ErrorLog(s)) => s.is_valid(),
            _ => false,
        }
    }

    pub fn native_failures_count(&self) -> Option<usize> {
        match self {
            Self::Mssql(MssqlFact::ExtendedEvents(s)) => Some(s.observations.len()),
            Self::Postgres(PostgresFact::LogFailures(s)) => Some(s.observations.len()),
            Self::Mysql(MysqlFact::ErrorLog(s)) => Some(s.observations.len()),
            _ => None,
        }
    }
}

/// Summary of counter and file-health observations for CLI/MCP `waits` views, omitting private raw captures.
#[derive(Serialize)]
pub struct CountersSummary<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_usage_scope: Option<IndexUsageScope>,
    pub log_failures: Vec<&'a LoggedFailure>,
    pub spaces: Vec<&'a SpaceUsage>,
    pub counters: Vec<&'a OperationalCounter>,
    pub sequences: Vec<&'a SequenceCapacity>,
    pub multixacts: Vec<&'a FreezeAge>,
    pub sqlite: Option<&'a SqliteFileHealth>,
    pub cluster: Option<&'a ClusterHealth>,
}

impl Snapshot {
    /// Borrow the lightweight counter and health summary without serializing or cloning raw histories and captures.
    pub fn counters_summary(&self) -> CountersSummary<'_> {
        CountersSummary {
            index_usage_scope: self.index_usage_scope(),
            log_failures: self.log_failures().collect(),
            spaces: self.spaces().collect(),
            counters: self.counters().collect(),
            sequences: self.sequences().collect(),
            multixacts: postgres::multixacts(self).collect(),
            sqlite: sqlite::file_health(self),
            cluster: mysql::cluster_health(self),
        }
    }

    /// Whether the snapshot recorded any operational counter, capacity, or file-health observation for the dashboard
    /// health tile when pressure signals are absent.
    pub fn has_operational_health(&self) -> bool {
        self.observations.iter().any(|obs| {
            matches!(
                &obs.body,
                ObservationBody::Space(_)
                    | ObservationBody::Counter(_)
                    | ObservationBody::Sequence(_)
                    | ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(_)))
                    | ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(_)))
                    | ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ClusterHealth(_)))
            )
        })
    }

    /// Native job diagnostics and retained error buffers are independent source-owned assessments of the opt-in.
    /// An explicit unavailable/not-applicable source still counts as assessed; it never becomes successful evidence.
    pub fn native_failure_diagnostics_assessed(&self) -> bool {
        let spec = self.server.engine.spec();
        self.observations.iter().any(|obs| {
            matches!(
                &obs.body,
                ObservationBody::Engine(
                    EngineFact::Mssql(MssqlFact::ExtendedEvents(_) | MssqlFact::AgentJobs { .. })
                        | EngineFact::Postgres(PostgresFact::LogFailures(_) | PostgresFact::TimescaleJobs { .. })
                        | EngineFact::Mysql(MysqlFact::ErrorLog(_) | MysqlFact::ScheduledEvents { .. })
                )
            )
        }) || self.sources.iter().any(|source| spec.is_native_failure_or_job_source(&source.source))
    }

    /// Borrow whichever maintenance-progress snapshot (`PostgresFact` or `YugabyteFact`) this snapshot carries.
    pub fn maintenance_progress(&self) -> Option<&crate::telemetry::MaintenanceProgressSnapshot> {
        postgres::maintenance_progress_read(self).or_else(|| yugabyte::maintenance_progress_read(self))
    }

    /// Borrow whichever scheduler/agent/event jobs fact (`MssqlFact`, `PostgresFact`, or `MysqlFact`) this snapshot carries.
    pub fn jobs_fact(&self) -> Option<&EngineFact> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Engine(
                fact @ (EngineFact::Mssql(MssqlFact::AgentJobs { .. })
                | EngineFact::Postgres(PostgresFact::TimescaleJobs { .. })
                | EngineFact::Mysql(MysqlFact::ScheduledEvents { .. })),
            ) => Some(fact),
            _ => None,
        })
    }

    pub fn jobs_fact_mut(&mut self) -> Option<&mut EngineFact> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::Engine(
                fact @ (EngineFact::Mssql(MssqlFact::AgentJobs { .. })
                | EngineFact::Postgres(PostgresFact::TimescaleJobs { .. })
                | EngineFact::Mysql(MysqlFact::ScheduledEvents { .. })),
            ) => Some(fact),
            _ => None,
        })
    }

    pub fn set_jobs_fact(&mut self, value: Option<EngineFact>) {
        self.observations.retain(|obs| {
            !matches!(
                &obs.body,
                ObservationBody::Engine(
                    EngineFact::Mssql(MssqlFact::AgentJobs { .. })
                        | EngineFact::Postgres(PostgresFact::TimescaleJobs { .. })
                        | EngineFact::Mysql(MysqlFact::ScheduledEvents { .. })
                )
            )
        });
        if let Some(fact) = value {
            match fact {
                EngineFact::Mssql(MssqlFact::AgentJobs { snapshot, read_complete }) => {
                    mssql::set_agent_jobs(self, Some((snapshot, read_complete)));
                }
                EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete }) => {
                    postgres::set_timescale_jobs(self, Some((snapshot, read_complete)));
                }
                EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete }) => {
                    mysql::set_scheduled_events(self, Some((snapshot, read_complete)));
                }
                _ => {}
            }
        }
    }

    /// Borrow whichever retained native-failures fact (`MssqlFact`, `PostgresFact`, or `MysqlFact`) this snapshot carries.
    pub fn native_failures_fact(&self) -> Option<&EngineFact> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Engine(
                fact @ (EngineFact::Mssql(MssqlFact::ExtendedEvents(_))
                | EngineFact::Postgres(PostgresFact::LogFailures(_))
                | EngineFact::Mysql(MysqlFact::ErrorLog(_))),
            ) => Some(fact),
            _ => None,
        })
    }

    pub fn set_native_failures_fact(&mut self, value: Option<EngineFact>) {
        self.observations.retain(|obs| {
            !matches!(
                &obs.body,
                ObservationBody::Engine(
                    EngineFact::Mssql(MssqlFact::ExtendedEvents(_))
                        | EngineFact::Postgres(PostgresFact::LogFailures(_))
                        | EngineFact::Mysql(MysqlFact::ErrorLog(_))
                )
            )
        });
        if let Some(fact) = value {
            match fact {
                EngineFact::Mssql(MssqlFact::ExtendedEvents(v)) => mssql::set_extended_events(self, Some(*v)),
                EngineFact::Postgres(PostgresFact::LogFailures(v)) => postgres::set_log_failures(self, Some(*v)),
                EngineFact::Mysql(MysqlFact::ErrorLog(v)) => mysql::set_error_log(self, Some(*v)),
                _ => {}
            }
        }
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut crate::telemetry::MaintenanceProgressSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::Engine(
                EngineFact::Postgres(PostgresFact::MaintenanceProgressRead(v))
                | EngineFact::Yugabyte(YugabyteFact::MaintenanceProgressRead(v)),
            ) => Some(v.as_mut()),
            _ => None,
        })
    }

    pub fn set_maintenance_progress(&mut self, value: Option<crate::telemetry::MaintenanceProgressSnapshot>) {
        self.observations.retain(|obs| {
            !matches!(
                &obs.body,
                ObservationBody::Engine(
                    EngineFact::Postgres(PostgresFact::MaintenanceProgressRead(_))
                        | EngineFact::Yugabyte(YugabyteFact::MaintenanceProgressRead(_))
                )
            )
        });
        if let Some(value) = value {
            match value.context.target.engine() {
                crate::Engine::Yugabyte => yugabyte::set_maintenance_progress_read(self, Some(value)),
                _ => postgres::set_maintenance_progress_read(self, Some(value)),
            }
        }
    }

    pub fn render_observation_messages(&mut self) {
        for obs in &mut self.observations {
            match &mut obs.body {
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::IndexedViews(catalog))) => {
                    catalog.source.refresh_language();
                }
                ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::NodeResources(resources))) => {
                    resources.source.render();
                    resources.notes.iter_mut().for_each(crate::LocalizedText::render);
                    for memory in resources.nodes.iter_mut().filter_map(|node| node.process_memory.as_mut()) {
                        memory.name.render();
                    }
                }
                ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::ActivityHistory(history))) => {
                    history.period.source.render();
                    history.period.notes.iter_mut().for_each(crate::LocalizedText::render);
                }
                ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::TerminationHistory(history))) => {
                    history.source.render();
                    history.visibility.render();
                    history.notes.iter_mut().for_each(crate::LocalizedText::render);
                }
                _ => {}
            }
        }
    }

    pub fn clear_observation_recorded_text(&mut self) {
        for obs in &mut self.observations {
            match &mut obs.body {
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::IndexedViews(catalog))) => {
                    if let Some(reason) = catalog.source.reason.as_mut() {
                        reason.clear_rendered();
                    }
                }
                ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::NodeResources(resources))) => {
                    resources.source.clear_rendered();
                    resources.notes.iter_mut().for_each(crate::LocalizedText::clear_rendered);
                    for memory in resources.nodes.iter_mut().filter_map(|node| node.process_memory.as_mut()) {
                        memory.name.clear_rendered();
                    }
                }
                ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::ActivityHistory(history))) => {
                    history.period.source.clear_rendered();
                    history.period.notes.iter_mut().for_each(crate::LocalizedText::clear_rendered);
                }
                ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::TerminationHistory(history))) => {
                    history.source.clear_rendered();
                    history.visibility.clear_rendered();
                    history.notes.iter_mut().for_each(crate::LocalizedText::clear_rendered);
                }
                _ => {}
            }
        }
    }
}
