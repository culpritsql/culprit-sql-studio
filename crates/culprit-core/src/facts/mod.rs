//! Closed per-engine fact catalogs for snapshot observations and background telemetry.
//!
//! Shared code may inspect portable [`crate::ObservationBody`] variants (`Space`, `Counter`, `Sequence`, `Jobs`, …).
//! Only code inside an `<engine>` module (`providers/culprit-<engine>`, `checks/<engine>`, `views/<engine>`) may name
//! or pattern-match [`MssqlFact`], [`PostgresFact`], [`MysqlFact`], [`YugabyteFact`], [`ClickhouseFact`], or
//! [`SqliteFact`].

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

    pub fn render_observation_messages(&mut self) {
        for obs in &mut self.observations {
            match &mut obs.body {
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::IndexedViews(catalog))) => {
                    catalog.source.refresh_language();
                }
                ObservationBody::NodeResources(resources) => {
                    resources.source.render();
                    resources.notes.iter_mut().for_each(crate::LocalizedText::render);
                    for memory in resources.nodes.iter_mut().filter_map(|node| node.process_memory.as_mut()) {
                        memory.name.render();
                    }
                }
                ObservationBody::ActivityHistory(history) => {
                    history.period.source.render();
                    history.period.notes.iter_mut().for_each(crate::LocalizedText::render);
                }
                ObservationBody::TerminationHistory(history) => {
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
                ObservationBody::NodeResources(resources) => {
                    resources.source.clear_rendered();
                    resources.notes.iter_mut().for_each(crate::LocalizedText::clear_rendered);
                    for memory in resources.nodes.iter_mut().filter_map(|node| node.process_memory.as_mut()) {
                        memory.name.clear_rendered();
                    }
                }
                ObservationBody::ActivityHistory(history) => {
                    history.period.source.clear_rendered();
                    history.period.notes.iter_mut().for_each(crate::LocalizedText::clear_rendered);
                }
                ObservationBody::TerminationHistory(history) => {
                    history.source.clear_rendered();
                    history.visibility.clear_rendered();
                    history.notes.iter_mut().for_each(crate::LocalizedText::clear_rendered);
                }
                _ => {}
            }
        }
    }
}
