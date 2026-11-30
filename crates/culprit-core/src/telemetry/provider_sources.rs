//! Canonical provider telemetry source identifiers and typed YSQL termination observations.
//!
//! Shared classification and qualification code in `culprit-core` imports these constants and typed
//! records rather than matching ad-hoc provider string literals or decoding JSON out of `NativeIdentity.id`.

use super::*;
use crate::{Engine, MeasurementScope, TerminationReason};

pub const POSTGRES_CLEANUP_SOURCE: &str = "postgres-cleanup";
pub const POSTGRES_SEQUENCES_SOURCE: &str = "postgres-sequences";
pub const POSTGRES_OPERATIONAL_STATE_SOURCE: &str = "postgres-operational-state";
pub const POSTGRES_INSTANCE_STATE_SOURCE: &str = "postgres-instance-state";
pub const POSTGRES_REPLICATION_SOURCE: &str = "postgres-replication";
pub const POSTGRES_STATEMENT_COUNTERS_SOURCE: &str = "postgres-statement-counters";
pub const POSTGRES_STATEMENT_DEFINITIONS_SOURCE: &str = "postgres-statement-definitions";
pub const POSTGRES_SETTINGS_SOURCE: &str = "postgres-settings";
pub const POSTGRES_TABLES_SOURCE: &str = "postgres-tables";
pub const POSTGRES_INDEXES_SOURCE: &str = "postgres-indexes";

pub const MYSQL_SOURCE_PREFIX: &str = "mysql-";
pub const MYSQL_TABLES_SOURCE: &str = "mysql-information_schema.tables";
pub const MYSQL_GLOBAL_STATUS_SOURCE: &str = "mysql-global-status";
pub const MYSQL_REPLICATION_CHANNELS_SOURCE: &str = "mysql-replication-channels";

pub const MSSQL_REPLICATION_STATE_SOURCE: &str = "replication-state";

pub const YSQL_OPERATIONAL_SOURCE_PREFIX: &str = "ysql-operational-";
pub const YB_TERMINATED_QUERIES_SOURCE: &str = "yb_terminated_queries";
pub const YB_SERVERS_METRICS_SOURCE: &str = "yb_servers_metrics";

pub fn mysql_telemetry_source(native_source: &str) -> String {
    format!("{MYSQL_SOURCE_PREFIX}{native_source}")
}

pub fn ysql_operational_source(node: &str) -> String {
    format!("{YSQL_OPERATIONAL_SOURCE_PREFIX}{node}")
}

pub fn ysql_operational_node(source: &str) -> Option<&str> {
    source.strip_prefix(YSQL_OPERATIONAL_SOURCE_PREFIX).filter(|node| crate::engines::ysql_node_member(node).is_some())
}

/// One retained query-termination record from `pg_catalog.yb_terminated_queries` on a specific YSQL node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct YsqlTerminationObservation {
    pub node: String,
    pub database_oid: u32,
    pub emitter_node: Option<String>,
    pub query_id: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: String,
    pub reason: TerminationReason,
    pub history_complete: bool,
}

impl YsqlTerminationObservation {
    pub fn key(&self) -> Result<String> {
        let bytes = serde_json::to_vec(&(
            "ysql-termination-v1",
            &self.node,
            self.database_oid,
            &self.emitter_node,
            &self.query_id,
            &self.started_at,
            &self.ended_at,
            self.reason,
        ))
        .map_err(|_| CollectionStop::InvalidPage.error())?;
        Ok(digest(&bytes))
    }

    pub fn is_valid(&self) -> bool {
        crate::engines::ysql_node_member(&self.node).is_some()
            && self.database_oid > 0
            && self.emitter_node.as_deref().is_none_or(|emitter| !emitter.is_empty() && emitter.len() <= 128)
            && self.query_id.as_deref().is_none_or(|query| !query.is_empty() && query.len() <= 128)
            && self.ended_at.len() <= 64
            && DateTime::parse_from_rfc3339(&self.ended_at).is_ok()
            && self.started_at.as_deref().is_none_or(|start| ObservationBounds::new(start, &self.ended_at).is_some())
    }

    pub fn fits_source(&self, header: &CollectionDescription) -> bool {
        self.is_valid()
            && header.target.engine() == Engine::Yugabyte
            && header.target.database().is_some()
            && header.partition == SourcePartition::Target
            && ysql_operational_node(&header.source) == Some(self.node.as_str())
            && header
                .observation
                .snapshot()
                .is_some_and(|snapshot| ObservationBounds::new(&self.ended_at, &snapshot.observed_until).is_some())
    }

    pub fn measurement_scope(&self) -> MeasurementScope {
        MeasurementScope::Node
    }
}
