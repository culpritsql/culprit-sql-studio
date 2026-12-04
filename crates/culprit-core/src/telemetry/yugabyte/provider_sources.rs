//! Canonical YugabyteDB telemetry source identifiers and typed YSQL termination observations.

use super::*;
use crate::{EngineId, MeasurementScope, TerminationReason};

pub const YSQL_OPERATIONAL_SOURCE_PREFIX: &str = "ysql-operational-";
pub const YB_TERMINATED_QUERIES_SOURCE: &str = "yb_terminated_queries";
pub const YB_SERVERS_METRICS_SOURCE: &str = "yb_servers_metrics";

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
#[derive(crate::EngineOwners)]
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
        .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))?;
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
            && header.target.engine() == crate::engine_ids::YUGABYTE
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
