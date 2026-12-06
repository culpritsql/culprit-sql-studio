//! MariaDB Galera status projections for scans and selected captures.

use std::collections::BTreeMap;

use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    invalid,
    reads::{Availability, AvailabilityRule, Flavor, NativeEvidenceRow, ServerFeatures, row_text},
};

mod observation;
pub use crate::reads::GALERA_SOURCE as MARIADB_GALERA_SOURCE;
pub(crate) use observation::is_galera_member;
pub use observation::{MariadbGaleraMetadata, MariadbGaleraPoint};
pub const MARIADB_SERVER_UID_NAMESPACE: &str = "mariadb-server-uid";

pub const CONTEXT_SQL: &str = "SELECT @@GLOBAL.server_uid AS server_uid,
        (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME='WSREP_ON') AS wsrep_on,
        DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at";

pub fn supported(flavor: Flavor, version: &str) -> bool {
    AvailabilityRule::Galera.available(ServerFeatures {
        flavor,
        version,
        performance_schema: false,
        slow_log_table: false,
        quantile_columns: false,
    }) == Availability::Available
}

pub fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::message!("provider.mysql.galera.unsupported"))
}

pub fn decode_metadata(row: &impl NativeEvidenceRow) -> Result<MariadbGaleraMetadata> {
    let metadata = MariadbGaleraMetadata {
        observed_at: row_text(row, "observed_at")?,
        enabled: flag(row.native_text("wsrep_on")?.as_deref())?,
    };
    if !metadata.is_valid() {
        return Err(invalid());
    }
    Ok(metadata)
}

pub fn describes_population(records: u32, sources: &[culprit_model::StateSourceCoverage]) -> bool {
    records <= 1 && matches!(sources, [source] if source.source == MARIADB_GALERA_SOURCE && source.records == records)
}

const SCAN_FIELDS: [&str; 5] = [
    "wsrep_ready",
    "wsrep_connected",
    "wsrep_cluster_status",
    "wsrep_local_state_comment",
    "wsrep_flow_control_paused",
];
pub const MARIADB_GALERA_FIELDS: [&str; 17] = [
    "wsrep_ready",
    "wsrep_connected",
    "wsrep_cluster_status",
    "wsrep_local_state",
    "wsrep_local_state_comment",
    "wsrep_cluster_size",
    "wsrep_cluster_state_uuid",
    "wsrep_local_state_uuid",
    "wsrep_gcomm_uuid",
    "wsrep_local_recv_queue",
    "wsrep_local_send_queue",
    "wsrep_local_cert_failures",
    "wsrep_local_bf_aborts",
    "wsrep_local_replays",
    "wsrep_local_commits",
    "wsrep_flow_control_paused",
    "wsrep_flow_control_paused_ns",
];

#[derive(Clone, Copy)]
pub enum GaleraRead {
    Scan,
    Selected,
}

impl GaleraRead {
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Scan => &SCAN_FIELDS,
            Self::Selected => &MARIADB_GALERA_FIELDS,
        }
    }

    pub fn query(self) -> String {
        let names = self
            .fields()
            .iter()
            .map(|name| culprit_mysql_portable::quote_string_literal(name))
            .collect::<Vec<_>>()
            .join(", ");
        format!("SHOW GLOBAL STATUS WHERE Variable_name IN ({names})")
    }
}

pub fn galera_status_query() -> String {
    GaleraRead::Selected.query()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ClusterHealth {
    pub ready: Option<bool>,
    pub connected: Option<bool>,
    pub primary_component: Option<bool>,
    pub local_state: Option<String>,
    pub flow_control_paused: Option<f64>,
}

pub struct Status {
    values: BTreeMap<String, Option<String>>,
    read: GaleraRead,
}
impl Status {
    pub fn decode(
        read: GaleraRead,
        rows: impl ExactSizeIterator<Item = Result<(String, Option<String>)>>,
    ) -> Result<Self> {
        let expected = read.fields();
        if rows.len() > expected.len() {
            return Err(CollectionStop::RowLimit.error());
        }
        let mut values = BTreeMap::new();
        for row in rows {
            let (name, value) = row?;
            let name = name.to_ascii_lowercase();
            if name.is_empty() || !expected.contains(&name.as_str()) || values.insert(name, value).is_some() {
                return Err(invalid());
            }
        }
        Ok(Self { values, read })
    }
    fn text(&self, name: &str) -> Option<&str> {
        self.values.get(name).and_then(|value| value.as_deref())
    }
    fn flag(&self, name: &str) -> Result<Option<bool>> {
        flag(self.text(name))
    }
    fn count(&self, name: &str) -> Result<Option<String>> {
        self.text(name).map(|value| value.parse::<u64>().map(|n| n.to_string()).map_err(|_| invalid())).transpose()
    }
    fn state(&self) -> Result<Option<String>> {
        self.text("wsrep_local_state")
            .map(|value| value.parse::<i64>().map(|n| n.to_string()).map_err(|_| invalid()))
            .transpose()
    }
    fn uuid(&self, name: &str) -> Option<String> {
        self.text(name).map(str::to_owned)
    }
    fn fraction(&self) -> Result<Option<String>> {
        self.text("wsrep_flow_control_paused")
            .map(|value| {
                value
                    .parse::<f64>()
                    .ok()
                    .filter(|n| n.is_finite() && (0.0..=1.0).contains(n))
                    .filter(|_| value.len() <= 64 && value.trim() == value)
                    .map(|_| value.to_owned())
                    .ok_or_else(invalid)
            })
            .transpose()
    }
    pub fn cluster_health(&self) -> Result<ClusterHealth> {
        Ok(ClusterHealth {
            ready: self.flag("wsrep_ready")?,
            connected: self.flag("wsrep_connected")?,
            primary_component: self.text("wsrep_cluster_status").map(|value| value.eq_ignore_ascii_case("Primary")),
            local_state: self.text("wsrep_local_state_comment").map(str::to_owned),
            flow_control_paused: self.fraction()?.as_deref().map(str::parse).transpose().map_err(|_| invalid())?,
        })
    }

    pub fn point(&self, from: &str, until: &str) -> Result<MariadbGaleraPoint> {
        if !matches!(self.read, GaleraRead::Selected) {
            return Err(invalid());
        }
        let point = MariadbGaleraPoint {
            observed_from: from.into(),
            observed_until: until.into(),
            ready: self.flag("wsrep_ready")?,
            connected: self.flag("wsrep_connected")?,
            local_state_comment: self.text("wsrep_local_state_comment").map(str::to_owned),
            available_variables: self.values.keys().cloned().collect(),
            component_status: self.text("wsrep_cluster_status").map(str::to_owned),
            local_state: self.state()?,
            cluster_size: self.count("wsrep_cluster_size")?,
            cluster_state_uuid: self.uuid("wsrep_cluster_state_uuid"),
            local_state_uuid: self.uuid("wsrep_local_state_uuid"),
            node_uuid: self.uuid("wsrep_gcomm_uuid"),
            receive_queue: self.count("wsrep_local_recv_queue")?,
            send_queue: self.count("wsrep_local_send_queue")?,
            certification_failures: self.count("wsrep_local_cert_failures")?,
            applier_aborts: self.count("wsrep_local_bf_aborts")?,
            replays: self.count("wsrep_local_replays")?,
            local_commits: self.count("wsrep_local_commits")?,
            paused_fraction: self.fraction()?,
            paused_nanoseconds: self.count("wsrep_flow_control_paused_ns")?,
        };
        point.is_valid().then_some(point).ok_or_else(invalid)
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
    pub fn complete(&self) -> bool {
        self.values.len() == self.read.fields().len()
    }
}
pub fn flag(value: Option<&str>) -> Result<Option<bool>> {
    value
        .map(|value| match value.to_ascii_uppercase().as_str() {
            "ON" | "1" | "TRUE" => Ok(true),
            "OFF" | "0" | "FALSE" => Ok(false),
            _ => Err(invalid()),
        })
        .transpose()
}
