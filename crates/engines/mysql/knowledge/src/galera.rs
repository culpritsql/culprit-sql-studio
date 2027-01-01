//! MariaDB Galera status projections for scans and selected captures.

use culprit_model::Counter;
use std::collections::BTreeMap;

use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::{CollectionStop, declared_reads::ReadRow};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    group_replication::GroupMemberName,
    invalid,
    reads::{Availability, AvailabilityRule, Flavor, NativeEvidenceRow, ServerFeatures, row_text},
};

mod observation;
pub use crate::reads::GALERA_SOURCE as MARIADB_GALERA_SOURCE;
pub use observation::{MariadbGaleraMetadata, MariadbGaleraPoint};
pub const MARIADB_SERVER_UID_NAMESPACE: &str = "mariadb-server-uid";

pub const CONTEXT_SQL: &str = "SELECT @@GLOBAL.server_uid AS server_uid,
        (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME='WSREP_ON') AS wsrep_on,
        (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME='WSREP_NODE_NAME') AS node_name,
        DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at";

pub fn supported(flavor: Flavor, version: &str) -> bool {
    AvailabilityRule::Galera.available(ServerFeatures { flavor, version, performance_schema: false })
        == Availability::Available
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
pub const MARIADB_GALERA_FIELDS: [&str; 18] = [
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
    "wsrep_flow_control_sent",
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
        crate::settings::VariableSet::Status
            .query(self.fields())
            .expect("Galera status fields are statically allowlisted")
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ClusterHealth {
    pub ready: Option<bool>,
    pub connected: Option<bool>,
    pub primary_component: Option<bool>,
    pub local_state: Option<String>,
    /// Since the node started, or since its status was last flushed.
    pub flow_control_paused: Option<f64>,
    /// Between two saved captures. A single read can't measure it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recent_pause: Option<RecentPause>,
    /// The members of a MySQL replication group that weren't online in two saved captures in a row. `None` for a node
    /// that isn't in such a group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub absent_members: Option<Vec<GroupMember>>,
    /// How many members such a group has, if all of them are online and it can't lose one, in two saved captures in a
    /// row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub none_to_spare: Option<u32>,
}

impl ClusterHealth {
    /// The node itself says that it can't serve.
    pub fn out_of_service(&self) -> bool {
        [self.ready, self.connected, self.primary_component].contains(&Some(false))
    }

    /// Any one of them can be what is wrong, so finding nothing proves nothing until all are known. One that is wrong is
    /// enough to say so.
    pub fn is_known(&self) -> bool {
        let node = [self.ready, self.connected, self.primary_component].iter().all(Option::is_some);
        let all = node && (self.flow_control_paused.is_some() || self.recent_pause.is_some());
        self.absent_members.is_some() || self.out_of_service() || all
    }
}

/// How long the cluster stopped its writes so that the slowest node could catch up.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct RecentPause {
    /// 0–1, of the time between the captures.
    pub share: f64,
    pub seconds: f64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GroupMember {
    pub name: GroupMemberName,
    /// As the server names it, such as `RECOVERING`.
    pub state: String,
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
    fn count(&self, name: &str) -> Result<Option<Counter>> {
        self.text(name).map(|value| value.parse().map(Counter::new).map_err(|_| invalid())).transpose()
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
            ..ClusterHealth::default()
        })
    }

    /// `node_name` is what its configuration calls the node.
    pub fn point(&self, from: &str, until: &str, node_name: Option<String>) -> Result<MariadbGaleraPoint> {
        if !matches!(self.read, GaleraRead::Selected) {
            return Err(invalid());
        }
        let point = MariadbGaleraPoint {
            observed_from: from.into(),
            observed_until: until.into(),
            node_name: node_name.filter(|name| !name.is_empty()),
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
            pauses_sent: self.count("wsrep_flow_control_sent")?,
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
