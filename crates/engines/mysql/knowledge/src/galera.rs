//! MariaDB Galera status projections for scans and selected captures.

use std::collections::BTreeMap;

use culprit_model::{EngineOwners, Result};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{invalid, label};

const SCAN_FIELDS: [&str; 5] = [
    "wsrep_ready",
    "wsrep_connected",
    "wsrep_cluster_status",
    "wsrep_local_state_comment",
    "wsrep_flow_control_paused",
];
const SELECTED_FIELDS: [&str; 17] = [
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
            Self::Selected => &SELECTED_FIELDS,
        }
    }

    pub fn query(self) -> String {
        let names = self.fields().iter().map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ");
        format!("SHOW GLOBAL STATUS WHERE Variable_name IN ({names})")
    }
}

pub fn galera_status_query() -> String {
    GaleraRead::Selected.query()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GaleraRow {
    pub ready: Option<bool>,
    pub connected: Option<bool>,
    pub primary_component: Option<bool>,
    pub local_state: Option<String>,
    pub flow_control_paused: Option<f64>,
    pub selected: Option<GaleraDetails>,
}
impl GaleraRow {
    pub fn is_valid(&self) -> bool {
        self.local_state.as_deref().is_none_or(label)
            && self.flow_control_paused.is_none_or(|ratio| ratio.is_finite() && (0.0..=1.0).contains(&ratio))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GaleraDetails {
    pub available_variables: Vec<String>,
    pub component_status: Option<String>,
    pub local_state_code: Option<String>,
    pub cluster_size: Option<String>,
    pub cluster_state_uuid: Option<String>,
    pub local_state_uuid: Option<String>,
    pub node_uuid: Option<String>,
    pub receive_queue: Option<String>,
    pub send_queue: Option<String>,
    pub certification_failures: Option<String>,
    pub applier_aborts: Option<String>,
    pub replays: Option<String>,
    pub local_commits: Option<String>,
    pub paused_fraction: Option<String>,
    pub paused_nanoseconds: Option<String>,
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
    pub fn row(&self) -> Result<GaleraRow> {
        let paused_fraction = self.fraction()?;
        Ok(GaleraRow {
            ready: self.flag("wsrep_ready")?,
            connected: self.flag("wsrep_connected")?,
            primary_component: self.text("wsrep_cluster_status").map(|value| value.eq_ignore_ascii_case("Primary")),
            local_state: self.text("wsrep_local_state_comment").map(str::to_owned),
            flow_control_paused: paused_fraction.as_deref().map(str::parse).transpose().map_err(|_| invalid())?,
            selected: match self.read {
                GaleraRead::Scan => None,
                GaleraRead::Selected => Some(GaleraDetails {
                    available_variables: self.values.keys().cloned().collect(),
                    component_status: self.text("wsrep_cluster_status").map(str::to_owned),
                    local_state_code: self.state()?,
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
                    paused_fraction,
                    paused_nanoseconds: self.count("wsrep_flow_control_paused_ns")?,
                }),
            },
        })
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
