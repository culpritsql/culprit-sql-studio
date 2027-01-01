//! Original MariaDB Galera observations and the native clock that bounds their acquisition.

use super::{MARIADB_GALERA_FIELDS, MARIADB_GALERA_SOURCE, MARIADB_SERVER_UID_NAMESPACE};
use crate::{
    invalid,
    reads::{ReadRow, Shared, Texts},
};
use culprit_model::Counter;
use culprit_model::{
    MeasurementScope, Result, SharedResourceIdentity, SharedResourceKind, SourceState, StateSourceCoverage,
    time::ObservationBounds,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MariadbGaleraMetadata {
    pub observed_at: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub enabled: Option<bool>,
}
impl MariadbGaleraMetadata {
    pub fn admits(&self, context: &NativeReadContext, coverage: &StateSourceCoverage) -> bool {
        context.has_qualified_local_owner()
            && matches!((&context.target, &context.partition),
                (CollectionTarget::Shared(resource), SourcePartition::InstanceLocal { member: Some(member), .. })
                    if resource == member && is_galera_member(member))
            && coverage.source == MARIADB_GALERA_SOURCE
            && self.is_valid()
            && self.observed_at == context.observed_from
            && match coverage.state {
                SourceState::Empty => false,
                SourceState::NotApplicable => self.enabled == Some(false) && coverage.records == 0,
                SourceState::Collected => self.enabled == Some(true),
                _ => coverage.records == 0 || self.enabled == Some(true),
            }
    }

    pub fn is_valid(&self) -> bool {
        clock(&self.observed_at)
    }
}

/// Culprit asked for all the others first, so a capture without this one was complete when it was written.
const ASKED_LATER: &str = "wsrep_flow_control_sent";

/// Queue lengths are current write-set gauges. Totals/fraction have independent, unknown reset histories.
/// SHOW has no row timestamp: the native UTC endpoints bound its read, rather than inventing a point time.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MariadbGaleraPoint {
    pub observed_from: String,
    pub observed_until: String,
    /// A present variable with native NULL differs from an absent/unsupported variable.
    pub available_variables: Vec<String>,
    /// What its configuration calls the node, which is the name of the host if nobody has given it one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub node_name: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub ready: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub connected: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub component_status: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub local_state: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub local_state_comment: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub cluster_size: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub cluster_state_uuid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub local_state_uuid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub node_uuid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub receive_queue: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub send_queue: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub certification_failures: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub applier_aborts: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub replays: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub local_commits: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub paused_fraction: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub paused_nanoseconds: Option<Counter>,
    /// How often this node asked the others to pause. All of them count the pause itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pauses_sent: Option<Counter>,
}
impl MariadbGaleraPoint {
    pub fn health(&self) -> super::ClusterHealth {
        let primary = |status: &str| status.eq_ignore_ascii_case("Primary");
        super::ClusterHealth {
            ready: self.ready,
            connected: self.connected,
            primary_component: self.component_status.as_deref().map(primary),
            local_state: self.local_state_comment.clone(),
            flow_control_paused: self.paused_fraction.as_deref().and_then(|share| share.parse().ok()),
            ..Default::default()
        }
    }

    pub fn matches_capture(
        &self,
        context: &NativeReadContext,
        metadata: &MariadbGaleraMetadata,
        coverage: &StateSourceCoverage,
    ) -> bool {
        metadata.admits(context, coverage)
            && metadata.enabled == Some(true)
            && self.is_valid()
            && self.observed_from == context.observed_from
            && self.observed_until == context.observed_until
            && coverage.records == 1
            && match coverage.state {
                SourceState::Collected => {
                    coverage.complete_scope
                        && MARIADB_GALERA_FIELDS.iter().all(|name| self.has(name) || *name == ASKED_LATER)
                }
                SourceState::Partial => true,
                _ => false,
            }
    }

    pub fn has(&self, name: &str) -> bool {
        self.available_variables.iter().any(|field| field == name)
    }
    fn values(&self) -> [(&'static str, Option<()>); 18] {
        [
            ("wsrep_ready", self.ready.map(|_| ())),
            ("wsrep_connected", self.connected.map(|_| ())),
            ("wsrep_cluster_status", self.component_status.as_ref().map(|_| ())),
            ("wsrep_local_state", self.local_state.as_ref().map(|_| ())),
            ("wsrep_local_state_comment", self.local_state_comment.as_ref().map(|_| ())),
            ("wsrep_cluster_size", self.cluster_size.as_ref().map(|_| ())),
            ("wsrep_cluster_state_uuid", self.cluster_state_uuid.as_ref().map(|_| ())),
            ("wsrep_local_state_uuid", self.local_state_uuid.as_ref().map(|_| ())),
            ("wsrep_gcomm_uuid", self.node_uuid.as_ref().map(|_| ())),
            ("wsrep_local_recv_queue", self.receive_queue.as_ref().map(|_| ())),
            ("wsrep_local_send_queue", self.send_queue.as_ref().map(|_| ())),
            ("wsrep_local_cert_failures", self.certification_failures.as_ref().map(|_| ())),
            ("wsrep_local_bf_aborts", self.applier_aborts.as_ref().map(|_| ())),
            ("wsrep_local_replays", self.replays.as_ref().map(|_| ())),
            ("wsrep_local_commits", self.local_commits.as_ref().map(|_| ())),
            ("wsrep_flow_control_paused", self.paused_fraction.as_ref().map(|_| ())),
            ("wsrep_flow_control_paused_ns", self.paused_nanoseconds.as_ref().map(|_| ())),
            ("wsrep_flow_control_sent", self.pauses_sent.as_ref().map(|_| ())),
        ]
    }
    pub fn source(&self) -> &'static str {
        MARIADB_GALERA_SOURCE
    }
}

impl ReadRow for MariadbGaleraPoint {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;

    fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(MARIADB_GALERA_SOURCE.into())
    }

    fn is_valid(&self) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        clock(&self.observed_from)
            && clock(&self.observed_until)
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && !self.available_variables.is_empty()
            && self
                .available_variables
                .iter()
                .all(|name| MARIADB_GALERA_FIELDS.contains(&name.as_str()) && seen.insert(name))
            && self.values().into_iter().all(|(name, value)| value.is_none() || self.has(name))
            && [&self.node_name, &self.component_status, &self.local_state_comment]
                .into_iter()
                .flatten()
                .all(|value| value.len() <= 1024)
            && [&self.cluster_state_uuid, &self.local_state_uuid, &self.node_uuid]
                .into_iter()
                .flatten()
                .all(|value| value.len() <= 128)
            && self
                .local_state
                .as_deref()
                .is_none_or(|value| value.parse::<i64>().is_ok_and(|n| n.to_string() == value))
            && self.paused_fraction.as_deref().is_none_or(|value| {
                value.len() <= 64
                    && value.trim() == value
                    && value.parse::<f64>().is_ok_and(|n| n.is_finite() && (0.0..=1.0).contains(&n))
            })
    }
}

fn clock(value: &str) -> bool {
    value.len() <= 64 && ObservationBounds::new(value, value).is_some()
}

pub(crate) fn is_galera_member(member: &SharedResourceIdentity) -> bool {
    member.engine == crate::ID
        && member.kind == SharedResourceKind::Instance
        && member.namespace.id == MARIADB_SERVER_UID_NAMESPACE
}
