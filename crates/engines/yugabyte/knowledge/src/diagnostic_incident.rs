//! Incidents, their original evidence and operator guidance belong to the same native owner.
use crate::{
    evidence::{
        YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE, YsqlTerminationObservation,
        incidents::node_at_hard_limit,
    },
    storage_wait::{YSQL_ASH_SOURCE, YsqlStorageRequest},
};
use culprit_model::{UtcInstant, i18n::MessageValue, native_counters::NativeCounterSet};
use culprit_model::{i18n::Message, message};
use culprit_protocol::NativeRecordIdentity;
use culprit_protocol::diagnostic_revision::{IncidentRecovery, NativeIncident};
use culprit_protocol::{CollectionTarget, SourcePartition};
use culprit_yugabyte_portable::reports::TerminationReason;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = culprit_yugabyte_portable::ID)]
pub enum YugabyteDiagnosticIncident {
    YsqlStorageWait { request: Box<YsqlStorageRequest> },
    TserverMemoryLimit { node: String },
    YsqlTermination { node: String, reason: TerminationReason, ended_at: UtcInstant },
}

impl YugabyteDiagnosticIncident {
    pub fn from_memory(counters: &NativeCounterSet, observed_from: &str, observed_until: &str) -> Option<Self> {
        let node = node_at_hard_limit(counters, observed_from, observed_until)?;
        Some(Self::TserverMemoryLimit { node: node.into() })
    }

    pub fn from_termination(
        point: &YsqlTerminationObservation,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        observed_until: &str,
    ) -> Option<Self> {
        if !point.confirms_local_termination(target, partition, source, observed_until) {
            return None;
        }
        Some(Self::YsqlTermination {
            node: point.node.clone(),
            reason: point.reason,
            ended_at: UtcInstant::parse(&point.ended_at).ok()?,
        })
    }
}

impl NativeIncident for YugabyteDiagnosticIncident {
    fn is_valid(&self) -> bool {
        match self {
            Self::YsqlStorageWait { request } => request.is_valid(),
            Self::TserverMemoryLimit { node } => crate::statements::node_member(node).is_some(),
            Self::YsqlTermination { node, reason, .. } => {
                *reason != TerminationReason::Other && crate::statements::node_member(node).is_some()
            }
        }
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        let NativeRecordIdentity::Operational { source, .. } = identity else { return false };
        source
            == match self {
                Self::YsqlStorageWait { .. } => YSQL_ASH_SOURCE,
                Self::TserverMemoryLimit { .. } => YB_SERVERS_METRICS_SOURCE,
                Self::YsqlTermination { .. } => YB_TERMINATED_QUERIES_SOURCE,
            }
    }

    fn recovery_policy(&self) -> IncidentRecovery {
        IncidentRecovery::PointOnly
    }

    fn title(&self) -> Message {
        match self {
            Self::YsqlStorageWait { request } => request.title(),
            Self::TserverMemoryLimit { node } => message!("incident.native.tserver.limit", node = node),
            Self::YsqlTermination { node, reason, ended_at } => match reason {
                TerminationReason::TempFileLimit => {
                    message!(
                        "incident.native.ysql.temp",
                        node = node,
                        at = MessageValue::Timestamp(ended_at.to_string())
                    )
                }
                TerminationReason::Sigkill => {
                    message!(
                        "incident.native.ysql.kill",
                        node = node,
                        at = MessageValue::Timestamp(ended_at.to_string())
                    )
                }
                TerminationReason::Sigsegv => {
                    message!(
                        "incident.native.ysql.crash",
                        node = node,
                        at = MessageValue::Timestamp(ended_at.to_string())
                    )
                }
                TerminationReason::Other => {
                    message!(
                        "incident.native.ysql.other",
                        node = node,
                        at = MessageValue::Timestamp(ended_at.to_string())
                    )
                }
            },
        }
    }

    fn guidance(&self) -> Message {
        match self {
            Self::YsqlStorageWait { .. } => message!("incident.ysql.storage.action"),
            Self::TserverMemoryLimit { .. } => message!("incident.native.tserver.next"),
            Self::YsqlTermination { reason: TerminationReason::TempFileLimit, .. } => {
                message!("incident.native.ysql.temp.next")
            }
            Self::YsqlTermination { reason: TerminationReason::Sigsegv, .. } => {
                message!("incident.native.ysql.crash.next")
            }
            Self::YsqlTermination { .. } => message!("incident.native.ysql.kill.next"),
        }
    }

    fn verification(&self) -> Message {
        match self {
            Self::YsqlStorageWait { .. } => message!("incident.ysql.storage.verify"),
            Self::TserverMemoryLimit { .. } => message!("incident.native.tserver.verify"),
            Self::YsqlTermination { .. } => message!("incident.native.ysql.verify"),
        }
    }
}
