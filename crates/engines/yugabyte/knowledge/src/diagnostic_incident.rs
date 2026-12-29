//! Incidents, their original evidence and operator guidance belong to the same native owner.
use crate::{
    evidence::{
        YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE, YsqlTerminationObservation,
        incidents::{has_metrics_of, node_at_hard_limit},
    },
    storage_wait::{YSQL_ASH_SOURCE, YsqlStorageRequest},
};
use culprit_check_kit::incident_limit::{Extent, IncidentLimit, LimitedIncident};
use culprit_model::{MeasurementScope, UtcInstant, i18n::MessageValue, native_counters::NativeCounterSet};
use culprit_model::{i18n::Message, message};
use culprit_protocol::NativeRecordIdentity;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::diagnostic_revision::{AfterRestart, IncidentRecovery, NativeIncident, OldMoment};
use culprit_protocol::own_incidents::{IncidentDetail, IncidentFamily, OwnIncident};
use culprit_protocol::recipes::Trigger;
use culprit_protocol::{CollectionTarget, SourcePartition};
use culprit_yugabyte_portable::reports::TerminationReason;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::time::Duration;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = culprit_yugabyte_portable::ID)]
pub enum YugabyteDiagnosticIncident {
    YsqlStorageWait {
        request: Box<YsqlStorageRequest>,
    },
    TserverMemoryLimit {
        node: String,
    },
    /// The limit that somebody chose ended queries of this node. It does what it is there for, so one is no incident.
    TempFileLimit {
        node: String,
    },
    YsqlTermination {
        node: String,
        reason: TerminationReason,
        ended_at: UtcInstant,
    },
}

/// The captures in which YugabyteDB finds incidents by itself.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = culprit_yugabyte_portable::ID)]
pub enum YugabyteIncidentFamily {
    #[serde(rename = "ysql-operational")]
    Operational,
}

impl IncidentFamily for YugabyteIncidentFamily {
    fn measurement(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> Option<MeasurementScope> {
        crate::evidence::incidents::incident_measurement(target, partition, source)
    }
}

impl OwnIncident for YugabyteDiagnosticIncident {
    type Family = YugabyteIncidentFamily;
    type Verdict = Infallible;

    fn family(&self) -> YugabyteIncidentFamily {
        YugabyteIncidentFamily::Operational
    }

    fn explained_by(&self, verdict: &Infallible) -> Option<IncidentDetail> {
        match *verdict {}
    }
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
        if point.reason == TerminationReason::TempFileLimit {
            return Some(Self::TempFileLimit { node: point.node.clone() });
        }
        Some(Self::YsqlTermination {
            node: point.node.clone(),
            reason: point.reason,
            ended_at: UtcInstant::parse(&point.ended_at).ok()?,
        })
    }
}

impl LimitedIncident for YugabyteDiagnosticIncident {
    #[deny(clippy::wildcard_enum_match_arm)]
    fn incident_limit(&self) -> IncidentLimit {
        match self {
            Self::YsqlStorageWait { .. } => {
                IncidentLimit::Lasts(Duration::from_millis(culprit_protocol::collector_fleet::BLOCKED_AFTER_MS.into()))
            }
            Self::TserverMemoryLimit { .. } => IncidentLimit::Once("the node refuses requests to keep its memory"),
            Self::TempFileLimit { .. } => IncidentLimit::SAME_EVENT,
            Self::YsqlTermination { .. } => IncidentLimit::Once("a process of the server was killed or crashed"),
        }
    }

    fn incident_extent(&self) -> Extent {
        Extent::default()
    }
}

/// What to look at after the server ended a query for this reason.
pub(crate) fn next_step(reason: TerminationReason) -> Message {
    match reason {
        TerminationReason::TempFileLimit => message!("incident.native.ysql.temp.next"),
        TerminationReason::Sigsegv => message!("incident.native.ysql.crash.next"),
        TerminationReason::Sigkill | TerminationReason::Other => message!("incident.native.ysql.kill.next"),
    }
}

impl NativeIncident for YugabyteDiagnosticIncident {
    fn is_valid(&self) -> bool {
        match self {
            Self::YsqlStorageWait { request } => request.is_valid(),
            Self::TserverMemoryLimit { node } => crate::statements::node_member(node).is_some(),
            Self::TempFileLimit { node } => crate::statements::node_member(node).is_some(),
            Self::YsqlTermination { node, reason, .. } => {
                matches!(reason, TerminationReason::Sigkill | TerminationReason::Sigsegv)
                    && crate::statements::node_member(node).is_some()
            }
        }
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        let NativeRecordIdentity::Operational { source, .. } = identity else { return false };
        source
            == match self {
                Self::YsqlStorageWait { .. } => YSQL_ASH_SOURCE,
                Self::TserverMemoryLimit { .. } => YB_SERVERS_METRICS_SOURCE,
                Self::TempFileLimit { .. } | Self::YsqlTermination { .. } => YB_TERMINATED_QUERIES_SOURCE,
            }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
            && match self {
                Self::YsqlStorageWait { request } => request.names(identity),
                Self::TserverMemoryLimit { node } => has_metrics_of(node, identity),
                // The key of such a row also has the statement and more, which the incident doesn't say.
                Self::TempFileLimit { .. } | Self::YsqlTermination { .. } => true,
            }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn recovery_policy(&self) -> IncidentRecovery {
        match self {
            // The server keeps the last queries that it ended, each with its time. The report lists all of them.
            Self::YsqlTermination { .. } | Self::TempFileLimit { .. } => {
                IncidentRecovery::Moment(OldMoment::ShownElsewhere)
            }
            Self::YsqlStorageWait { .. } => IncidentRecovery::Listed(AfterRestart::Over),
            // YSQL can be started again by itself, and the tablet server goes on with its memory.
            Self::TserverMemoryLimit { .. } => IncidentRecovery::Listed(AfterRestart::GoesOn),
        }
    }

    /// One that was killed has another cause than one that crashed.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn happens_to(&self) -> Option<Vec<&str>> {
        match self {
            Self::YsqlTermination { node, reason, .. } => {
                Some(vec![node, if *reason == TerminationReason::Sigsegv { "crash" } else { "kill" }])
            }
            Self::TempFileLimit { node } => Some(vec![node]),
            Self::YsqlStorageWait { .. } | Self::TserverMemoryLimit { .. } => None,
        }
    }

    fn trigger(&self) -> Trigger {
        Trigger::Own(self.own_trigger())
    }

    fn responsible(&self) -> Responsibility {
        match self {
            Self::YsqlStorageWait { .. } => crate::who::STORAGE_WAIT,
            Self::TserverMemoryLimit { .. } => crate::who::MEMORY_LIMIT,
            Self::TempFileLimit { .. } | Self::YsqlTermination { .. } => crate::who::ENDED_QUERY,
        }
    }

    fn title(&self) -> Message {
        match self {
            Self::YsqlStorageWait { request } => request.title(),
            Self::TserverMemoryLimit { node } => message!("incident.native.tserver.limit", node = node),
            Self::TempFileLimit { node } => message!("incident.native.ysql.temp", node = node),
            Self::YsqlTermination { node, reason, ended_at } => match reason {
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
                TerminationReason::TempFileLimit | TerminationReason::Other => {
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
            Self::TempFileLimit { .. } => next_step(TerminationReason::TempFileLimit),
            Self::YsqlTermination { reason, .. } => next_step(*reason),
        }
    }

    fn verification(&self) -> Message {
        match self {
            Self::YsqlStorageWait { .. } => message!("incident.ysql.storage.verify"),
            Self::TserverMemoryLimit { .. } => message!("incident.native.tserver.verify"),
            Self::TempFileLimit { .. } | Self::YsqlTermination { .. } => message!("incident.native.ysql.verify"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::saved_incidents;

    #[test]
    fn every_incident_keeps_its_saved_form() {
        saved_incidents::<YugabyteDiagnosticIncident>(
            YugabyteDiagnosticIncident::ASKS,
            include_str!("diagnostic_incident/saved.jsonl"),
        );
    }

    #[test]
    fn the_next_crash_on_a_node_is_the_same_trouble_and_a_full_node_lasts() {
        let ended = |node: &str, reason, at: &str| YugabyteDiagnosticIncident::YsqlTermination {
            node: node.into(),
            reason,
            ended_at: UtcInstant::parse(at).unwrap(),
        };
        let crash = ended("a", TerminationReason::Sigsegv, "2026-10-01T03:12:00Z");
        let next = ended("a", TerminationReason::Sigsegv, "2026-10-01T03:40:00Z");
        assert_eq!(crash.happens_to(), next.happens_to());
        assert_eq!(crash.recovery_policy(), IncidentRecovery::Moment(OldMoment::ShownElsewhere));
        for other in [
            ended("b", TerminationReason::Sigsegv, "2026-10-01T03:12:00Z"),
            ended("a", TerminationReason::Sigkill, "2026-10-01T03:12:00Z"),
        ] {
            assert_ne!(crash.happens_to(), other.happens_to());
        }
        let too_large = |node: &str| YugabyteDiagnosticIncident::TempFileLimit { node: node.into() };
        assert_eq!(too_large("a").recovery_policy(), IncidentRecovery::Moment(OldMoment::ShownElsewhere));
        assert_ne!(too_large("a").happens_to(), too_large("b").happens_to());
        let full = YugabyteDiagnosticIncident::TserverMemoryLimit { node: "a".into() };
        assert_eq!(full.recovery_policy(), IncidentRecovery::Listed(AfterRestart::GoesOn));
    }

    #[test]
    fn a_full_node_opens_an_incident_only_with_its_own_metrics() {
        let full = YugabyteDiagnosticIncident::TserverMemoryLimit { node: "a".into() };
        let metrics = |source: &str, node: &str| NativeRecordIdentity::Operational {
            source: source.into(),
            key: culprit_model::NativeIdentity::new(node).qualified("node", node).key().unwrap(),
        };
        assert!(full.can_open_from(&metrics(YB_SERVERS_METRICS_SOURCE, "a")));
        assert!(!full.can_open_from(&metrics(YB_SERVERS_METRICS_SOURCE, "b")));
        assert!(!full.can_open_from(&metrics(YB_TERMINATED_QUERIES_SOURCE, "a")));
    }
}
