//! The incidents that YugabyteDB's own rows show. Each line names the type beside the rule that declares it.
use crate::{
    evidence::{
        YsqlTerminationObservation,
        ended_query::{EndedProcess, TooLargeFiles},
        incidents::FullNode,
    },
    long_waits::{HeldRows, SlowStorage},
};
use culprit_check_kit::own_incidents;
use culprit_model::MeasurementScope;
use culprit_protocol::{CollectionTarget, SourcePartition, own_incidents::IncidentFamily};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

own_incidents! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
    #[engine_owners(api = culprit_model, fixed = culprit_yugabyte_portable::ID)]
    pub enum YugabyteDiagnosticIncident in YugabyteIncidentFamily, explained by Infallible, dated by YsqlTerminationObservation {
        YsqlStorageWait(SlowStorage),
        /// The samples show it, and no poll does: the lock view leaves some waits out for a moment, and it needs a right that
        /// the login may not have. An incident of a poll takes it over.
        YsqlLockWait(HeldRows),
        TserverMemoryLimit(FullNode),
        /// The limit that somebody chose ended queries of this node. It does what it is there for, so one is no incident.
        TempFileLimit(TooLargeFiles),
        YsqlTermination(EndedProcess),
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE};
    use culprit_model::UtcInstant;
    use culprit_protocol::{
        NativeRecordIdentity,
        diagnostic_revision::{AfterRestart, IncidentRecovery, NativeIncident, OldMoment},
    };
    use culprit_yugabyte_portable::reports::TerminationReason;

    fn full_node(node: &str) -> FullNode {
        FullNode { node: node.into(), used: culprit_model::Counter::new(100), limit: culprit_model::Counter::new(100) }
    }

    #[test]
    fn the_next_crash_on_a_node_is_the_same_trouble_and_a_full_node_lasts() {
        let ended = |node: &str, reason, at: &str| {
            let ended_at = UtcInstant::parse(at).unwrap();
            YugabyteDiagnosticIncident::YsqlTermination(EndedProcess { node: node.into(), reason, ended_at })
        };
        let crash = ended("a", TerminationReason::Sigsegv, "2026-10-01T03:12:00Z");
        let next = ended("a", TerminationReason::Sigsegv, "2026-10-01T03:40:00Z");
        assert_eq!(crash.happens_to(), next.happens_to());
        assert_eq!(crash.recovery_policy(), IncidentRecovery::Moment(OldMoment::ShownElsewhere(())));
        for other in [
            ended("b", TerminationReason::Sigsegv, "2026-10-01T03:12:00Z"),
            ended("a", TerminationReason::Sigkill, "2026-10-01T03:12:00Z"),
        ] {
            assert_ne!(crash.happens_to(), other.happens_to());
        }
        let too_large = |node: &str| YugabyteDiagnosticIncident::TempFileLimit(TooLargeFiles { node: node.into() });
        assert_eq!(too_large("a").recovery_policy(), IncidentRecovery::Moment(OldMoment::ShownElsewhere(())));
        assert_ne!(too_large("a").happens_to(), too_large("b").happens_to());
        let full = YugabyteDiagnosticIncident::TserverMemoryLimit(full_node("a"));
        assert_eq!(full.recovery_policy(), IncidentRecovery::Listed(AfterRestart::GoesOn));
    }

    #[test]
    fn a_full_node_opens_an_incident_only_with_its_own_metrics() {
        let full = YugabyteDiagnosticIncident::TserverMemoryLimit(full_node("a"));
        let metrics = |source: &str, node: &str| NativeRecordIdentity::Operational {
            source: source.into(),
            key: culprit_model::NativeIdentity::new(node).qualified("node", node).key().unwrap(),
        };
        assert!(full.can_open_from(&metrics(YB_SERVERS_METRICS_SOURCE, "a")));
        assert!(!full.can_open_from(&metrics(YB_SERVERS_METRICS_SOURCE, "b")));
        assert!(!full.can_open_from(&metrics(YB_TERMINATED_QUERIES_SOURCE, "a")));
    }
}
