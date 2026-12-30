//! The incidents that SQL Server's own rows show. Each line names the type beside the rule that declares it.
use crate::{
    agent_jobs::{MssqlAgentHistory, incidents::FailedRun},
    replication::suspended::SuspendedCopy,
};
use culprit_check_kit::own_incidents;
use culprit_protocol::{CollectionTarget, SourcePartition, own_incidents::IncidentFamily};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

own_incidents! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
    #[engine_owners(api = culprit_model, fixed = crate::ID)]
    pub enum MssqlDiagnosticIncident in MssqlIncidentFamily, explained by Infallible, dated by MssqlAgentHistory {
        MovementSuspended(SuspendedCopy),
        AgentJobFailed(FailedRun),
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlIncidentFamily {
    AvailabilityGroups,
    AgentJobs,
}

impl IncidentFamily for MssqlIncidentFamily {
    fn measurement(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> Option<culprit_model::MeasurementScope> {
        match self {
            Self::AvailabilityGroups => crate::replication::incident_measurement(target, partition, source),
            Self::AgentJobs => crate::agent_jobs::incidents::measurement(target, partition, source),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_jobs::JOBS;
    use culprit_check_kit::test_support::{extents, opens_from_its_limit_on, saved_incidents, unsorted_in};
    use culprit_protocol::{
        NativeRecordIdentity,
        diagnostic_revision::{IncidentRecovery, NativeIncident},
    };

    fn failed(job: &str, run: &str) -> MssqlDiagnosticIncident {
        MssqlDiagnosticIncident::AgentJobFailed(FailedRun { job: job.into(), run: run.into(), name: None })
    }

    #[test]
    fn every_incident_keeps_its_saved_form_and_opens_from_its_limit_on() {
        let kinds = MssqlDiagnosticIncident::CASES;
        let lines = include_str!("diagnostic_incident/saved.jsonl");
        let saved = saved_incidents::<MssqlDiagnosticIncident>(kinds, lines, |_| None);
        opens_from_its_limit_on(kinds, extents(&saved));
    }

    #[test]
    fn a_masked_title_names_the_job_and_its_run() {
        let title = failed("nightly load", "4711").title();
        assert_eq!(title.render(), "SQL Server Agent job nightly load failed in history record 4711.");
        assert_eq!(unsorted_in(&title), Vec::<String>::new());
    }

    #[test]
    fn the_next_failed_run_of_a_job_is_the_same_trouble_and_a_suspended_copy_lasts() {
        assert_eq!(failed("backup", "7").happens_to(), failed("backup", "9").happens_to());
        assert_ne!(failed("backup", "7").happens_to(), failed("cleanup", "7").happens_to());
        assert_eq!(failed("backup", "7").recovery_policy(), IncidentRecovery::FailedRun { listed_in: JOBS, ended: () });
        let suspended = MssqlDiagnosticIncident::MovementSuspended(SuspendedCopy {
            group: "orders".into(),
            database: "shop".into(),
            replica: "second".into(),
            reason: None,
        });
        assert_eq!(suspended.happens_to(), None);
        assert!(!suspended.recovery_policy().is_moment());
    }

    #[test]
    fn an_incident_opens_with_the_run_that_it_names_and_goes_on_with_any_later_one() {
        let failed = failed("backup", "431");
        let record = |run: &str| NativeRecordIdentity::Operational {
            source: crate::agent_jobs::HISTORY.into(),
            key: MssqlAgentHistory::instance_key(run),
        };
        let judged = |run: &str| (failed.can_open_from(&record(run)), failed.accepts_identity(&record(run)));
        assert_eq!((judged("431"), judged("441")), ((true, true), (false, true)));
    }
}
