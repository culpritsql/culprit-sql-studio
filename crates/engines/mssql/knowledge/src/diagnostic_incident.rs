//! Incidents, their original evidence and operator guidance belong to the same native owner.
use crate::agent_jobs::{JOBS, MssqlAgentHistory, incidents::AgentRun};
use crate::replication::samples::{AvailabilityMovement, AvailabilityReplicaSample, Sample};
use culprit_check_kit::incident_limit::{Extent, IncidentLimit, LimitedIncident};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::diagnostic_revision::{AfterRestart, IncidentRecovery, NativeIncident};
use culprit_protocol::own_incidents::{IncidentDetail, IncidentFamily, OwnIncident};
use culprit_protocol::recipes::Trigger;
use culprit_protocol::{CollectionTarget, NativeRecordIdentity, SourcePartition};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlDiagnosticIncident {
    MovementSuspended { group: String, database: String, replica: String, reason: Option<String> },
    AgentJobFailed { job: String, run: String },
}

impl OwnIncident for MssqlDiagnosticIncident {
    type Family = MssqlIncidentFamily;
    type Verdict = Infallible;

    fn family(&self) -> MssqlIncidentFamily {
        match self {
            Self::MovementSuspended { .. } => MssqlIncidentFamily::AvailabilityGroups,
            Self::AgentJobFailed { .. } => MssqlIncidentFamily::AgentJobs,
        }
    }

    fn explained_by(&self, verdict: &Infallible) -> Option<IncidentDetail> {
        match *verdict {}
    }
}

impl MssqlDiagnosticIncident {
    pub fn from_movement(sample: Sample<'_>, source: &str) -> Option<Self> {
        let AvailabilityMovement::Suspended { group, database, replica, reason } =
            sample.availability_movement(source)?
        else {
            return None;
        };
        Some(Self::MovementSuspended {
            group: group.into(),
            database: database.into(),
            replica: replica.into(),
            reason: reason.map(str::to_owned),
        })
    }

    pub fn from_run(run: &AgentRun<'_>) -> Self {
        Self::AgentJobFailed { job: run.job.into(), run: run.run.into() }
    }
}

impl LimitedIncident for MssqlDiagnosticIncident {
    #[deny(clippy::wildcard_enum_match_arm)]
    fn incident_limit(&self) -> IncidentLimit {
        match self {
            Self::MovementSuspended { .. } => IncidentLimit::Once("the copy no longer protects the database"),
            Self::AgentJobFailed { .. } => IncidentLimit::Once("the job's own retries are over"),
        }
    }

    fn incident_extent(&self) -> Extent {
        Extent::default()
    }
}

impl NativeIncident for MssqlDiagnosticIncident {
    fn is_valid(&self) -> bool {
        match self {
            Self::MovementSuspended { group, database, replica, reason } => {
                AvailabilityReplicaSample::valid_replica(group, database, replica)
                    && reason.as_deref().is_none_or(culprit_model::ids::valid_evidence_key)
            }
            Self::AgentJobFailed { job, run } => MssqlAgentHistory::valid_run(job, run),
        }
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        match self {
            Self::MovementSuspended { group, database, replica, .. } => {
                AvailabilityReplicaSample::matches_replica(group, database, replica, identity)
            }
            // The next failed run of the job belongs to the same incident.
            Self::AgentJobFailed { .. } => MssqlAgentHistory::is_a_record(identity),
        }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        match self {
            Self::MovementSuspended { .. } => self.accepts_identity(identity),
            Self::AgentJobFailed { run, .. } => MssqlAgentHistory::is_the_record_of(run, identity),
        }
    }

    fn recovery_policy(&self) -> IncidentRecovery {
        match self {
            // Only a person resumes it.
            Self::MovementSuspended { .. } => IncidentRecovery::CompleteScope(AfterRestart::GoesOn),
            Self::AgentJobFailed { .. } => IncidentRecovery::FailedRun { listed_in: JOBS },
        }
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        match self {
            Self::AgentJobFailed { job, .. } => Some(vec![job]),
            Self::MovementSuspended { .. } => None,
        }
    }

    fn unlisted(&self) -> Vec<Message> {
        match self {
            Self::MovementSuspended { .. } => vec![message!("incident.native.ag.left_out")],
            Self::AgentJobFailed { .. } => Vec::new(),
        }
    }

    fn trigger(&self) -> Trigger {
        Trigger::Own(self.own_trigger())
    }

    fn responsible(&self) -> Responsibility {
        match self {
            Self::MovementSuspended { .. } => crate::who::SUSPENDED_MOVEMENT,
            Self::AgentJobFailed { .. } => crate::who::AGENT_JOB,
        }
    }

    fn title(&self) -> Message {
        match self {
            Self::MovementSuspended { replica, reason, .. } => {
                crate::replication::movement_suspended_title(replica, reason.as_deref())
            }
            Self::AgentJobFailed { job, run } => {
                message!("incident.native.agent.failure", job = job, run = MessageValue::name(run))
            }
        }
    }

    fn guidance(&self) -> Message {
        match self {
            Self::MovementSuspended { .. } => crate::replication::movement_suspended_guidance(),
            Self::AgentJobFailed { .. } => message!("incident.native.agent.next"),
        }
    }

    fn verification(&self) -> Message {
        match self {
            Self::MovementSuspended { .. } => message!("incident.native.ag.verify"),
            Self::AgentJobFailed { .. } => message!("incident.native.job.verify"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::{saved_incidents, unsorted_in};

    #[test]
    fn every_incident_keeps_its_saved_form() {
        saved_incidents::<MssqlDiagnosticIncident>(
            MssqlDiagnosticIncident::ASKS,
            include_str!("diagnostic_incident/saved.jsonl"),
        );
    }

    #[test]
    fn a_masked_title_names_the_job_and_its_run() {
        let title = MssqlDiagnosticIncident::AgentJobFailed { job: "nightly load".into(), run: "4711".into() }.title();
        assert_eq!(title.render(), "SQL Server Agent job nightly load failed in history record 4711.");
        assert_eq!(unsorted_in(&title), Vec::<String>::new());
    }

    #[test]
    fn the_next_failed_run_of_a_job_is_the_same_trouble_and_a_suspended_copy_lasts() {
        let failed =
            |job: &str, run: &str| MssqlDiagnosticIncident::AgentJobFailed { job: job.into(), run: run.into() };
        assert_eq!(failed("backup", "7").happens_to(), failed("backup", "9").happens_to());
        assert_ne!(failed("backup", "7").happens_to(), failed("cleanup", "7").happens_to());
        assert_eq!(failed("backup", "7").recovery_policy(), IncidentRecovery::FailedRun { listed_in: JOBS });
        let suspended = MssqlDiagnosticIncident::MovementSuspended {
            group: "orders".into(),
            database: "shop".into(),
            replica: "second".into(),
            reason: None,
        };
        assert_eq!(suspended.happens_to(), None);
        assert!(!suspended.recovery_policy().is_moment());
    }

    #[test]
    fn an_incident_opens_with_the_run_that_it_names_and_goes_on_with_any_later_one() {
        let failed = MssqlDiagnosticIncident::AgentJobFailed { job: "backup".into(), run: "431".into() };
        let record = |run: &str| NativeRecordIdentity::Operational {
            source: crate::agent_jobs::HISTORY.into(),
            key: MssqlAgentHistory::instance_key(run),
        };
        let judged = |run: &str| (failed.can_open_from(&record(run)), failed.accepts_identity(&record(run)));
        assert_eq!((judged("431"), judged("441")), ((true, true), (false, true)));
    }
}
