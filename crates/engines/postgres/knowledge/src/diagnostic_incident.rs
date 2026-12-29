//! Incidents, their original evidence and operator guidance belong to the same native owner.
use crate::incident_history::PostgresIncidentFamily;
use crate::{
    incident_history::counter_events::CounterFailure,
    replication_errors::PostgresErrorInterval,
    retention::cleanup::PostgresCleanupPin,
    timescale::jobs::evidence::{SchedulerIncident, TIMESCALE_JOBS_SOURCE, TimescaleJobRun, TimescaleRelationLabel},
};
use culprit_check_kit::incident_limit::{Extent, IncidentLimit, LimitedIncident};
use culprit_model::{
    Digest, ObservationBounds, UtcInstant, i18n::MessageValue, ids::valid_evidence_key as valid_key,
    resources::LowSequenceHeadroom,
};
use culprit_model::{i18n::Message, message};
use culprit_protocol::NativeRecordIdentity;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::diagnostic_revision::{AfterRestart, IncidentRecovery, Moment, NativeIncident, OldMoment};
use culprit_protocol::own_incidents::{IncidentDetail, OwnIncident};
use culprit_protocol::recipes::Trigger;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PostgresDiagnosticIncident {
    SlotLost(crate::replication::slot::PostgresSlotLoss),
    PostgresCleanupHorizon {
        pin: Box<PostgresCleanupPin>,
    },
    PostgresReplicationErrors {
        interval: Box<PostgresErrorInterval>,
    },
    SequenceBoundary {
        sequence: String,
        /// Older boundary records carry zero remaining steps in their discriminator alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        remaining_steps: Option<std::num::NonZeroU16>,
    },
    ChecksumFailure {
        at: UtcInstant,
    },
    ArchiveFailure {
        at: UtcInstant,
        wal: String,
    },
    TimescaleMaterializationLate {
        view: TimescaleRelationLabel,
        max_lag_minutes: u32,
    },
    TimescaleJobFailed {
        job: String,
        started_at: UtcInstant,
        finished_at: UtcInstant,
        sql_state: Option<String>,
        extension: Digest,
        native_run_id: Option<String>,
    },
}

impl OwnIncident for PostgresDiagnosticIncident {
    type Family = PostgresIncidentFamily;
    type Verdict = Infallible;

    fn family(&self) -> PostgresIncidentFamily {
        match self {
            Self::SlotLost(_) => PostgresIncidentFamily::Slots,
            Self::PostgresCleanupHorizon { .. } => PostgresIncidentFamily::Cleanup,
            Self::SequenceBoundary { .. } => PostgresIncidentFamily::Sequences,
            Self::ChecksumFailure { .. } | Self::PostgresReplicationErrors { .. } => PostgresIncidentFamily::Database,
            Self::ArchiveFailure { .. } => PostgresIncidentFamily::Archiver,
            Self::TimescaleMaterializationLate { .. } | Self::TimescaleJobFailed { .. } => {
                PostgresIncidentFamily::TimescaleJobs
            }
        }
    }

    fn explained_by(&self, verdict: &Infallible) -> Option<IncidentDetail> {
        match *verdict {}
    }
}

impl PostgresDiagnosticIncident {
    pub fn from_failure(failure: CounterFailure) -> Option<Self> {
        Some(match failure {
            CounterFailure::Checksum { at } => Self::ChecksumFailure { at: at.try_into().ok()? },
            CounterFailure::Archive { at, wal } => Self::ArchiveFailure { at: at.try_into().ok()?, wal },
        })
    }

    /// Each of them carries its own time.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(crate) fn moment(&self) -> Option<Moment> {
        match self {
            Self::ChecksumFailure { at } | Self::TimescaleJobFailed { finished_at: at, .. } => Some(Moment::at(at)),
            Self::SlotLost(_)
            | Self::PostgresCleanupHorizon { .. }
            | Self::PostgresReplicationErrors { .. }
            | Self::SequenceBoundary { .. }
            | Self::ArchiveFailure { .. }
            | Self::TimescaleMaterializationLate { .. } => None,
        }
    }

    pub fn from_scheduler(incident: SchedulerIncident<'_>) -> Option<Self> {
        Some(match incident {
            SchedulerIncident::MaterializationLate { point, max_lag_minutes } => {
                Self::TimescaleMaterializationLate { view: point.view.clone(), max_lag_minutes }
            }
            SchedulerIncident::JobFailed { run, extension, finished_at } => Self::TimescaleJobFailed {
                job: run.job_id.clone(),
                started_at: UtcInstant::parse(&run.started_at).ok()?,
                finished_at: UtcInstant::parse(finished_at).ok()?,
                sql_state: run.sql_state.clone(),
                extension: extension.try_into().ok()?,
                native_run_id: run.native_run_id.clone(),
            },
        })
    }
}

impl LimitedIncident for PostgresDiagnosticIncident {
    #[deny(clippy::wildcard_enum_match_arm)]
    fn incident_limit(&self) -> IncidentLimit {
        match self {
            Self::SlotLost(_) => IncidentLimit::Once("the replica has to be built again"),
            Self::ChecksumFailure { .. } => IncidentLimit::Once("the data may be damaged"),
            Self::PostgresCleanupHorizon { .. } => IncidentLimit::Decided("how long and how far it holds cleanup back"),
            Self::SequenceBoundary { .. } => IncidentLimit::Decided("the last tenth of the numbers"),
            Self::TimescaleMaterializationLate { .. } => IncidentLimit::Decided("the objective of the view itself"),
            Self::PostgresReplicationErrors { .. } => IncidentLimit::COUNTER,
            Self::ArchiveFailure { .. } => IncidentLimit::Once("without its archive the server fills its disk"),
            Self::TimescaleJobFailed { .. } => IncidentLimit::Once("a job that failed did none of its work"),
        }
    }

    fn incident_extent(&self) -> Extent {
        match self {
            Self::PostgresReplicationErrors { interval } => Extent { count: interval.increase(), ..Extent::default() },
            _ => Extent::default(),
        }
    }
}

impl NativeIncident for PostgresDiagnosticIncident {
    fn is_valid(&self) -> bool {
        match self {
            Self::SlotLost(loss) => loss.is_valid(),
            Self::PostgresCleanupHorizon { pin } => pin.is_valid(),
            Self::PostgresReplicationErrors { interval } => interval.increase().is_some(),
            Self::SequenceBoundary { sequence, remaining_steps } => {
                valid_key(sequence) && LowSequenceHeadroom::accepts_steps(*remaining_steps)
            }
            Self::ChecksumFailure { .. } => true,
            Self::ArchiveFailure { wal, .. } => valid_key(wal),
            Self::TimescaleMaterializationLate { view, max_lag_minutes } => view.is_valid() && *max_lag_minutes > 0,
            Self::TimescaleJobFailed { job, started_at, finished_at, sql_state, native_run_id, .. } => {
                TimescaleJobRun::valid_identifiers(job, native_run_id.as_deref(), sql_state.as_deref())
                    && ObservationBounds::new(started_at.as_str(), finished_at.as_str()).is_some()
            }
        }
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        match self {
            Self::SlotLost(loss) => loss.accepts_identity(identity),
            Self::PostgresCleanupHorizon { pin } => identity.is_operational_from(pin.native_source()),
            Self::PostgresReplicationErrors { interval } => &interval.after.reference.native_key == identity,
            Self::SequenceBoundary { .. } => identity.is_operational_from(crate::catalog_scan::SEQUENCES_SOURCE),
            Self::ChecksumFailure { .. } => identity.is_operational_from(crate::operational::SESSIONS_SOURCE),
            Self::ArchiveFailure { .. } => identity.is_operational_from(crate::operational::ARCHIVER_SOURCE),
            Self::TimescaleMaterializationLate { .. } => {
                identity.is_operational_from(crate::timescale::jobs::evidence::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE)
            }
            Self::TimescaleJobFailed { .. } => {
                identity.is_operational_from(crate::timescale::jobs::evidence::TIMESCALE_JOB_RUNS_SOURCE)
            }
        }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        match self {
            // None of these says enough to name its row. The key of a run, for example, has its place in the read.
            Self::PostgresCleanupHorizon { .. }
            | Self::SequenceBoundary { .. }
            | Self::ChecksumFailure { .. }
            | Self::ArchiveFailure { .. }
            | Self::TimescaleMaterializationLate { .. }
            | Self::TimescaleJobFailed { .. }
            // These name their row, and no other shows them.
            | Self::SlotLost(_)
            | Self::PostgresReplicationErrors { .. } => self.accepts_identity(identity),
        }
    }

    fn recovery_policy(&self) -> IncidentRecovery {
        match self {
            Self::TimescaleMaterializationLate { .. } => IncidentRecovery::HealthySubject(AfterRestart::GoesOn),
            Self::TimescaleJobFailed { .. } => IncidentRecovery::FailedRun { listed_in: TIMESCALE_JOBS_SOURCE },
            // Damaged pages stay a finding for as long as the server counts them.
            Self::ChecksumFailure { .. } => IncidentRecovery::Moment(OldMoment::ShownElsewhere),
            Self::PostgresCleanupHorizon { pin } => IncidentRecovery::Listed(pin.after_restart()),
            Self::SlotLost(_) | Self::SequenceBoundary { .. } | Self::ArchiveFailure { .. } => {
                IncidentRecovery::Listed(AfterRestart::GoesOn)
            }
            // The server only counts the errors, so they happened between two reads. Nothing else tells of them.
            Self::PostgresReplicationErrors { .. } => IncidentRecovery::Moment(OldMoment::OnlyInAnIncident),
        }
    }

    /// A job number belongs to one installation of the extension. What a sequence has left, the file that waits for its
    /// archive and the oldest transaction that a holder still needs change while the trouble goes on.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn happens_to(&self) -> Option<Vec<&str>> {
        match self {
            Self::TimescaleJobFailed { job, extension, .. } => Some(vec![job, extension.as_str()]),
            Self::ChecksumFailure { .. } | Self::ArchiveFailure { .. } => Some(Vec::new()),
            Self::SlotLost(loss) => Some(vec![&loss.slot]),
            Self::PostgresCleanupHorizon { pin } => Some(vec![pin.native_source(), &pin.name]),
            Self::SequenceBoundary { sequence, .. } => Some(vec![sequence]),
            Self::PostgresReplicationErrors { interval } => {
                let error = interval.error;
                Some(vec![error.native_source(), error.native_counter(), &interval.member, &interval.subject])
            }
            Self::TimescaleMaterializationLate { .. } => None,
        }
    }

    fn recorded_details(&self) -> Vec<Message> {
        match self {
            Self::PostgresReplicationErrors { interval } => interval.conflict_details(),
            _ => Vec::new(),
        }
    }

    fn trigger(&self) -> Trigger {
        Trigger::Own(self.own_trigger())
    }

    fn responsible(&self) -> Responsibility {
        match self {
            Self::SlotLost(_) => crate::who::LOST_SLOT,
            Self::PostgresCleanupHorizon { .. } => crate::who::OLD_ROWS,
            Self::PostgresReplicationErrors { .. } => crate::who::REPLICATION_ERRORS,
            // The sequence is what has to change.
            Self::SequenceBoundary { .. } => Responsibility::ItsSubject,
            Self::ChecksumFailure { .. } => crate::who::DAMAGED_DATA,
            Self::ArchiveFailure { .. } => crate::who::ARCHIVING,
            Self::TimescaleMaterializationLate { .. } => crate::who::LATE_REFRESH,
            Self::TimescaleJobFailed { .. } => crate::who::BACKGROUND_JOB,
        }
    }

    fn title(&self) -> Message {
        match self {
            Self::SlotLost(loss) => loss.title(),
            Self::SequenceBoundary { sequence, remaining_steps } => {
                crate::incident_history::sequence_capacity_title(sequence, *remaining_steps)
            }
            Self::ChecksumFailure { at } => {
                message!("core.engines.postgres.checksum_failed", at = MessageValue::Timestamp(at.to_string()))
            }
            Self::ArchiveFailure { at, wal } => {
                message!(
                    "core.engines.postgres.archive_failed",
                    at = MessageValue::Timestamp(at.to_string()),
                    wal = MessageValue::name(wal)
                )
            }
            Self::PostgresCleanupHorizon { pin } => pin.title(),
            Self::PostgresReplicationErrors { interval } => interval.title(),
            Self::TimescaleMaterializationLate { view, max_lag_minutes } => message!(
                "incident.timescale.freshness.title",
                schema = &view.schema,
                view = &view.name,
                minutes = MessageValue::Digits(max_lag_minutes.to_string())
            ),
            Self::TimescaleJobFailed { job, finished_at, sql_state, .. } => match sql_state {
                Some(code) => {
                    message!(
                        "incident.native.timescale.failure_code",
                        job = job,
                        at = MessageValue::Timestamp(finished_at.to_string()),
                        code = code
                    )
                }
                None => message!(
                    "incident.native.timescale.failure",
                    job = job,
                    at = MessageValue::Timestamp(finished_at.to_string())
                ),
            },
        }
    }

    fn guidance(&self) -> Message {
        match self {
            Self::SlotLost(_) => crate::replication::slot::PostgresSlotLoss::guidance(),
            Self::SequenceBoundary { .. } => {
                message!("incident.native.sequence.next")
            }
            Self::ChecksumFailure { .. } => message!("incident.native.checksum.next"),
            Self::ArchiveFailure { .. } => message!("incident.native.archive.next"),
            Self::PostgresCleanupHorizon { pin } => pin.guidance(),
            Self::PostgresReplicationErrors { interval } => interval.guidance(),
            Self::TimescaleMaterializationLate { .. } => message!("incident.timescale.freshness.action"),
            Self::TimescaleJobFailed { .. } => message!("incident.native.timescale.next"),
        }
    }

    fn verification(&self) -> Message {
        match self {
            Self::SlotLost(_) => message!("incident.native.slot.verify"),
            Self::SequenceBoundary { .. } => {
                message!("incident.native.sequence.verify")
            }
            Self::ChecksumFailure { .. } => message!("incident.native.checksum.verify"),
            Self::ArchiveFailure { .. } => message!("incident.native.archive.verify"),
            Self::PostgresCleanupHorizon { .. } => message!("incident.pg_cleanup.verify"),
            Self::PostgresReplicationErrors { interval } => interval.guidance(),
            Self::TimescaleMaterializationLate { .. } => message!("incident.timescale.freshness.verify"),
            Self::TimescaleJobFailed { .. } => message!("incident.native.job.verify"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::{saved_incidents, unsorted_in};

    #[test]
    fn every_incident_keeps_its_saved_form() {
        saved_incidents::<PostgresDiagnosticIncident>(
            PostgresDiagnosticIncident::ASKS,
            include_str!("diagnostic_incident/saved.jsonl"),
        );
    }

    #[test]
    fn a_masked_title_names_the_file_that_was_not_archived() {
        let at = UtcInstant::parse("2026-03-05T00:00:00Z").unwrap();
        let title = PostgresDiagnosticIncident::ArchiveFailure { at, wal: "00000001000000000000000A".into() }.title();
        assert!(title.render().contains("WAL file 00000001000000000000000A"), "{}", title.render());
        assert_eq!(unsorted_in(&title), Vec::<String>::new());
    }

    #[test]
    fn retained_job_failures_require_the_same_job_run_and_sql_state_as_native_history() {
        let recorded = |job: &str, run: &str, sql_state: &str| PostgresDiagnosticIncident::TimescaleJobFailed {
            job: job.into(),
            native_run_id: Some(run.into()),
            started_at: UtcInstant::parse("2026-03-05T00:00:00Z").unwrap(),
            finished_at: UtcInstant::parse("2026-03-05T00:01:00Z").unwrap(),
            extension: Digest::parse(&"2".repeat(64)).unwrap(),
            sql_state: Some(sql_state.into()),
        };
        let maximum = recorded("4294967295", "9007199254740993", "22P02");
        assert!(maximum.is_valid());
        let serialized = serde_json::to_value(&maximum).unwrap();
        assert_eq!(serialized["kind"], "timescale-job-failed");
        assert_eq!(serialized["finished_at"], "2026-03-05T00:01:00Z");
        assert_eq!(serde_json::from_value::<PostgresDiagnosticIncident>(serialized).unwrap(), maximum);
        assert!(!recorded("4294967296", "5", "22P02").is_valid());
        assert!(!recorded("17", "05", "22P02").is_valid());
        assert!(!recorded("17", "5", "22p02").is_valid());
        // The next run that fails is the same trouble, whatever stopped it.
        assert_eq!(recorded("17", "5", "22P02").happens_to(), recorded("17", "6", "57014").happens_to());
        assert_ne!(recorded("17", "5", "22P02").happens_to(), recorded("18", "5", "22P02").happens_to());
        assert!(maximum.moment().is_some());
        // The list of the background jobs has every run that the server still knows.
        assert_eq!(maximum.recovery_policy().old_moment(), Some(OldMoment::ShownElsewhere));
    }

    #[test]
    fn damaged_data_is_a_moment_and_a_failed_archive_lasts_until_the_next_file_is_archived() {
        let at = UtcInstant::parse("2026-03-05T00:01:00Z").unwrap();
        let damaged = PostgresDiagnosticIncident::ChecksumFailure { at: at.clone() };
        assert_eq!(damaged.moment(), Some(Moment::at(&at)));
        // The server counts damaged pages for ever, and a finding says so for as long as it does.
        assert_eq!(damaged.recovery_policy(), IncidentRecovery::Moment(OldMoment::ShownElsewhere));

        let failed = |wal: &str| PostgresDiagnosticIncident::ArchiveFailure { at: at.clone(), wal: wal.into() };
        let first = failed("000000010000000000000034");
        assert_eq!(first.moment(), None);
        assert_eq!(first.recovery_policy(), IncidentRecovery::Listed(AfterRestart::GoesOn));
        assert_eq!(first.happens_to(), failed("000000010000000000000035").happens_to(), "archiving still fails");
    }
}
