//! The incidents that PostgreSQL's own rows show. Each line names the type beside the rule that declares it.
use crate::{
    incident_history::{
        PostgresIncidentFamily,
        counter_events::{ArchiveFailure, ChecksumFailure},
        last_numbers::LastNumbers,
    },
    replication::slot::PostgresSlotLoss,
    replication_errors::PostgresErrorInterval,
    retention::cleanup::PostgresCleanupPin,
    timescale::jobs::evidence::incidents::{FailedJob, LateMaterialization},
};
use culprit_check_kit::own_incidents;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

own_incidents! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
    #[engine_owners(api = culprit_model, fixed = crate::ID)]
    pub enum PostgresDiagnosticIncident in PostgresIncidentFamily, explained by Infallible, dated by Infallible {
        SlotLost(PostgresSlotLoss),
        PostgresCleanupHorizon { pin: Box<PostgresCleanupPin> },
        PostgresReplicationErrors { interval: Box<PostgresErrorInterval> },
        SequenceBoundary(LastNumbers),
        ChecksumFailure(ChecksumFailure),
        ArchiveFailure(ArchiveFailure),
        TimescaleMaterializationLate(LateMaterialization),
        TimescaleJobFailed(FailedJob),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::PostgresFact;
    use culprit_check_kit::test_support::{
        between_two_reads, extents, opens_from_its_limit_on, saved_incidents, unsorted_in,
    };
    use culprit_model::{Digest, UtcInstant};
    use culprit_protocol::diagnostic_revision::{AfterRestart, IncidentRecovery, Moment, NativeIncident, OldMoment};
    use culprit_protocol::own_incidents::OwnIncident as _;

    #[test]
    fn every_incident_keeps_its_saved_form_and_opens_from_its_limit_on() {
        let kinds = PostgresDiagnosticIncident::CASES;
        let lines = include_str!("diagnostic_incident/saved.jsonl");
        let saved = saved_incidents(kinds, lines, between_two_reads::<PostgresFact<(), (), (), (), (), ()>>);
        opens_from_its_limit_on(kinds, extents(&saved));
    }

    #[test]
    fn a_masked_title_names_the_file_that_was_not_archived() {
        let at = UtcInstant::parse("2026-03-05T00:00:00Z").unwrap();
        let title =
            PostgresDiagnosticIncident::ArchiveFailure(ArchiveFailure { at, wal: "00000001000000000000000A".into() })
                .title();
        assert!(title.render().contains("WAL file 00000001000000000000000A"), "{}", title.render());
        assert_eq!(unsorted_in(&title), Vec::<String>::new());
    }

    #[test]
    fn retained_job_failures_require_the_same_job_run_and_sql_state_as_native_history() {
        let recorded = |job: &str, run: &str, sql_state: &str| {
            PostgresDiagnosticIncident::TimescaleJobFailed(FailedJob {
                job: job.into(),
                procedure: None,
                native_run_id: Some(run.into()),
                started_at: UtcInstant::parse("2026-03-05T00:00:00Z").unwrap(),
                finished_at: UtcInstant::parse("2026-03-05T00:01:00Z").unwrap(),
                extension: Digest::parse(&"2".repeat(64)).unwrap(),
                sql_state: Some(sql_state.into()),
            })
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
        assert!(maximum.moment(None).is_some());
        // The list of the background jobs has every run that the server still knows.
        assert_eq!(maximum.recovery_policy().old_moment(), Some(OldMoment::ShownElsewhere(())));
    }

    #[test]
    fn damaged_data_is_a_moment_and_a_failed_archive_lasts_until_the_next_file_is_archived() {
        let at = UtcInstant::parse("2026-03-05T00:01:00Z").unwrap();
        let damaged = PostgresDiagnosticIncident::ChecksumFailure(ChecksumFailure { at: at.clone() });
        assert_eq!(damaged.moment(None), Some(Moment::at(&at)));
        // The server counts damaged pages for ever, and a finding says so for as long as it does.
        assert_eq!(damaged.recovery_policy(), IncidentRecovery::Moment(OldMoment::ShownElsewhere(())));

        let failed =
            |wal: &str| PostgresDiagnosticIncident::ArchiveFailure(ArchiveFailure { at: at.clone(), wal: wal.into() });
        let first = failed("000000010000000000000034");
        assert_eq!(first.moment(None), None);
        assert_eq!(first.recovery_policy(), IncidentRecovery::Listed(AfterRestart::GoesOn));
        assert_eq!(first.happens_to(), failed("000000010000000000000035").happens_to(), "archiving still fails");
    }
}
