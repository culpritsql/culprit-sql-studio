//! PostgreSQL compares the error counters of its replication between two captures.
use crate::{
    diagnostic_incident::PostgresDiagnosticIncident,
    facts::PostgresFact,
    incident_history::PostgresIncidentFamily,
    replication_errors::{PostgresErrorInterval, PostgresErrorReadings, PostgresErrorRow},
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionTarget,
    counter_history::{CounterEvidence, CounterHistoryFamily},
    diagnostic_revision::Moment,
    own_histories::{ChangedMostRows, FollowUp, HistoryCapture, HistoryRow, OwnHistories},
};

/// The host keeps them in a union with those of the other engines, and finds them there under this name.
pub type Readings = PostgresErrorReadings;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostgresSeries {
    ReplicationErrors,
}

impl CounterHistoryFamily for PostgresSeries {
    fn depth(self) -> u32 {
        PostgresErrorReadings::HISTORY_DEPTH
    }

    fn namespace(self) -> &'static str {
        PostgresErrorReadings::HISTORY_NAMESPACE
    }
}

fn error_row<'a>(row: &HistoryRow<'a>) -> Option<PostgresErrorRow<'a>> {
    Some(PostgresErrorRow { sample: row.sample, counters: row.counters?, reference: row.reference })
}

impl OwnHistories for PostgresFact<(), (), (), (), (), ()> {
    type Series = PostgresSeries;
    type Readings = Readings;
    type Change<'a> = &'a PostgresErrorInterval;
    type Incident = PostgresDiagnosticIncident;

    fn series_of(family: PostgresIncidentFamily) -> Option<PostgresSeries> {
        (family == PostgresIncidentFamily::Database).then_some(PostgresSeries::ReplicationErrors)
    }

    fn series_of_unknown_server(_: &CollectionTarget, _: &str) -> Option<PostgresSeries> {
        None
    }

    fn readings<Dataset>(
        PostgresSeries::ReplicationErrors: PostgresSeries,
        capture: &HistoryCapture<'_, Dataset>,
        rows: &[HistoryRow<'_>],
    ) -> Result<Option<PostgresErrorReadings>> {
        let Some(database) = capture.target.database() else { return Ok(None) };
        PostgresErrorReadings::from_samples(database, capture.header, rows.iter().filter_map(error_row)).map(Some)
    }

    fn incidents(now: &PostgresErrorReadings, before: &[&PostgresErrorReadings]) -> Vec<PostgresDiagnosticIncident> {
        let [before] = before else { return Vec::new() };
        let intervals = now.changes_since(before).into_iter();
        let incident =
            |interval| PostgresDiagnosticIncident::PostgresReplicationErrors { interval: Box::new(interval) };
        intervals.map(incident).collect()
    }

    fn change(incident: &PostgresDiagnosticIncident) -> Option<&PostgresErrorInterval> {
        if let PostgresDiagnosticIncident::PostgresReplicationErrors { interval } = incident {
            Some(interval)
        } else {
            None
        }
    }

    fn series(_: &PostgresErrorInterval) -> Option<PostgresSeries> {
        Some(PostgresSeries::ReplicationErrors)
    }

    fn evidence(interval: Self::Change<'_>) -> CounterEvidence<'_> {
        CounterEvidence::pair(&interval.before.reference, &interval.after.reference)
    }

    fn happened(interval: &PostgresErrorInterval) -> Result<Option<Moment>> {
        Moment::between(&interval.before.observed_at, &interval.after.observed_at).map(Some)
    }

    fn follow_up<'a>(
        _: &PostgresErrorInterval,
        _: &'a PostgresErrorReadings,
        _: &'a PostgresErrorReadings,
    ) -> Option<FollowUp<'a>> {
        None
    }

    /// Its counters are about errors and restarts, and no statement is to blame for having changed rows.
    fn changed_most_rows<'a>(
        _: &PostgresDiagnosticIncident,
        _: &'a PostgresErrorReadings,
        _: &[&'a PostgresErrorReadings],
    ) -> Option<ChangedMostRows<'a>> {
        None
    }

    fn lies_between(
        interval: &PostgresErrorInterval,
        now: &PostgresErrorReadings,
        before: &[&PostgresErrorReadings],
    ) -> bool {
        matches!(before, [before] if now.matches_endpoints(before, interval))
    }

    fn ends_in(interval: &PostgresErrorInterval, now: &PostgresErrorReadings) -> bool {
        now.contains_after(interval)
    }

    fn confirms<Dataset>(
        interval: &PostgresErrorInterval,
        capture: &HistoryCapture<'_, Dataset>,
        row: &HistoryRow<'_>,
    ) -> bool {
        capture
            .target
            .database()
            .zip(error_row(row))
            .is_some_and(|(database, row)| interval.matches_sample(database, capture.header, &row))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replication_error_intervals_belong_only_to_database_counter_history() {
        type Facts = PostgresFact<(), (), (), (), (), ()>;
        let series = Facts::series_of;
        assert_eq!(series(PostgresIncidentFamily::Database), Some(PostgresSeries::ReplicationErrors));
        for other in [PostgresIncidentFamily::Archiver, PostgresIncidentFamily::Slots] {
            assert_eq!(series(other), None);
        }
    }
}
