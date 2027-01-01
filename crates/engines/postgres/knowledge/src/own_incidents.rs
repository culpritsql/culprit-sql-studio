//! The incidents that PostgreSQL's own captures hold.

use crate::{
    diagnostic_incident::PostgresDiagnosticIncident,
    facts::PostgresFact,
    incident_history::{
        PostgresIncidentFamily as Family,
        counter_events::{FailurePopulation, archives_again, qualified_sequence, recorded_failure},
        last_numbers::LastNumbers,
    },
    replication::slot::{PostgresSlotLoss, slot_is_usable},
    retention::cleanup::{CleanupCapture, CleanupRow, holder_database},
    timescale::jobs::evidence::{SchedulerRow, TimescaleOriginal},
    transaction_metadata::TransactionActor,
};
use culprit_check_kit::{
    incident_limit::Extent,
    own_incidents::{CaptureContext, IncidentRead, IncidentRow, OwnIncidents, Recorded, ReplicaSample},
};
use culprit_model::{
    ObservationBounds,
    i18n::Message,
    resources::{capacity_steps, has_capacity},
};
use culprit_protocol::{
    DatasetFields,
    diagnostic_revision::WorkRow,
    own_rows::{RowSource, RowView, SharedBody, StoredRow},
    scheduler::SchedulerOriginal,
};
use std::{convert::Infallible, num::NonZeroU16};

type Fact<Observed, Focus, Actor, Original, Conflicts, Replay> =
    PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>;

fn jobs<'a, Observed, Focus, Actor, Original, Conflicts, Replay, Row, Source: RowSource<Row>>(
    read: &IncidentRead<'a, Fact<Observed, Focus, Actor, Original, Conflicts, Replay>, Source>,
) -> Option<TimescaleOriginal<'a>> {
    let Recorded::Scope(PostgresFact::TimescaleJobsScope { metadata }) = read.recorded else { return None };
    metadata.original(SchedulerOriginal::of(read.source, read.source.operational_header()?)?)
}

/// The transactions that keep old rows from being removed, as one read found them.
fn cleanup<'a, Own, Row, Source>(read: &IncidentRead<'a, Own, Source>) -> Option<CleanupCapture<'a>>
where
    Own: culprit_protocol::own_rows::FactOwner,
    Source: RowSource<Row>,
{
    let (target, partition) = read.source.target_partition();
    let database = holder_database(target, partition, &read.dataset)?;
    CleanupCapture::from_snapshot(database, read.source.operational_header()?)
}

fn cleanup_row<'a, Observed, Focus, Actor, Original, Conflicts, Replay, Row: StoredRow>(
    row: &RowView<'a, Fact<Observed, Focus, Actor, Original, Conflicts, Replay>, Row>,
) -> Option<CleanupRow<'a>> {
    let sample = row.row.sample();
    let (source, key) = (sample.source.as_str(), sample.key);
    match row.own? {
        PostgresFact::RetentionCoverage(coverage) => Some(CleanupRow::Coverage { source, key, coverage }),
        PostgresFact::Retention(holder) => Some(CleanupRow::Holder { source, key, holder }),
        _ => None,
    }
}

impl<Observed, Focus, Actor, Original, Conflicts, Replay, Source, Row> OwnIncidents<Source, Row>
    for Fact<Observed, Focus, Actor, Original, Conflicts, Replay>
where
    Actor: TransactionActor,
    Source: RowSource<Row>,
    Row: StoredRow + SchedulerRow,
{
    type Incident = PostgresDiagnosticIncident;

    fn families(read: &IncidentRead<'_, Self, Source>) -> &'static [Family] {
        match (&read.recorded, &read.dataset) {
            // A read with an approval also records which server answered. That changes nothing about its rows.
            (Recorded::Nothing | Recorded::Acquisition, DatasetFields::Cleanup) => &[Family::Cleanup],
            (Recorded::Nothing | Recorded::Acquisition, DatasetFields::Sequences) => &[Family::Sequences],
            (Recorded::Nothing | Recorded::Acquisition, DatasetFields::Operational) => {
                &[Family::Database, Family::Archiver]
            }
            (Recorded::Acquisition, DatasetFields::Replication) => &[Family::Slots],
            (Recorded::Scope(_), _) if jobs(read).is_some() => &[Family::TimescaleJobs],
            _ => &[],
        }
    }

    fn incident(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<PostgresDiagnosticIncident> {
        let snapshot = read.source.operational_header()?;
        let row = match row {
            IncidentRow::Operational(row) => row,
            IncidentRow::Replica { source, sample: ReplicaSample::Shared(point) } if family == Family::Slots => {
                let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?;
                return PostgresSlotLoss::from_record(source, point, &bounds).map(PostgresDiagnosticIncident::SlotLost);
            }
            IncidentRow::Replica { .. } => return None,
        };
        let sample = row.row.sample();
        match (family, row.row.shared_body()) {
            (Family::TimescaleJobs, _) => jobs(read)?.incident(row.row)?.kept(),
            (Family::Sequences, Some(SharedBody::Catalog(point))) => {
                let sequence = qualified_sequence(sample.source, point)?;
                let steps = capacity_steps(sample.key, point, &sequence)?;
                let remaining_steps = NonZeroU16::new(steps);
                Some(PostgresDiagnosticIncident::SequenceBoundary(LastNumbers {
                    sequence: sequence.name,
                    remaining_steps,
                }))
            }
            (Family::Database | Family::Archiver, Some(SharedBody::Counters(point))) => {
                if point.key().ok()? != sample.key {
                    return None;
                }
                let (target, _) = read.source.target_partition();
                let population = match family {
                    Family::Database => FailurePopulation::Database(&target.database()?.database),
                    _ => FailurePopulation::Archiver,
                };
                recorded_failure(population, sample.source, point, &snapshot.observed_until)
            }
            // The oldest transaction shows only among all of them.
            (Family::Cleanup, _) => None,
            (Family::Sequences | Family::Database | Family::Archiver | Family::Slots, _) => None,
        }
    }

    fn incidents_of_all(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
    ) -> Option<Vec<(usize, PostgresDiagnosticIncident)>> {
        match family {
            Family::Cleanup => {}
            Family::TimescaleJobs => {
                let rows = rows.iter().enumerate().filter_map(|(place, row)| Some((place, row.as_ref()?.row)));
                return Some(jobs(read)?.incidents(rows));
            }
            Family::Database | Family::Sequences | Family::Archiver | Family::Slots => return None,
        }
        let holders = || rows.iter().map(|row| cleanup_row(row.as_ref()?));
        // Without the whole roster nobody is the oldest.
        let Some(roster) = cleanup(read).and_then(|capture| capture.qualify(holders())) else {
            return Some(Vec::new());
        };
        let pin = |(place, row): (usize, Option<CleanupRow<'_>>)| {
            let pin = Box::new(roster.pin(row?)?);
            Some((place, PostgresDiagnosticIncident::PostgresCleanupHorizon { pin }))
        };
        Some(holders().enumerate().filter_map(pin).collect())
    }

    fn still_says(
        incident: &PostgresDiagnosticIncident,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<bool> {
        let PostgresDiagnosticIncident::PostgresCleanupHorizon { pin } = incident else { return None };
        let IncidentRow::Operational(row) = row else { return Some(false) };
        Some(cleanup(read).zip(cleanup_row(row)).is_some_and(|(capture, holder)| capture.matches_pin(holder, pin)))
    }

    fn dated_row<'a>(_: &IncidentRead<'_, Self, Source>, _: &IncidentRow<'a, Self, Row>) -> Option<&'a Infallible> {
        None
    }

    fn work(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<(Vec<String>, WorkRow)> {
        let (Family::TimescaleJobs, IncidentRow::Operational(row)) = (family, row) else { return None };
        jobs(read)?.work(row.row)
    }

    fn is_over(family: Family, read: &IncidentRead<'_, Self, Source>, row: &IncidentRow<'_, Self, Row>) -> bool {
        let row = match row {
            IncidentRow::Operational(row) => row,
            IncidentRow::Replica { source, sample: ReplicaSample::Shared(point) } => {
                return family == Family::Slots && slot_is_usable(source, point);
            }
            IncidentRow::Replica { .. } => return false,
        };
        let sample = row.row.sample();
        match (family, row.row.shared_body()) {
            (Family::TimescaleJobs, _) => jobs(read).is_some_and(|original| original.observes_healthy(row.row)),
            (Family::Sequences, Some(SharedBody::Catalog(point))) => qualified_sequence(sample.source, point)
                .is_some_and(|sequence| has_capacity(sample.key, point, &sequence)),
            (Family::Archiver, Some(SharedBody::Counters(point))) => archives_again(sample.source, point),
            (Family::Cleanup, _) => {
                cleanup(read).zip(cleanup_row(row)).is_some_and(|(capture, holder)| capture.no_longer_holds(holder))
            }
            // The absence of a failure doesn't show that its cause is gone.
            (Family::Database | Family::Sequences | Family::Archiver | Family::Slots, _) => false,
        }
    }

    fn verdict(
        _: &PostgresDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        _: &IncidentRow<'_, Self, Row>,
    ) -> Option<Infallible> {
        None
    }

    fn detail(
        incident: &PostgresDiagnosticIncident,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<Message> {
        let PostgresDiagnosticIncident::TimescaleMaterializationLate(late) = incident else { return None };
        let IncidentRow::Operational(row) = row else { return None };
        let original = jobs(read)?;
        let point = original.freshness(row.row)?;
        let same = point.view == late.view && point.objective()?.max_lag_minutes == late.max_lag_minutes;
        (same && point.behind_objective()?).then(|| point.freshness_description()).flatten()
    }

    fn extent(_: &IncidentRead<'_, Self, Source>, _: &IncidentRow<'_, Self, Row>) -> Option<Extent> {
        None
    }

    /// The scheduler keeps the definition of a job beside its runs, and what a view still waits for.
    fn context<'a>(
        read: &IncidentRead<'a, Self, Source>,
        rows: Vec<Option<RowView<'a, Self, Row>>>,
        complete: bool,
    ) -> Option<Box<dyn CaptureContext + 'a>>
    where
        Self: 'a,
    {
        let rows = rows.into_iter().enumerate().filter_map(|(place, row)| Some((place, row?.row)));
        Some(Box::new(jobs(read)?.policy_catalog(complete, rows)))
    }
}

#[cfg(test)]
mod tests;
