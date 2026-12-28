//! What TimescaleDB's job scheduler recorded.
use crate::{
    facts::PostgresFact,
    timescale::jobs::{
        evidence::{SchedulerRow, TimescaleJobPoint, TimescaleJobsMetadata},
        present,
        recorded::{TimescaleRunDiagnostics, TimescaleRunIdentity},
    },
};
use culprit_check_kit::own_schedule::{OwnRun, OwnSchedule, ReportScope, ScheduleRead, ScheduleReport};
use culprit_model::{Result, reports::jobs::UtcRun};

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnSchedule<Row>
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Row: SchedulerRow + 'static,
{
    type Metadata = TimescaleJobsMetadata;
    type Identity = TimescaleRunIdentity;
    type Time = UtcRun;
    type Diagnostics = TimescaleRunDiagnostics;

    fn schedule(&self) -> Option<ScheduleRead<'_, TimescaleJobsMetadata, Row>> {
        let Self::TimescaleJobs { snapshot, read_complete } = self else { return None };
        Some(ScheduleRead { snapshot, complete: *read_complete })
    }

    fn namespace(metadata: &TimescaleJobsMetadata) -> Result<Vec<u8>> {
        metadata.execution_namespace()
    }

    fn runs<'a>(read: &ScheduleRead<'a, TimescaleJobsMetadata, Row>) -> Result<Vec<(&'a Row, OwnRun<Self, Row>)>> {
        let rows = read.snapshot.observations.iter();
        rows.filter_map(|row| match row.scheduler_point()? {
            (_, _, TimescaleJobPoint::Run(run)) => Some(run.recorded_execution().map(|run| (row, run))),
            _ => None,
        })
        .collect()
    }

    fn active_window_event(_: &str) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        None
    }

    fn report(read: &ScheduleRead<'_, TimescaleJobsMetadata, Row>, scope: &ReportScope<'_>) -> Result<ScheduleReport> {
        present(read, scope)
    }
}
