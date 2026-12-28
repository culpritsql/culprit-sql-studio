//! What the event scheduler of MySQL and MariaDB recorded.
use crate::{
    facts::{
        MysqlFact,
        rows::{OwnRow, scheduled_event},
    },
    jobs::{
        MysqlEventsMetadata, declared_event_read, present,
        recorded::{EventRunIdentity, EventRunTime},
    },
};
use culprit_check_kit::own_schedule::{OwnRun, OwnSchedule, ReportScope, ScheduleRead, ScheduleReport};
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
use std::convert::Infallible;

impl<Row, Read, Focus> OwnSchedule<Row> for MysqlFact<Row, Read, Focus>
where
    Row: OwnRow + 'static,
{
    type Metadata = MysqlEventsMetadata;
    type Identity = EventRunIdentity;
    type Time = EventRunTime;
    type Diagnostics = Infallible;

    fn schedule(&self) -> Option<ScheduleRead<'_, MysqlEventsMetadata, Row>> {
        let Self::ScheduledEvents { snapshot, read_complete } = self else { return None };
        Some(ScheduleRead { snapshot, complete: *read_complete })
    }

    fn namespace(metadata: &MysqlEventsMetadata) -> Result<Vec<u8>> {
        metadata.execution_namespace()
    }

    fn runs<'a>(read: &ScheduleRead<'a, MysqlEventsMetadata, Row>) -> Result<Vec<(&'a Row, OwnRun<Self, Row>)>> {
        let zone = read.snapshot.metadata.session_time_zone.as_deref();
        let rows = read.snapshot.observations.iter();
        Ok(rows
            .filter_map(|row| {
                let (_, _, event) = scheduled_event(row)?;
                Some((row, event.recorded_execution(zone)?))
            })
            .collect())
    }

    fn active_window_event(_: &str) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        None
    }

    fn report(read: &ScheduleRead<'_, MysqlEventsMetadata, Row>, scope: &ReportScope<'_>) -> Result<ScheduleReport> {
        let typed = declared_event_read(read.snapshot, read.complete)?;
        present(&typed, scope.roster, &CollectionBudget::upper_limits(), scope.limit)
    }
}
