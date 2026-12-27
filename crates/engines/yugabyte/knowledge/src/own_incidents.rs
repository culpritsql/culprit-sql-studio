//! The incidents that YugabyteDB's own captures hold: what each node reports about itself.

use crate::{
    diagnostic_incident::{YugabyteDiagnosticIncident, YugabyteIncidentFamily as Family},
    evidence::{
        YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE, YugabyteFact, incidents::node_below_hard_limit,
    },
    storage_wait::{YSQL_ASH_SOURCE, YsqlStorageWaitEvidence},
};
use culprit_check_kit::{
    incident_limit::Extent,
    own_incidents::{CaptureContext, IncidentRead, IncidentRow, OwnIncidents, Recorded},
};
use culprit_model::{ObservationBounds, UtcInstant, i18n::Message};
use culprit_protocol::{
    DatasetFields,
    diagnostic_revision::{Moment, WorkRow},
    own_rows::{RowSource, RowView, SharedBody, StoredRow},
};
use std::convert::Infallible;

fn storage_wait<Read, Source, Row>(
    read: &IncidentRead<'_, YugabyteFact<Read>, Source>,
    row: &RowView<'_, YugabyteFact<Read>, Row>,
) -> Option<YsqlStorageWaitEvidence>
where
    Source: RowSource<Row>,
    Row: StoredRow,
{
    let snapshot = read.source.operational_header()?;
    let (target, partition) = read.source.target_partition();
    YsqlStorageWaitEvidence::from_counters(
        target,
        partition,
        read.source.source_name(),
        ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?,
        row.plain_counters().filter(|_| row.row.sample().source.as_str() == YSQL_ASH_SOURCE)?,
    )
}

impl<Read, Source: RowSource<Row>, Row: StoredRow> OwnIncidents<Source, Row> for YugabyteFact<Read> {
    type Incident = YugabyteDiagnosticIncident;

    fn families(read: &IncidentRead<'_, Self, Source>) -> &'static [Family] {
        match (&read.recorded, &read.dataset) {
            (Recorded::Nothing, DatasetFields::Operational) => &[Family::Operational],
            _ => &[],
        }
    }

    fn incident(
        Family::Operational: Family,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<YugabyteDiagnosticIncident> {
        let IncidentRow::Operational(row) = row else { return None };
        let snapshot = read.source.operational_header()?;
        let sample = row.row.sample();
        match sample.source.as_str() {
            YSQL_ASH_SOURCE => {
                let request = Box::new(storage_wait(read, row)?.request);
                Some(YugabyteDiagnosticIncident::YsqlStorageWait { request })
            }
            YB_SERVERS_METRICS_SOURCE => {
                let Some(SharedBody::Counters(point)) = row.row.shared_body() else { return None };
                if point.key().ok()? != sample.key {
                    return None;
                }
                YugabyteDiagnosticIncident::from_memory(point, &snapshot.observed_from, &snapshot.observed_until)
            }
            YB_TERMINATED_QUERIES_SOURCE => {
                let Some(YugabyteFact::Termination(point)) = row.own else { return None };
                if point.key().ok()? != sample.key {
                    return None;
                }
                let (target, partition) = read.source.target_partition();
                YugabyteDiagnosticIncident::from_termination(
                    point,
                    target,
                    partition,
                    read.source.source_name(),
                    &snapshot.observed_until,
                )
            }
            _ => None,
        }
    }

    fn incidents_of_all(
        _: Family,
        _: &IncidentRead<'_, Self, Source>,
        _: &[Option<RowView<'_, Self, Row>>],
    ) -> Option<Vec<(usize, YugabyteDiagnosticIncident)>> {
        None
    }

    fn still_says(
        _: &YugabyteDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        _: &IncidentRow<'_, Self, Row>,
    ) -> Option<bool> {
        None
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn moment(
        incident: &YugabyteDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<Moment> {
        match incident {
            YugabyteDiagnosticIncident::YsqlTermination { ended_at, .. } => Some(Moment::at(ended_at)),
            YugabyteDiagnosticIncident::TempFileLimit { .. } => {
                let IncidentRow::Operational(row) = row else { return None };
                let Some(YugabyteFact::Termination(point)) = row.own else { return None };
                Some(Moment::at(&UtcInstant::parse(&point.ended_at).ok()?))
            }
            YugabyteDiagnosticIncident::YsqlStorageWait { .. }
            | YugabyteDiagnosticIncident::TserverMemoryLimit { .. } => None,
        }
    }

    /// A node that measured its memory below the limit. Samples and records of ended queries say only that something
    /// happened.
    fn work(
        _: Family,
        _: &IncidentRead<'_, Self, Source>,
        _: &IncidentRow<'_, Self, Row>,
    ) -> Option<(Vec<String>, WorkRow)> {
        None
    }

    fn is_over(_: Family, read: &IncidentRead<'_, Self, Source>, row: &IncidentRow<'_, Self, Row>) -> bool {
        let (IncidentRow::Operational(row), Some(snapshot)) = (row, read.source.operational_header()) else {
            return false;
        };
        let sample = row.row.sample();
        matches!(row.row.shared_body(), Some(SharedBody::Counters(point))
            if sample.source.as_str() == YB_SERVERS_METRICS_SOURCE
                && point.key().is_ok_and(|key| key == *sample.key)
                && node_below_hard_limit(point, &snapshot.observed_from, &snapshot.observed_until))
    }

    fn verdict(
        _: &YugabyteDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        _: &IncidentRow<'_, Self, Row>,
    ) -> Option<Infallible> {
        None
    }

    fn detail(
        incident: &YugabyteDiagnosticIncident,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<Message> {
        let YugabyteDiagnosticIncident::YsqlStorageWait { request } = incident else { return None };
        let IncidentRow::Operational(row) = row else { return None };
        let evidence = storage_wait(read, row)?;
        (&evidence.request == request.as_ref()).then(|| evidence.explanation())
    }

    fn extent(read: &IncidentRead<'_, Self, Source>, row: &RowView<'_, Self, Row>) -> Option<Extent> {
        Some(storage_wait(read, row)?.extent())
    }

    fn context<'a>(
        _: &IncidentRead<'a, Self, Source>,
        _: Vec<Option<RowView<'a, Self, Row>>>,
        _: bool,
    ) -> Option<Box<dyn CaptureContext + 'a>>
    where
        Self: 'a,
    {
        None
    }
}

#[cfg(test)]
mod tests;
