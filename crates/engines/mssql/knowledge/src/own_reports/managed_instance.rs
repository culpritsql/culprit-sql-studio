//! What a managed instance used of its own limits, only from the saved history and never from the current reading.
use crate::{
    facts::{
        scan::{self, OwnScan, SourceOf},
        snapshot::OwnSource,
    },
    resources::managed_instance::{MssqlManagedInstanceResourceSample, recorded_history, report::unavailable},
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::message;
use culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport;
use culprit_protocol::{
    capture_history::RecordedRead,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
};

pub fn scanned<Scan: OwnScan>(
    _: &ReportContext<'_>,
    scan: &Scan,
) -> Option<Result<ManagedInstanceResourceReport, Refused>>
where
    SourceOf<Scan>:
        CapturedPopulation<MssqlManagedInstanceResourceSample, Record: From<MssqlManagedInstanceResourceSample>>,
{
    Some(Ok(match scan::managed_instance_resources(scan)? {
        RecordedRead::Captured { read } => {
            explain(read).unwrap_or_else(|| unavailable(&message!("view.mi_resources.invalid")))
        }
        RecordedRead::Unavailable { reason } => unavailable(reason),
    }))
}

fn explain<Source>(
    read: &CapturedSnapshotRead<Source, MssqlManagedInstanceResourceSample>,
) -> Option<ManagedInstanceResourceReport>
where
    Source: OwnSource
        + CapturedPopulation<MssqlManagedInstanceResourceSample, Record: From<MssqlManagedInstanceResourceSample>>,
{
    if !read.is_valid() {
        return None;
    }
    let history = recorded_history(&read.description).ok()?;
    Some(history.intervals(&read.observations, read.read_complete).ok()?.explain())
}
