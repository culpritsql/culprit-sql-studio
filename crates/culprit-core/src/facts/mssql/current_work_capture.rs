//! Attach the admitted activity receipt to the native SQL Server current-work point.

use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::original::{NativeCurrentWorkRead, current_work_origin};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_protocol::request_work::NativeRequestOrigin;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

fn current_work_focus(request: &CollectionRequest) -> Result<&ActivityRequestFocus> {
    request.selection.database_request_focus(SnapshotDataset::CurrentRequestWork).ok_or_else(invalid)
}

pub fn current_work_request(request: &CollectionRequest) -> Result<NativeRequestOrigin> {
    request.validate()?;
    request.subject.require_database()?;
    current_work_origin(current_work_focus(request)?)
}

pub fn bind_current_work(
    read: NativeCurrentWorkRead,
    focus: &ActivityRequestFocus,
) -> Result<CurrentRequestWorkSnapshot> {
    CurrentRequestWorkSnapshot::from_read(
        CurrentRequestWorkProfile::MssqlRequest,
        read,
        Some(Box::new(focus.clone())),
        mssql_request_work_observation,
    )
}

fn bind_current_work_read(read: NativeCurrentWorkRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let captured = bind_current_work(read, current_work_focus(request)?)?;
    Ok(FrozenObservation::current_work(captured))
}

pub fn bind_current_work_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = NativeCurrentWorkRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<NativeCurrentWorkRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_current_work_read), request)
}
