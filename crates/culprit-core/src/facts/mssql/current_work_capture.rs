//! Attach the admitted activity receipt to the native SQL Server current-work point.

use super::capture_binding::CaptureBinding;
use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::original::{NativeCurrentWorkRead, current_work_origin};
use culprit_protocol::request_work::NativeRequestOrigin;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

fn current_work_focus(request: &CollectionRequest) -> Result<&ActivityRequestFocus> {
    request.selection.database_request_focus(SnapshotDataset::CurrentRequestWork).ok_or_else(invalid)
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
    Ok(crate::read_adapter::current_work_frame(captured))
}

impl CaptureBinding for NativeRequestOrigin {
    type Frame = NativeCurrentWorkRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        current_work_origin(current_work_focus(request)?)
    }

    fn bind(read: NativeCurrentWorkRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_current_work_read(read, request)
    }
}
