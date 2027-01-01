//! Attach the admitted activity receipt to the native SQL Server current-work point.

use super::{MssqlFact, capture_binding::CaptureBinding};
use crate::mssql::telemetry::*;
use culprit_core::{adapter_capture, read_adapter::FrozenObservation};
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

fn bind_current_work(read: NativeCurrentWorkRead, focus: &ActivityRequestFocus) -> Result<CurrentRequestWorkSnapshot> {
    adapter_capture::current_work_snapshot(read, Some(Box::new(focus.clone())), |point, source| {
        let key = point.key()?;
        adapter_capture::engine_sample(source, key, MssqlFact::CurrentRequestWork(Box::new(point)))
    })
}

fn bind_current_work_read(read: NativeCurrentWorkRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let captured = bind_current_work(read, current_work_focus(request)?)?;
    Ok(adapter_capture::current_work_frame(captured))
}

impl CaptureBinding for NativeRequestOrigin {
    type Frame = NativeCurrentWorkRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let focus = current_work_focus(request)?;
        if !focus.was_seen_in(&request.subject) {
            return Err(invalid());
        }
        current_work_origin(focus)
    }

    fn bind(read: NativeCurrentWorkRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_current_work_read(read, request)
    }
}
