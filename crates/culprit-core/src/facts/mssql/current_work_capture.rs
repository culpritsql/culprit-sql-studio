//! Attach the admitted activity receipt to the native SQL Server current-work point.
use crate::{
    Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::identity::SessionLifecycle;
use culprit_mssql::{activity::session_context::MssqlSessionContext, request_work::original::NativeCurrentWorkRead};
use culprit_protocol::request_work::NativeRequestOrigin;

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}

pub fn current_work_origin(focus: &ActivityRequestFocus) -> Result<NativeRequestOrigin> {
    if !CurrentRequestWorkProfile::MssqlRequest.accepts_focus(focus)
        || !focus.original.has_session_generation_authority()
        || !MssqlSessionContext::login_is_established(&focus.original.key.session.generation, SessionLifecycle::Unknown)
        || focus.source != crate::source_id::SESSIONS
    {
        return Err(invalid());
    }
    if focus.database_writable.is_none()
        || !focus.partition.is_qualified()
        || focus.partition.native_epoch() != Some(focus.epoch.as_str())
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(focus.request_origin().into_owned())
}

fn current_work_focus(request: &CollectionRequest) -> Result<&ActivityRequestFocus> {
    match &request.selection {
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::CurrentRequestWork,
            source: None,
            focus: Some(SnapshotSelectionFocus::Request(focus)),
            target: None,
            partition: None,
        } => Ok(focus),
        _ => Err(invalid()),
    }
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
    let source = crate::source_id::MSSQL_CURRENT_REQUEST_WORK;
    let snapshot = CurrentRequestWorkSnapshot {
        profile: CurrentRequestWorkProfile::MssqlRequest,
        source: source.into(),
        result: FocusedRequestResult {
            focus: Some(Box::new(focus.clone())),
            database_writable: read.context.database_writable,
            binding: read.outcome.binding,
            membership: read.outcome.membership,
        },
        context: read.context,
        coverage: read.coverage,
        observations: read
            .observations
            .into_iter()
            .map(|point| mssql_request_work_observation(point, source))
            .collect::<Result<_>>()?,
    };
    snapshot.is_valid().then_some(snapshot).ok_or_else(invalid)
}

fn bind_current_work_read(read: NativeCurrentWorkRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let captured = bind_current_work(read, current_work_focus(request)?)?;
    let records = captured.observations.into_iter().map(TelemetryRecord::Operational).collect::<Vec<_>>();
    let description = CollectionDescription {
        target: captured.context.target,
        partition: captured.context.partition,
        source: captured.source,
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::current_request_work(
            captured.profile,
            StateSnapshotDescription {
                dataset: SnapshotDataset::CurrentRequestWork,
                observed_from: captured.context.observed_from,
                observed_until: captured.context.observed_until,
                records: records.len() as u32,
                sources: vec![captured.coverage],
            },
            Box::new(captured.result),
        ),
    };
    Ok(FrozenObservation { description, records })
}

pub fn bind_current_work_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = NativeCurrentWorkRead, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<NativeCurrentWorkRead, W>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_current_work_read, work), request)
}
