//! Keep the admitted readable-secondary question and original activity receipt at the host.

use crate::telemetry::RequestFocusPolicy;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::replication::recovery::{RecoveryRead, validate_recovery_execution, validate_recovery_focus};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_protocol::LocalResourceReadScope;
use culprit_protocol::request_work::NativeRequestOrigin;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub fn recovery_origin(focus: &ActivityRequestFocus) -> Result<NativeRequestOrigin> {
    validate_recovery_focus(
        focus.is_readable_secondary_recovery_focus(),
        &focus.target,
        &focus.source,
        &focus.statement_identity,
    )?;
    Ok(focus.request_origin().into_owned())
}

pub fn recovery_request(request: &CollectionRequest) -> Result<(NativeRequestOrigin, LocalResourceReadScope)> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { return Err(invalid()) };
    let original = focus.readable_secondary_request().ok_or_else(invalid)?;
    let origin = recovery_origin(original)?;
    let SourceReadExecutionScope::Local(scope) = execution.as_ref() else { return Err(invalid()) };
    validate_recovery_execution(
        execution.accepts_question(focus.question),
        scope.database_writable,
        execution.matches_target(&focus.target),
    )?;
    Ok((origin, scope.clone()))
}

pub fn bind_recovery_point(
    read: RecoveryRead,
    focus: &ActivityRequestFocus,
) -> Result<MssqlReadableSecondaryRecoveryPoint> {
    let point = MssqlReadableSecondaryRecoveryPoint {
        focus: Box::new(focus.clone()),
        context: read.context,
        observed_at: read.observed_at,
        checked_until: read.checked_until,
        binding: read.binding,
        membership: read.membership,
        request_end: read.request_end,
        before: read.before,
        after: read.after,
    };
    point.is_valid().then_some(point).ok_or_else(invalid)
}

fn bind_recovery_read(read: RecoveryRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { return Err(invalid()) };
    if !execution.matches_context(&read.context) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let point = bind_recovery_point(read, focus.readable_secondary_request().ok_or_else(invalid)?)?;
    let (description, record) = crate::telemetry::recovery_source_read(point, focus)?;
    if let Err(mismatch) = description.matches_request(request) {
        return Err(invalid().with_diagnostic_from(&mismatch));
    }
    Ok(FrozenObservation { description, records: vec![record] })
}

pub fn bind_recovery_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = RecoveryRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<RecoveryRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_recovery_read), request)
}
