//! Keep the admitted readable-secondary question and original activity receipt at the host.

use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::replication::recovery::{RecoveryRead, recovery_origin};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_protocol::LocalResourceReadScope;
use culprit_protocol::request_work::NativeRequestOrigin;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub fn recovery_request(request: &CollectionRequest) -> Result<(NativeRequestOrigin, LocalResourceReadScope)> {
    request.validate()?;
    let (focus, scope) = request.selection.local_read(SourceReadQuestion::ReadableSecondaryRecovery)?;
    let origin = recovery_origin(focus.readable_secondary_request().ok_or_else(invalid)?, scope)?;
    Ok((origin, scope.clone()))
}

fn bind_recovery_point(read: RecoveryRead, focus: &SourceReadFocus) -> Result<MssqlReadableSecondaryRecoveryPoint> {
    read.bind_original(focus.readable_secondary_request().ok_or_else(invalid)?)
}

fn bind_recovery_read(read: RecoveryRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let focus = request.selection.captured_read(&read.context)?;
    let point = bind_recovery_point(read, focus)?;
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
