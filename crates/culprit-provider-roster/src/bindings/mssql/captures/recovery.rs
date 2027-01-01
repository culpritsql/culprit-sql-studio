//! Keep the admitted readable-secondary question and original activity receipt at the host.

use super::capture_binding::CaptureBinding;
use crate::mssql::telemetry::*;
use culprit_core::read_adapter::FrozenObservation;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::activity::reads::held::telemetry::recovery::RecoveryRequest;
use culprit_mssql::replication::recovery::{RecoveryAnswer, RecoveryCapture, RecoveryRead, recovery_origin};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

fn bind_recovery_point(read: RecoveryRead, focus: &SourceReadFocus) -> Result<MssqlReadableSecondaryRecoveryPoint> {
    read.bind_original(focus.readable_secondary_request().ok_or_else(invalid)?)
}

fn bind_recovery_read(captured: RecoveryCapture, request: &CollectionRequest) -> Result<FrozenObservation> {
    let RecoveryCapture { answer, unread_counts, hidden } = captured;
    let focus = request.selection.captured_read(answer.context(), None)?;
    let (description, records) = match answer {
        RecoveryAnswer::Secondary(read) => {
            let point = bind_recovery_point(*read, focus)?;
            let (description, record) = culprit_core::telemetry::recovery_source_read(
                crate::mssql::MssqlFact::ReadableSecondaryRecovery(Box::new(point)),
                focus,
                |coverage| coverage.with_unread_counts(unread_counts).without_hidden(hidden),
            )?;
            (description, vec![record])
        }
        RecoveryAnswer::NoSecondary { context, is_standby } => {
            (culprit_core::telemetry::no_recovery_to_read(*context, focus, is_standby)?, vec![])
        }
    };
    if let Err(mismatch) = description.matches_request(request) {
        return Err(invalid().with_diagnostic_from(&mismatch));
    }
    Ok(FrozenObservation { description, records })
}

impl CaptureBinding for RecoveryRequest {
    type Frame = RecoveryCapture;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let (focus, scope) = request.selection.selected_read(SourceReadQuestion::ReadableSecondaryRecovery)?;
        let origin = recovery_origin(focus.readable_secondary_request().ok_or_else(invalid)?, scope)?;
        Ok(Self { selection: (origin, scope.clone()), profile: None })
    }

    fn bind(captured: RecoveryCapture, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_recovery_read(captured, request)
    }
}
