//! Pure current-operation projection. Source/Outbox history stays a separate input and display.
use culprit_core::{
    ObservedProbeAttempt, OriginalProbeResult, ProbeOutcome, ProviderAcquisitionReport, ProviderAcquisitionSummary,
    ProviderAttempt, ProviderReadDisposition, Roster, ServerInfo,
};

/// Keep the native receipt and finalization while withholding a server that does not own this route.
pub(crate) fn bind_probe_owner(
    call: culprit_core::ProviderCall<ServerInfo>,
    expected: Option<culprit_core::EngineId>,
) -> culprit_core::ProviderCall<ServerInfo> {
    let (original, finalization, acquisition) = call.into_parts();
    let result = original.expect("a probe always records its native result");
    let result = result.and_then(|server| {
        if Some(&server.engine) == expected.as_ref() {
            Ok(server)
        } else {
            Err(culprit_core::Error::invalid(culprit_core::t!("collection.invalid_source")))
        }
    });
    culprit_core::ProviderCall::completed(result, finalization, acquisition)
}

pub fn explain_provider_acquisition(summary: &ProviderAcquisitionSummary) -> ProviderAcquisitionReport {
    culprit_core::analysis::provider_acquisition::explain(summary)
}
pub fn project_probe_attempt(attempt: ProviderAttempt<ServerInfo>) -> culprit_core::Result<ObservedProbeAttempt> {
    let (original, finalization, summary) = attempt.into_parts()?;
    let acquisition = explain_provider_acquisition(&summary);
    let original = match original {
        Some(Ok(server)) => OriginalProbeResult::Connected { server },
        Some(Err(error)) => OriginalProbeResult::Failed { error },
        None => OriginalProbeResult::NotMaterialized,
    };
    let outcome = if summary.native_disposition == ProviderReadDisposition::Unconfirmed {
        ProbeOutcome::NativeWorkUnconfirmed {
            original,
            error: finalization
                .err()
                .unwrap_or_else(|| culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error()),
        }
    } else if let Err(error) = finalization {
        ProbeOutcome::FinalizationFailed { original, error }
    } else {
        match original {
            OriginalProbeResult::Connected { server } => ProbeOutcome::Connected { server },
            OriginalProbeResult::Failed { error } => ProbeOutcome::Failed { error },
            OriginalProbeResult::NotMaterialized => unreachable!("a missing output requires failed finalization"),
        }
    };
    Ok(ObservedProbeAttempt { outcome, acquisition })
}

/// Admit any server carried in the reply after the operation has finalized.
pub fn project_probe_attempt_in(
    attempt: ProviderAttempt<ServerInfo>,
    roster: &Roster,
) -> culprit_core::Result<ObservedProbeAttempt> {
    let reply = project_probe_attempt(attempt)?;
    let server = match &reply.outcome {
        ProbeOutcome::Connected { server }
        | ProbeOutcome::NativeWorkUnconfirmed { original: OriginalProbeResult::Connected { server }, .. }
        | ProbeOutcome::FinalizationFailed { original: OriginalProbeResult::Connected { server }, .. } => Some(server),
        _ => None,
    };
    if let Some(server) = server {
        roster.require(&server.engine)?;
    }
    Ok(reply)
}

pub(crate) fn requested_call(
    call: culprit_core::ProviderCall<crate::PopulationReports>,
) -> culprit_core::ProviderCall<Box<culprit_core::Report>> {
    call.map(|reports| reports.requested)
}

pub fn project_scan_attempt(
    attempt: ProviderAttempt<Box<culprit_core::Report>>,
) -> culprit_core::Result<culprit_core::ObservedScanAttempt> {
    let (original, finalization, summary) = attempt.into_parts()?;
    let acquisition = explain_provider_acquisition(&summary);
    if summary.native_disposition == ProviderReadDisposition::Unconfirmed {
        return Ok(culprit_core::ObservedScanAttempt::NativeWorkUnconfirmed {
            original_failure: original.and_then(|result| result.err()),
            error: finalization
                .err()
                .unwrap_or_else(|| culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error()),
            acquisition,
        });
    }
    if let Err(error) = finalization {
        return Ok(culprit_core::ObservedScanAttempt::FinalizationFailed {
            original_failure: original.and_then(|result| result.err()),
            error,
            acquisition,
        });
    }
    Ok(match original {
        Some(Ok(report)) => culprit_core::ObservedScanAttempt::Complete { report },
        Some(Err(error)) => culprit_core::ObservedScanAttempt::Failed { error, acquisition },
        None => unreachable!("a missing output requires failed finalization"),
    })
}

#[cfg(all(test, feature = "collector"))]
pub(super) mod tests;
