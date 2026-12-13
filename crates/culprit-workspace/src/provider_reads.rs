//! Pure current-operation projection. Source/Outbox history stays a separate input and display.
use culprit_core::{
    ObservedProbeAttempt, OriginalProbeResult, ProbeOutcome, ProviderAcquisitionReport, ProviderAcquisitionSummary,
    ProviderAttempt, ProviderReadDisposition, ServerInfo,
};
use culprit_model::Roster;

pub(crate) fn scan_options(
    options: &culprit_core::SnapshotOptions,
) -> culprit_core::Result<std::borrow::Cow<'_, culprit_core::SnapshotOptions>> {
    crate::window::WindowMinutes::from_minutes(options.window_minutes).map_err(culprit_core::Error::invalid)?;
    Ok(std::borrow::Cow::Borrowed(options))
}

#[cfg(test)]
#[test]
fn shared_scan_boundary_clamps_only_oversized_windows() {
    for bad in [0, culprit_core::MAX_WINDOW_MINUTES + 1, u32::MAX] {
        let options = culprit_core::SnapshotOptions { window_minutes: bad, top_queries: 13, ..Default::default() };
        assert!(scan_options(&options).is_err(), "window_minutes={bad} must be rejected");
    }
    let at_limit = culprit_core::SnapshotOptions {
        window_minutes: culprit_core::MAX_WINDOW_MINUTES,
        top_queries: 13,
        ..Default::default()
    };
    let checked = scan_options(&at_limit).unwrap();
    assert_eq!(checked.window_in_minutes(), culprit_core::MAX_WINDOW_MINUTES);
    assert_eq!(checked.top_queries, 13);
    assert!(matches!(scan_options(&at_limit).unwrap(), std::borrow::Cow::Borrowed(_)));
    assert!(matches!(scan_options(&Default::default()).unwrap(), std::borrow::Cow::Borrowed(_)));
}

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
    probe_owner(&reply, roster)?;
    Ok(reply)
}

fn probe_owner(
    reply: &ObservedProbeAttempt,
    roster: &Roster,
) -> culprit_core::Result<Option<culprit_core::ResolvedEngine>> {
    let server = match &reply.outcome {
        ProbeOutcome::Connected { server }
        | ProbeOutcome::NativeWorkUnconfirmed { original: OriginalProbeResult::Connected { server }, .. }
        | ProbeOutcome::FinalizationFailed { original: OriginalProbeResult::Connected { server }, .. } => Some(server),
        _ => None,
    };
    server.map(|server| roster.require(&server.engine)).transpose()
}

/// A failed finalization may still carry a connected server with actionable SQL.
pub fn present_probe_attempt(
    attempt: &ObservedProbeAttempt,
    roster: &Roster,
) -> culprit_core::Result<serde_json::Value> {
    match probe_owner(attempt, roster)? {
        Some(engine) => {
            culprit_model::present_json_for_engine(attempt, engine, roster, culprit_model::AdviceDisclosure::Granted)
        }
        None => serde_json::to_value(attempt)
            .map_err(|_| culprit_core::Error::invalid(culprit_core::t!("collection.invalid_source"))),
    }
}

#[cfg(feature = "collector")]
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

impl crate::Workspace {
    /// Start, settle and project one scan under the existing acquisition contract.
    pub async fn observed_scan(
        &self,
        name: &str,
        options: &culprit_core::SnapshotOptions,
        query_log: Option<&std::path::Path>,
    ) -> culprit_core::Result<culprit_core::ObservedScanAttempt> {
        self.observed_scan_with_recovery(name, options, query_log, None).await.map(|(attempt, _)| attempt)
    }

    /// Return the exact saved route that supplied the scan's admission, including pre-admission failures.
    pub async fn observed_scan_with_recovery(
        &self,
        name: &str,
        options: &culprit_core::SnapshotOptions,
        query_log: Option<&std::path::Path>,
        retry: Option<&culprit_protocol::ScanRecoveryRoute>,
    ) -> culprit_core::Result<(culprit_core::ObservedScanAttempt, Option<culprit_protocol::ScanRecoveryRoute>)> {
        use crate::source_operation::scan_recovery_route;

        let observation = self.begin_provider_read(culprit_core::ProviderReadKind::Scan)?;
        let operation = observation.operation()?;
        let changed = || culprit_core::telemetry::CollectionStop::SourceChanged.error();
        let selected =
            self.connection_service()
                .saved_route(name)
                .map_err(|error| {
                    if retry.is_some() && error.code == culprit_core::ErrorCode::NotFound { changed() } else { error }
                })
                .and_then(|route| {
                    if retry.is_some_and(|expected| *expected != scan_recovery_route(&route)) {
                        return Err(changed());
                    }
                    Ok(route)
                });
        let (call, target) = match selected {
            Ok(route) => {
                let result =
                    Box::pin(self.scan_observation_and_route(&route, options, query_log, None, operation)).await;
                match result {
                    Ok((call, successor)) => (call, Some(scan_recovery_route(&successor))),
                    Err(error) => (Err(error), Some(scan_recovery_route(&route))),
                }
            }
            Err(error) => (Err(error), retry.cloned()),
        };
        let call = call.map(|call| call.map(|reports| reports.requested));
        Ok((project_scan_attempt(observation.finish_call(call))?, target))
    }

    /// The connection summary and observed probe use the same captured route.
    pub async fn observed_connection_probe(
        &self,
        name: &str,
    ) -> culprit_core::Result<(crate::ConnectionInfo, ObservedProbeAttempt)> {
        let observation = self.begin_provider_read(culprit_core::ProviderReadKind::Probe)?;
        let (connection, call) = self.probe_connection_in(name, observation.operation()?).await?;
        let attempt = project_probe_attempt_in(observation.finish_call(Ok(call)), self.roster())?;
        Ok((connection, attempt))
    }
}

#[cfg(all(test, feature = "collector"))]
pub(super) mod tests;
