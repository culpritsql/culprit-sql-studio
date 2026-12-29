//! Observe, settle and present a single provider operation. Historical telemetry stays separate.
use crate::{ProbeRequest, ProviderAttempt, ProviderCall, ProviderReadObservation};
use culprit_core::ObservedProbeAttempt;
use culprit_model::Roster;
use culprit_model::{
    ServerInfo,
    reports::provider_acquisition::{OriginalProbeResult, ProbeOutcome},
};
use culprit_protocol::provider_observation::ProviderReadDisposition;
use culprit_protocol::provider_observation::ProviderReadKind;
use std::{future::Future, pin::Pin};

/// Scan options and the optional external query log used by file databases.
#[derive(Clone, Copy, Debug)]
pub struct ScanRequest<'a> {
    pub options: &'a culprit_model::snapshot_options::SnapshotOptions,
    pub query_log: Option<&'a std::path::Path>,
}

impl<'a> From<&'a culprit_model::snapshot_options::SnapshotOptions> for ScanRequest<'a> {
    fn from(options: &'a culprit_model::snapshot_options::SnapshotOptions) -> Self {
        Self { options, query_log: None }
    }
}

/// A settled read and the acquisition information that may be published with it.
/// Publication refusal withholds both the receipt and the original provider failure.
pub struct ProjectedRead<T> {
    pub result: culprit_model::error::Result<T>,
    pub acquisition: Option<culprit_core::ProviderAcquisitionReport>,
    pub original_failure: Option<culprit_model::error::Error>,
}

impl<T> ProjectedRead<T> {
    pub fn finish(observation: ProviderReadObservation, call: culprit_model::error::Result<ProviderCall<T>>) -> Self {
        let attempt = observation.finish_call(call);
        Self {
            acquisition: attempt.acquisition().map(culprit_core::analysis::provider_acquisition::explain),
            original_failure: attempt.original_failure().cloned(),
            result: attempt.into_result(),
        }
    }
}

/// The caller can schedule or cancel the native future. Workspace keeps the receipt until it settles.
pub type ProbeTask<'a> =
    Pin<Box<dyn Future<Output = culprit_model::error::Result<ProviderCall<ServerInfo>>> + Send + 'a>>;

#[test]
fn shared_scan_boundary_rejects_bad_windows_before_provider_work() {
    let options = culprit_model::snapshot_options::SnapshotOptions { top_queries: 13, ..Default::default() };
    for bad in [0, culprit_model::window::MAX_WINDOW_MINUTES + 1, u32::MAX] {
        let error = options.clone().with_window_minutes(bad).unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    }
    let at_limit = options.with_window_minutes(culprit_model::window::MAX_WINDOW_MINUTES).unwrap();
    assert_eq!(at_limit.window_in_minutes(), culprit_model::window::MAX_WINDOW_MINUTES);
    assert_eq!(at_limit.top_queries, 13);
}

/// Keep the native receipt and finalization while withholding a server that does not own this route.
pub(crate) fn bind_probe_owner(
    call: ProviderCall<ServerInfo>,
    expected: Option<culprit_model::EngineId>,
) -> ProviderCall<ServerInfo> {
    let (original, finalization, acquisition) = call.into_parts();
    let result = original.expect("a probe always records its native result");
    let result = result.and_then(|server| {
        if Some(&server.engine) == expected.as_ref() {
            Ok(server)
        } else {
            Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")))
        }
    });
    ProviderCall::completed(result, finalization, acquisition)
}

fn project_probe_attempt(attempt: ProviderAttempt<ServerInfo>) -> culprit_model::error::Result<ObservedProbeAttempt> {
    let (original, finalization, summary) = attempt.into_parts()?;
    let acquisition = culprit_core::analysis::provider_acquisition::explain(&summary);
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
                .unwrap_or_else(|| culprit_model::error_detail::CollectionStop::CancellationUnconfirmed.error()),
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
fn project_probe_attempt_in(
    attempt: ProviderAttempt<ServerInfo>,
    roster: &Roster,
) -> culprit_model::error::Result<ObservedProbeAttempt> {
    let reply = project_probe_attempt(attempt)?;
    probe_owner(&reply, roster)?;
    Ok(reply)
}

fn probe_owner(
    reply: &ObservedProbeAttempt,
    roster: &Roster,
) -> culprit_model::error::Result<Option<culprit_model::Engine>> {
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
) -> culprit_model::error::Result<serde_json::Value> {
    match probe_owner(attempt, roster)? {
        Some(engine) => {
            culprit_model::present_json_for_engine(attempt, engine, roster, culprit_model::AdviceDisclosure::Granted)
        }
        None => serde_json::to_value(attempt)
            .map_err(|_| culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source"))),
    }
}

pub(crate) fn requested_call(call: ProviderCall<crate::PopulationReports>) -> ProviderCall<Box<culprit_core::Report>> {
    call.map(|reports| reports.requested)
}

fn project_scan_attempt(
    attempt: ProviderAttempt<Box<culprit_core::Report>>,
) -> culprit_model::error::Result<culprit_core::ObservedScanAttempt> {
    let (original, finalization, summary) = attempt.into_parts()?;
    let acquisition = culprit_core::analysis::provider_acquisition::explain(&summary);
    if summary.native_disposition == ProviderReadDisposition::Unconfirmed {
        return Ok(culprit_core::ObservedScanAttempt::NativeWorkUnconfirmed {
            original_failure: original.and_then(|result| result.err()),
            error: finalization
                .err()
                .unwrap_or_else(|| culprit_model::error_detail::CollectionStop::CancellationUnconfirmed.error()),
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
    /// Run one probe under the caller's scheduler and settle even a cancelled request before presenting it.
    pub async fn observed_probe<'a, F>(
        &'a self,
        request: ProbeRequest<'a>,
        schedule: impl FnOnce(ProbeTask<'a>) -> F,
    ) -> culprit_model::error::Result<ObservedProbeAttempt>
    where
        F: Future<Output = culprit_model::error::Result<ProviderCall<ServerInfo>>>,
    {
        self.observed_probe_for_target(request, None, schedule).await
    }

    /// Check the displayed endpoint inside the scheduled operation, before resolving any credentials.
    pub async fn observed_probe_for_target<'a, F>(
        &'a self,
        request: ProbeRequest<'a>,
        preference_scope: Option<&'a str>,
        schedule: impl FnOnce(ProbeTask<'a>) -> F,
    ) -> culprit_model::error::Result<ObservedProbeAttempt>
    where
        F: Future<Output = culprit_model::error::Result<ProviderCall<ServerInfo>>>,
    {
        let editing_settings = matches!(&request, ProbeRequest::Settings { .. });
        let (observation, task) = self.begin_probe(request, preference_scope)?;
        let result = schedule(task).await;
        self.finish_probe(observation, result, editing_settings)
    }

    /// This and [`Self::finish_probe`] know nothing of the scheduler. Within a function that is generic over it, the compiler
    /// would prove for each scheduler again that everything a probe touches may cross threads.
    fn begin_probe<'a>(
        &'a self,
        request: ProbeRequest<'a>,
        preference_scope: Option<&'a str>,
    ) -> culprit_model::error::Result<(ProviderReadObservation, ProbeTask<'a>)> {
        let observation = self.begin_provider_read(ProviderReadKind::Probe)?;
        let operation = observation.operation()?;
        let task =
            Box::pin(async move { self.connections().probe_for_target(request, preference_scope, operation).await });
        Ok((observation, task))
    }

    fn finish_probe(
        &self,
        observation: ProviderReadObservation,
        result: culprit_model::error::Result<ProviderCall<ServerInfo>>,
        editing_settings: bool,
    ) -> culprit_model::error::Result<ObservedProbeAttempt> {
        // A disappearing connection invalidates the settings editor itself.
        let missing = result
            .as_ref()
            .err()
            .filter(|error| editing_settings && error.code == culprit_model::error::ErrorCode::NotFound)
            .cloned();
        let attempt = observation.finish_call(result);
        if let Some(error) = missing {
            return Err(error);
        }
        project_probe_attempt_in(attempt, self.roster())
    }

    /// The caller can select a captured or already-bound scan while Workspace owns its observation.
    pub async fn scan_attempt<T, F>(
        &self,
        start: impl FnOnce(crate::ProviderOperationObservation) -> F,
    ) -> culprit_model::error::Result<ProjectedRead<T>>
    where
        F: Future<Output = culprit_model::error::Result<ProviderCall<T>>>,
    {
        let observation = self.begin_provider_read(ProviderReadKind::Scan)?;
        let result = start(observation.operation()?).await;
        Ok(ProjectedRead::finish(observation, result))
    }

    /// Record a scan attempt that failed before selecting a current route.
    pub fn failed_scan_attempt(
        &self,
        error: culprit_model::error::Error,
    ) -> culprit_model::error::Result<culprit_core::ObservedScanAttempt> {
        let observation = self.begin_provider_read(ProviderReadKind::Scan)?;
        project_scan_attempt(observation.finish_call(Err(error)))
    }

    /// Scan the displayed connection that the caller has already selected.
    pub async fn observed_scan_for<'a>(
        &self,
        connection: &crate::SelectedConnection<'_>,
        request: impl Into<ScanRequest<'a>>,
        retry: Option<&culprit_protocol::ScanRecoveryRoute>,
    ) -> culprit_model::error::Result<(culprit_core::ObservedScanAttempt, Option<culprit_protocol::ScanRecoveryRoute>)>
    {
        use crate::source_operation::scan_recovery_route;

        let ScanRequest { options, query_log } = request.into();

        let observation = self.begin_provider_read(ProviderReadKind::Scan)?;
        let operation = observation.operation()?;
        let selected = connection.route().and_then(|route| {
            if retry.is_some_and(|expected| *expected != scan_recovery_route(&route)) {
                return Err(culprit_model::error_detail::CollectionStop::SourceChanged.error());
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
        let call = call.map(requested_call);
        Ok((project_scan_attempt(observation.finish_call(call))?, target))
    }

    /// The connection summary and observed probe use the same captured route.
    pub async fn observed_connection_probe(
        &self,
        name: &str,
    ) -> culprit_model::error::Result<(crate::ConnectionInfo, ObservedProbeAttempt)> {
        let connections = self.connections();
        let selected = connections.select(name)?;
        self.observed_connection_probe_for(&selected).await
    }

    pub async fn observed_connection_probe_for(
        &self,
        connection: &crate::SelectedConnection<'_>,
    ) -> culprit_model::error::Result<(crate::ConnectionInfo, ObservedProbeAttempt)> {
        let observation = self.begin_provider_read(ProviderReadKind::Probe)?;
        let (info, call) = connection.probe_with_metadata(observation.operation()?).await?;
        let attempt = project_probe_attempt_in(observation.finish_call(Ok(call)), self.roster())?;
        Ok((info, attempt))
    }
}

#[cfg(test)]
#[tokio::test]
async fn scheduled_probes_keep_cancellation_and_missing_settings_distinct() {
    let home = tempfile::tempdir().unwrap();
    let workspace =
        crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let settings = crate::ConnectionSettings { environment: culprit_model::Environment::Local, security: None };
    let request = || ProbeRequest::Settings { name: "missing", settings: &settings };
    let missing = workspace.observed_probe(request(), std::convert::identity).await.unwrap_err();
    assert_eq!(missing.code, culprit_model::error::ErrorCode::NotFound);

    let saved = workspace.observed_probe(ProbeRequest::Saved("missing"), std::convert::identity).await.unwrap();
    assert!(
        matches!(saved.outcome, ProbeOutcome::Failed { error } if error.code == culprit_model::error::ErrorCode::NotFound)
    );

    let canceled = workspace
        .observed_probe(request(), |_unstarted| async {
            Err(culprit_model::error::Error::new(
                culprit_model::error::ErrorCode::QueryFailed,
                "cancelled before dispatch",
            ))
        })
        .await
        .unwrap();
    assert!(
        matches!(canceled.outcome, ProbeOutcome::Failed { error } if error.code == culprit_model::error::ErrorCode::QueryFailed)
    );
}

#[cfg(all(test, feature = "collector"))]
pub(super) mod tests;
