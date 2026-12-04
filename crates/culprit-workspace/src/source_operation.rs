//! Workspace-wide native ownership, shared by scans and the capture controller.
use crate::{connection::Connections, store::Paths};
use culprit_admission::admission::{SourceAdmission, SourcePermit};
use culprit_core::{
    ProviderCall, ProviderOperationObservation, ProviderReadDisposition, Result, Roster,
    telemetry::{CollectionStop, SourceAdmissionRoute, SourceShutdown},
};

pub(crate) struct SourceOperation<'a> {
    // Retire the native permit before releasing the durable owner on cancellation.
    permit: SourcePermit<'a>,
    journal: SourceAdmission,
    observation: ProviderOperationObservation,
    native_started: bool,
}
pub(crate) fn admission_path(paths: &Paths) -> std::path::PathBuf {
    paths.data.join("collection-admission")
}

impl crate::Workspace {
    pub(crate) fn collection_admission_path(&self) -> std::path::PathBuf {
        admission_path(&self.paths)
    }
    pub async fn collection_admission_status(&self) -> Result<culprit_core::telemetry::CollectionAdmissionStatus> {
        SourceAdmission::inspect(self.collection_admission_path()).await
    }
    pub async fn collection_admission_record(&self) -> Result<culprit_core::telemetry::CollectionAdmissionRecord> {
        SourceAdmission::inspect_record(self.collection_admission_path()).await
    }
    pub async fn acknowledge_collection_quiescence(
        &self,
        observation_id: &str,
    ) -> Result<culprit_core::telemetry::CollectionAdmissionStatus> {
        SourceAdmission::acknowledge_and_resume(
            self.collection_admission_path(),
            observation_id,
            self.source_gate.clone(),
            || {
                self.connection_service().clear_cached_providers();
            },
        )
        .await
    }
}

enum ProviderRef {
    Owned(Box<dyn culprit_core::Provider>),
    #[cfg(feature = "collector")]
    Shared(std::sync::Arc<dyn culprit_core::Provider>),
}

#[must_use]
pub(crate) struct ObservedProvider<'a> {
    provider: ProviderRef,
    operation: SourceOperation<'a>,
}
impl ObservedProvider<'_> {
    pub fn provider(&self) -> &dyn culprit_core::Provider {
        match &self.provider {
            ProviderRef::Owned(provider) => provider.as_ref(),
            #[cfg(feature = "collector")]
            ProviderRef::Shared(provider) => provider.as_ref(),
        }
    }
    pub async fn finish<T>(self, result: Result<T>) -> Result<T> {
        let shutdown = self.provider().source_shutdown();
        self.operation.finish(result, shutdown).await
    }
}
impl<'a> Connections<'a> {
    pub(crate) async fn observed_provider_at_route_in(
        &self,
        route: &crate::connection::SavedRoute,
        roster: &Roster,
    ) -> Result<ObservedProvider<'a>> {
        let operation = self.source_operation_on(route, ProviderOperationObservation::unobserved()).await?;
        let observed = operation.opened_provider(self.provider_at_route_in(route, roster).await).await?;
        if let Err(error) = self.require_current_route(route) {
            return observed.finish(Err(error)).await;
        }
        Ok(observed)
    }

    pub(crate) async fn observed_provider_in(&self, name: &str, roster: &Roster) -> Result<ObservedProvider<'a>> {
        let route = self.saved_route(name)?;
        self.observed_provider_at_route_in(&route, roster).await
    }

    #[cfg(feature = "collector")]
    pub(crate) async fn observed_provider_admitted(
        &self,
        name: &str,
        admission: &culprit_collector::fleet::FleetSourceAdmission,
        roster: &Roster,
    ) -> Result<ObservedProvider<'a>> {
        admission.window.check_start()?;
        let route = self.saved_route(name)?.for_collection();
        let association = SourceAdmissionRoute::SavedConnection { name: route.name.clone() };
        let operation = self
            .begin_source_operation(
                association,
                Some(&route),
                Some(admission.window.start_before()),
                ProviderOperationObservation::unobserved(),
            )
            .await?;
        let result = match admission.window.check_start() {
            Ok(()) => self.provider_admitted_on(&route, admission, roster).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(provider) => {
                let observed = ObservedProvider { provider: ProviderRef::Shared(provider), operation };
                if let Err(error) = self.require_current_route(&route) {
                    return observed.finish(Err(error)).await;
                }
                Ok(observed)
            }
            Err(error) => operation.finish(Err(error), SourceShutdown::Quiescent).await,
        }
    }

    pub(crate) async fn source_operation_at(
        &self,
        route: SourceAdmissionRoute,
        admitted_start_before: Option<tokio::time::Instant>,
        observation: ProviderOperationObservation,
    ) -> Result<SourceOperation<'a>> {
        self.begin_source_operation(route, None, admitted_start_before, observation).await
    }

    pub(crate) async fn source_operation_on(
        &self,
        route: &crate::connection::SavedRoute,
        observation: ProviderOperationObservation,
    ) -> Result<SourceOperation<'a>> {
        let association = SourceAdmissionRoute::SavedConnection { name: route.name.clone() };
        self.begin_source_operation(association, Some(route), None, observation).await
    }

    async fn begin_source_operation(
        &self,
        route: SourceAdmissionRoute,
        saved_route: Option<&crate::connection::SavedRoute>,
        admitted_start_before: Option<tokio::time::Instant>,
        observation: ProviderOperationObservation,
    ) -> Result<SourceOperation<'a>> {
        if !route.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        if let Some(saved) = saved_route {
            self.require_current_route(saved)?;
        } else if let Some(name) = route.saved_connection() {
            self.store.get(name)?;
        }
        observation.require_open()?;
        if saved_route.is_none() {
            observation.bind_route(route.clone());
        }
        let journal = SourceAdmission::acquire(admission_path(self.paths)).await?;
        #[cfg(test)]
        BEFORE_SOURCE_GATE.with(|hook| {
            if let Some(notify) = hook.take() {
                notify.notify_one();
            }
        });
        let mut permit = match admitted_start_before {
            Some(deadline) => tokio::time::timeout_at(deadline, self.source_gate.acquire())
                .await
                .map_err(|_| CollectionStop::TimedOut.error())??,
            None => self.source_gate.acquire().await?,
        };
        if admitted_start_before.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return Err(CollectionStop::TimedOut.error());
        }
        observation.require_open()?;
        if let Some(saved) = saved_route {
            self.require_current_route(saved)?;
            observation.bind_route(route.clone());
        }
        let id = match observation.observation_id() {
            Some(id) => id,
            None => culprit_admission::admission::observation_identity()?.observation_id,
        };
        journal.started(id, route.clone()).await?;
        // A start record is internal bookkeeping. A queued journal write can settle after
        // revocation, but it may authorize neither the permit nor a native provider.
        if let Some(saved) = saved_route
            && let Err(error) = self.require_current_route(saved)
        {
            journal.confirmed_quiet().await?;
            return Err(error);
        }
        permit.begin()?;
        observation.admitted();
        Ok(SourceOperation { journal, permit, observation, native_started: false })
    }
}

#[cfg(test)]
thread_local! {
    static BEFORE_SOURCE_GATE: std::cell::Cell<Option<std::sync::Arc<tokio::sync::Notify>>> = const { std::cell::Cell::new(None) };
}
impl<'a> SourceOperation<'a> {
    async fn opened_provider(self, result: Result<Box<dyn culprit_core::Provider>>) -> Result<ObservedProvider<'a>> {
        match result {
            Ok(provider) => Ok(ObservedProvider { provider: ProviderRef::Owned(provider), operation: self }),
            Err(error) => self.finish(Err(error), SourceShutdown::Quiescent).await,
        }
    }
}
impl SourceOperation<'_> {
    pub(crate) fn observation(&self) -> &ProviderOperationObservation {
        &self.observation
    }
    pub(crate) fn native_started(&mut self) {
        self.native_started = true;
        self.observation.native_started();
    }
    pub async fn finish<T>(self, result: Result<T>, shutdown: SourceShutdown) -> Result<T> {
        self.finish_call(result, shutdown).await.into_result()
    }
    pub(crate) async fn finish_call<T>(mut self, result: Result<T>, shutdown: SourceShutdown) -> ProviderCall<T> {
        let uncertain =
            shutdown == SourceShutdown::Unconfirmed || result.as_ref().err().is_some_and(native_shutdown_uncertain);
        let shutdown = if uncertain { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent };
        let (settlement, finalization) = self.settle(shutdown).await;
        let disposition = if settlement == SourceShutdown::Unconfirmed {
            ProviderReadDisposition::Unconfirmed
        } else if self.native_started {
            ProviderReadDisposition::Quiescent
        } else {
            ProviderReadDisposition::NotStarted
        };
        let acquisition = self.observation.source_finished(&result, disposition, finalization.clone());
        ProviderCall::completed(result, finalization, acquisition)
    }
    async fn settle(&mut self, shutdown: SourceShutdown) -> (SourceShutdown, Result<()>) {
        if let Err(error) = self.permit.settle(shutdown) {
            return (SourceShutdown::Unconfirmed, Err(error));
        }
        if shutdown == SourceShutdown::Unconfirmed {
            return (shutdown, Err(CollectionStop::CancellationUnconfirmed.error()));
        }
        (shutdown, self.journal.confirmed_quiet().await)
    }
}

#[cfg(all(test, feature = "collector"))]
mod tests;

/// Untyped outer timeouts retire a provider future without proving its native shutdown. A typed read timeout can
/// retain its native completion proof; the provider's aggregate state is checked separately before clearing debt.
pub(crate) fn native_shutdown_uncertain(error: &culprit_core::Error) -> bool {
    CollectionStop::from_error(error) == CollectionStop::CancellationUnconfirmed
        || (error.code == culprit_core::ErrorCode::Timeout
            && !matches!(error.detail, Some(culprit_core::ErrorDetail::CollectionStopped(CollectionStop::TimedOut))))
}
