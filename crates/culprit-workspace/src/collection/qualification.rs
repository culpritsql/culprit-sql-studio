//! Selected trusted native execution, exact local issuance and per-connection restoration share existing owners.

use super::*;
use crate::{ProviderRegistration, RecipeQualificationIssuer};
use culprit_core::{RecipeQualificationSummary, telemetry::*};
use culprit_model::{CaptureIdentity, error::Result, error_detail::CollectionStop};
use culprit_native_collector::collector::outbox::{
    CompletedCaptureBudget, NativeQualificationDecision, NativeQualificationEvidence, NativeQualificationRequest,
    NativeQualificationSource, OutboxDelivery,
};
use culprit_protocol::collector_fleet::DiagnosticAttemptReceipt;
use std::time::Instant;

impl Workspace {
    /// An explicit experiment invokes only the selected built-in/plugin native source and its trusted policy.
    /// Selection files are requests, never authority. Parent receipts are authenticated by the existing lease.
    pub async fn qualify_recipe(
        &self,
        connection: &SelectedConnection<'_>,
        recipe_id: &str,
        mut request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
    ) -> Result<RecipeQualificationSummary> {
        request.validate()?;
        let connections = self.connections();
        let route = connection.route()?;
        let route_revision = crate::connection::native_revision_for(&route.stored)?;
        let engine = self.roster().require(&route.stored.engine)?;
        let registration = connections.registration_in(engine)?;
        let recipe = registration
            .telemetry_recipes()
            .iter()
            .find(|recipe| recipe.id == recipe_id)
            .cloned()
            .ok_or_else(invalid)?;
        let issuer = registration.native_issuer().ok_or_else(invalid)?;
        request.budget = request.budget.intersection(&recipe.budget);
        let admission = connections.acquire_saved_source(&route, false).await?;
        // The existing AuthenticatedSource records the actual allocated identity when native work starts.
        // Outbox supplies that identity; no request/capture is manufactured by an imported approval.
        let selected = LiveIssuer { workspace: self, admission: &admission.journal, registration, issuer, route };
        let result = outbox
            .qualify_native(
                &admission.gate,
                &selected,
                NativeQualificationRequest {
                    connection: &selected.route.name,
                    route_revision: &route_revision,
                    recipe: &recipe,
                    request,
                    cancellation,
                },
            )
            .await;
        self.settle_collection(&admission).await?;
        let outcome = result?;
        if let Some(binding) = outcome.issued {
            self.qualification_bindings.install(binding)?;
        }
        Ok(outcome.summary)
    }

    /// Authenticate original artifacts within one cumulative local byte/row/deadline allowance. The durable
    /// issued association is necessary; recovered JSON or a matching scope alone cannot populate the cache.
    pub async fn restore_qualifications(
        &self,
        delivery: &OutboxDelivery,
        budget: CompletedCaptureBudget,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let result = self.read_qualification_bindings(delivery, budget, cancellation).await;
        match result {
            Ok(bindings) => self.qualification_bindings.replace(bindings),
            Err(error) => {
                self.qualification_bindings.replace(vec![])?;
                Err(error)
            }
        }
    }

    async fn read_qualification_bindings(
        &self,
        delivery: &OutboxDelivery,
        mut budget: CompletedCaptureBudget,
        cancellation: &CancellationToken,
    ) -> Result<Vec<culprit_native_collector::collector::outbox::IssuedQualification>> {
        budget.validate()?;
        let deadline = Instant::now() + budget.timeout;
        let issued = delivery.issued_qualifications(budget, cancellation).await?;
        budget.max_bytes = budget.max_bytes.checked_sub(issued.bytes_read).ok_or_else(invalid)?;
        let mut accepted = Vec::new();
        for binding in issued.bindings {
            if !binding.is_active() {
                continue;
            }
            if cancellation.is_cancelled() {
                return Err(CollectionStop::Cancelled.error());
            }
            let Ok(stored) = self.store.get(binding.connection()) else {
                continue;
            };
            #[cfg(test)]
            crate::connection::route_change_test::after_snapshot();
            let connections = self.connections();
            let provider = || -> Result<_> {
                let saved = crate::connection::native_revision_for(&stored)?;
                let current = connections.native_route_revision(binding.connection())?;
                let approved = saved == binding.route_revision() && current == saved;
                Ok((approved, connections.registration_in(self.roster().require(&stored.engine)?)?))
            };
            // A connection that can't be used gets no approval. The other ones keep theirs.
            let Ok((true, registration)) = provider() else {
                continue;
            };
            if registration.qualification_component() != Some(&binding.receipt().component)
                || registration.native_issuer().is_none()
            {
                continue;
            }
            budget.timeout = deadline.saturating_duration_since(Instant::now());
            if budget.timeout.is_zero() {
                return Err(CollectionStop::TimedOut.error());
            }
            budget.validate()?;
            let source_id = &binding.receipt().evidence.capture;
            let attempt = DiagnosticAttemptReceipt {
                capture: source_id.clone(),
                manifest_sha256: Some(binding.receipt().evidence.manifest_sha256.clone()),
            };
            let collection = binding.collection();
            let captured = delivery
                .completed_qualification_for_connection(
                    binding.connection(),
                    &attempt,
                    collection,
                    budget,
                    cancellation,
                )
                .await?;
            budget.max_bytes = budget.max_bytes.checked_sub(captured.bytes_read()).ok_or_else(invalid)?;
            budget.max_rows = budget.max_rows.checked_sub(captured.records().len() as u32).ok_or_else(invalid)?;
            let index = captured
                .row_ordinals()
                .iter()
                .position(|ordinal| *ordinal == binding.receipt().evidence.row_ordinal)
                .ok_or_else(invalid)?;
            if captured.reference(index)? != binding.receipt().evidence
                || !registration.verify_candidate(binding.receipt(), captured.source(), &captured.records()[index])?
            {
                return Err(invalid());
            }
            accepted.push(binding);
        }
        Ok(accepted)
    }

    pub async fn recipe_qualification_status(
        &self,
        name: &str,
        delivery: &OutboxDelivery,
        cancellation: &CancellationToken,
    ) -> Result<Vec<RecipeQualificationSummary>> {
        // Removed/renamed connections still expose their original issuance so the operator can release its pin.
        let route = self.connections().native_route_revision(name).ok();
        delivery
            .issued_qualifications(CompletedCaptureBudget::default(), cancellation)
            .await?
            .bindings
            .iter()
            .filter(|binding| binding.connection() == name)
            .map(|binding| {
                let mut summary = binding.summary()?;
                if binding.is_active() && Some(binding.route_revision()) != route.as_deref() {
                    summary.state = culprit_protocol::RecipeQualificationState::Refused;
                    summary.gaps.push(culprit_protocol::RecipeQualificationGap::ConnectionChanged);
                }
                Ok(summary)
            })
            .collect()
    }

    pub async fn revoke_recipe_qualification(
        &self,
        name: &str,
        recipe_id: &str,
        delivery: &OutboxDelivery,
    ) -> Result<bool> {
        // Withhold locally before the durable transition; a failed commit returns an error and never claims revoke.
        self.qualification_bindings.remove(name, recipe_id)?;
        delivery.revoke_qualification(name, recipe_id).await
    }
}

/// The capture owner supplies the exact allocation; the original authenticated source owns native execution.
struct LiveIssuer<'a> {
    workspace: &'a Workspace,
    admission: &'a SourceAdmission,
    registration: ProviderRegistration,
    issuer: RecipeQualificationIssuer,
    route: crate::connection::SavedRoute,
}
impl NativeQualificationSource for LiveIssuer<'_> {
    fn source_factory<'a>(
        &'a self,
        capture: &'a CaptureIdentity,
        logs: Arc<dyn LogPositions>,
    ) -> Box<dyn SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> + 'a> {
        Box::new(AuthenticatedSource {
            workspace: self.workspace,
            admission: self.admission,
            observation_id: &capture.observation_id,
            selection: SourceSelection::Qualification { registration: &self.registration },
            route: &self.route,
            sessions: Default::default(),
            logs: Some(logs),
        })
    }
    fn capture_route(&self) -> culprit_native_collector::collector::outbox::CaptureRoute<'_> {
        culprit_native_collector::collector::outbox::CaptureRoute {
            id: &self.route.stored.id,
            generation: &self.route.stored.generation,
        }
    }
    fn assess(&self, evidence: NativeQualificationEvidence<'_>) -> Result<NativeQualificationDecision> {
        self.workspace.connections().require_current_route(&self.route)?;
        let decision =
            (self.issuer)(NativeQualificationEvidence { manifest: evidence.manifest, captured: evidence.captured })?;
        if let NativeQualificationDecision::Approve(receipt) = &decision {
            let index = evidence
                .captured
                .row_ordinals()
                .iter()
                .position(|ordinal| *ordinal == receipt.evidence.row_ordinal)
                .ok_or_else(invalid)?;
            if !self.registration.verify_candidate(
                receipt,
                evidence.captured.source(),
                &evidence.captured.records()[index],
            )? {
                return Err(invalid());
            }
        }
        Ok(decision)
    }
}
fn invalid() -> culprit_model::error::Error {
    culprit_model::error::Error::invalid(culprit_model::t!("engine.registry.invalid_qualification"))
}
#[cfg(test)]
mod tests;
