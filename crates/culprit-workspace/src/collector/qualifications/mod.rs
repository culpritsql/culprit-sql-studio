//! Only a live selected native issuer can install authority; sealed/imported JSON remains evidence alone.

use crate::collector::capture;
pub use crate::collector::outbox::qualification_types::{
    IssuedQualification, NativeQualificationDecision, NativeQualificationEvidence, NativeQualificationOutcome,
    NativeQualificationRequest, NativeQualificationSource, QualificationBindingsRead,
};
use crate::collector::outbox::{
    CompletedCaptureBudget, CompletedQualificationOriginal, Outbox, OutboxDelivery, completed_capture::ReadControl,
    problem, qualification_types::QualificationBinding as Binding,
};
use culprit_admission::SourceGate;
use culprit_core::{RecipeQualificationSummary, telemetry::*};
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::{
    error_detail::{CollectionStop, OutboxProblem},
    valid_digest,
};
use culprit_protocol::CollectionStatus;
use culprit_protocol::RecipeQualificationGap;
use culprit_protocol::RecipeQualificationState;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub(crate) mod journal;
#[cfg(test)]
mod tests;

impl Outbox {
    /// One existing capture owner performs the actual run, seals it, then invokes only its trusted live issuer.
    /// No install-from-file/receipt API exists. Refused measurements remain available as ordinary evidence.
    pub async fn qualify_native(
        &mut self,
        gate: &SourceGate,
        source: &dyn NativeQualificationSource,
        input: NativeQualificationRequest<'_>,
    ) -> Result<NativeQualificationOutcome> {
        validate_input(&input)?;
        if input.cancellation.is_cancelled() {
            return Err(locate_error!(CollectionStop::Cancelled.error()));
        }
        let mut lease = match source.saved_route() {
            Some(route) => self.reserve_saved(input.connection, &input.request, route).await?,
            None => self.reserve(input.connection, &input.request).await?,
        };
        let identity = lease.identity().clone();
        let directory = lease.directory().to_owned();
        let factory = source.source_factory(&identity);
        let result = capture::collect(
            gate,
            factory.as_ref(),
            input.request.clone(),
            &directory,
            identity.clone(),
            input.cancellation,
            Some(&mut lease),
        )
        .await;
        let finished = lease.finish().await;
        finished?;
        let manifest = result?;
        let mut summary = summary(input.recipe, &manifest)?;
        if manifest.status != CollectionStatus::Complete {
            summary.gaps.push(RecipeQualificationGap::SourceNotComplete);
            return Ok(NativeQualificationOutcome { summary, issued: None });
        }
        let attempt = self.attempt_receipt(&identity, None).await?;
        let description = manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
        let collection = description.observation.collection();
        let captured = self
            .delivery()
            .completed_qualification_for_connection(
                input.connection,
                &attempt,
                collection,
                CompletedCaptureBudget::default(),
                input.cancellation,
            )
            .await?;
        let receipt = match source.assess(NativeQualificationEvidence { manifest: &manifest, captured: &captured })? {
            NativeQualificationDecision::Refuse(gaps) => {
                summary.gaps = gaps;
                return Ok(NativeQualificationOutcome { summary, issued: None });
            }
            NativeQualificationDecision::Approve(receipt) => receipt,
        };
        validate_receipt(&receipt, input.recipe, &manifest, &captured)?;
        let binding = Binding {
            connection: input.connection.into(),
            route_revision: input.route_revision.into(),
            receipt: *receipt,
            active: true,
            collection,
            revision: 1,
        };
        let cancellation = input.cancellation.clone();
        let issued = self
            .files
            .run(|| {
                move |files| {
                    if cancellation.is_cancelled() {
                        return Err(locate_error!(CollectionStop::Cancelled.error()));
                    }
                    files.install_qualification(binding, captured)
                }
            })
            .await?;
        summary.state = RecipeQualificationState::Installed;
        summary.approval_id = Some(issued.id()?);
        Ok(NativeQualificationOutcome { summary, issued: Some(issued) })
    }

    pub async fn revoke_qualification(&mut self, connection: &str, recipe_id: &str) -> Result<bool> {
        self.delivery().revoke_qualification(connection, recipe_id).await
    }
}

impl OutboxDelivery {
    pub async fn revoke_qualification(&self, connection: &str, recipe_id: &str) -> Result<bool> {
        let connection = connection.to_owned();
        let recipe_id = recipe_id.to_owned();
        self.acquire_files().await.run_owned((), move |files| files.revoke_qualification(&connection, &recipe_id)).await
    }
    /// Missing/corrupt originals refuse restoration; a raw archived receipt cannot replace the issuance row.
    pub async fn issued_qualifications(
        &self,
        budget: CompletedCaptureBudget,
        cancellation: &CancellationToken,
    ) -> Result<QualificationBindingsRead> {
        budget.validate()?;
        let control = ReadControl::Collection {
            cancellation: cancellation.clone(),
            deadline: Instant::now()
                .checked_add(budget.timeout)
                .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?,
        };
        control.check()?;
        let access = tokio::select! {
            biased;
            error = control.stopped() => return Err(error),
            access = self.acquire_files() => access,
        };
        access
            .run_owned((), move |files| {
                control.check()?;
                let result = files.issued_qualifications(&control, budget)?;
                control.check()?;
                Ok(result)
            })
            .await
    }
}

fn validate_input(input: &NativeQualificationRequest<'_>) -> Result<()> {
    input.request.validate()?;
    if input.connection.is_empty()
        || input.connection.len() > 512
        || !valid_digest(input.route_revision)
        || !input.recipe.is_valid()
        || !input.recipe.selector.matches(&input.request)
        || !input.recipe.subjects.iter().any(|subject| subject.accepts(&input.request.subject))
        || input.request.budget.intersection(&input.recipe.budget) != input.request.budget
    {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}
fn validate_receipt(
    receipt: &RecipeCostReceipt,
    recipe: &RecipeDescriptor,
    manifest: &CollectionManifest,
    captured: &CompletedQualificationOriginal,
) -> Result<()> {
    if !receipt.matches_recipe(recipe)
        || receipt.evidence.capture_ref() != *captured.capture()
        || manifest.read_metrics.as_ref() != Some(&receipt.read_metrics)
        || manifest.request.budget != receipt.tested_budget
    {
        return Err(locate_error!(integrity()));
    }
    let index = captured
        .row_ordinals()
        .iter()
        .position(|ordinal| *ordinal == receipt.evidence.row_ordinal)
        .ok_or_else(|| locate_error!(integrity()))?;
    if captured.reference(index)? != receipt.evidence {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}
fn summary(recipe: &RecipeDescriptor, manifest: &CollectionManifest) -> Result<RecipeQualificationSummary> {
    Ok(RecipeQualificationSummary {
        recipe_id: recipe.id.clone(),
        recipe_version: recipe.version,
        state: RecipeQualificationState::Refused,
        approval_id: None,
        capture: Some(manifest.capture.clone()),
        source_queries: Some(manifest.source_queries),
        read_work: manifest
            .read_metrics
            .as_ref()
            .map(|metrics| metrics.summary(manifest.description.as_ref()))
            .transpose()?,
        gaps: vec![],
    })
}
fn integrity() -> culprit_model::Error {
    problem(OutboxProblem::Integrity)
}
