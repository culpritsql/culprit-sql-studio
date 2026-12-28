//! An explicit local capture attachment reuses the ordinary scan owner and performs no additional native read.
use super::{
    CapturedScanEvidence,
    captured::{admit_history, completed_own_snapshot},
};
use crate::{PopulationReports, Workspace};
use culprit_core::{LocalCaptureAnalysisKind, LocalCaptureReadPlan, Report, telemetry::SnapshotDataset};
use culprit_model::{error::Result, error_detail::CollectionStop, snapshot_options::SnapshotOptions};
use culprit_native_collector::collector::outbox::{
    CaptureRoute, CompletedCaptureBudget, CompletedResourceSamples, CompletedSnapshot, OutboxDelivery,
};
use culprit_protocol::collector_fleet::DiagnosticAttemptReceipt;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// The requested analysis and, for analyses accepting several original populations, the selected dataset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletedCaptureAnalysis {
    analysis: LocalCaptureAnalysisKind,
    dataset: Option<SnapshotDataset>,
}
impl CompletedCaptureAnalysis {
    pub fn new(analysis: LocalCaptureAnalysisKind) -> Self {
        Self { analysis, dataset: None }
    }
    pub fn from_dataset(analysis: LocalCaptureAnalysisKind, dataset: SnapshotDataset) -> Self {
        Self { analysis, dataset: Some(dataset) }
    }
    fn plan(self) -> Result<Attachment> {
        let dataset = match (self.analysis.read_plan(), self.dataset) {
            (LocalCaptureReadPlan::Snapshot([only]), None) => Some(*only),
            (LocalCaptureReadPlan::Snapshot(allowed), Some(dataset)) if allowed.contains(&dataset) => Some(dataset),
            (LocalCaptureReadPlan::Snapshot(_), _) | (_, Some(_)) => return Err(unsupported()),
            (_, None) => None,
        };
        match self.analysis {
            LocalCaptureAnalysisKind::Engine(kind) if kind.history().is_some() => {
                Ok(Attachment::ResourceSamples(Box::new(move |capture, owner| {
                    let bytes = capture.bytes_read();
                    let read = Box::new(capture.into_history_read()?);
                    Ok(CompletedOriginal {
                        rows: read.observations.len(),
                        bytes,
                        evidence: admit_history(kind, read, owner)?,
                    })
                })))
            }
            LocalCaptureAnalysisKind::Engine(kind) => {
                let dataset = dataset.ok_or_else(unsupported)?;
                if !kind.keeps_snapshot(dataset) {
                    return Err(unsupported());
                }
                let is_settings = kind.keep_settings().is_some() && kind.keep(dataset).is_none();
                let decode = Box::new(move |capture, owner| completed_own_snapshot(kind, is_settings, capture, owner));
                Ok(Attachment::Snapshot { dataset, decode })
            }
            _ => Err(unsupported()),
        }
    }
}

type DecodeHistory =
    Box<dyn FnOnce(CompletedResourceSamples, culprit_model::Engine) -> Result<CompletedOriginal> + Send>;
type Decode = Box<dyn FnOnce(CompletedSnapshot, culprit_model::Engine) -> Result<CapturedScanEvidence> + Send>;

enum Attachment {
    Snapshot { dataset: SnapshotDataset, decode: Decode },
    ResourceSamples(DecodeHistory),
}
fn unsupported() -> culprit_model::error::Error {
    culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error()
}

/// One exact local artifact read, independent of native scan budgets and source cost approval.
/// Cancellation governs this local read. Once scanning starts, the existing native scan owner and its
/// cancellation/shutdown contract remain unchanged; this input creates no second controller.
pub struct CompletedCaptureScanInput<'a> {
    pub delivery: &'a OutboxDelivery,
    pub analysis: CompletedCaptureAnalysis,
    pub attempt: &'a DiagnosticAttemptReceipt,
    pub budget: CompletedCaptureBudget,
    pub cancellation: &'a CancellationToken,
}
impl CompletedCaptureScanInput<'_> {
    async fn read(
        self,
        route: CaptureRoute<'_>,
        budget: CompletedCaptureBudget,
        deadline: Instant,
        owner: culprit_model::Engine,
    ) -> Result<CompletedOriginal> {
        let original = match self.analysis.plan()? {
            Attachment::ResourceSamples(decode) => {
                let capture = self
                    .delivery
                    .completed_resource_samples_for_route_until(
                        route,
                        self.attempt,
                        budget,
                        self.cancellation,
                        deadline,
                    )
                    .await?;
                decode(capture, owner)?
            }
            Attachment::Snapshot { dataset, decode } => {
                let capture = self
                    .delivery
                    .completed_snapshot_for_route_until(
                        route,
                        self.attempt,
                        dataset,
                        budget,
                        self.cancellation,
                        deadline,
                    )
                    .await?;
                culprit_model::engine_access::EngineAccess::admitted(owner)
                    .require_owner(capture.source().target.engine())?;
                CompletedOriginal {
                    rows: capture.records().len(),
                    bytes: capture.bytes_read(),
                    evidence: decode(capture, owner)?,
                }
            }
        };
        if self.cancellation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        Ok(original)
    }
}

struct CompletedOriginal {
    evidence: super::CapturedScanEvidence,
    rows: usize,
    bytes: u64,
}

/// One action's local verification allowance. Native acquisition keeps its existing independent owner.
struct OriginalReadAllowance {
    rows: u32,
    bytes: u64,
    deadline: Instant,
}
impl OriginalReadAllowance {
    fn new(budget: CompletedCaptureBudget, started: Instant) -> Result<Self> {
        let budget = budget.validate()?;
        let deadline = started.checked_add(budget.timeout).ok_or_else(|| CollectionStop::TimedOut.error())?;
        let allowance = Self { rows: budget.max_rows, bytes: budget.max_bytes, deadline };
        allowance.check()?;
        Ok(allowance)
    }
    fn for_input(&self, input: &CompletedCaptureScanInput<'_>) -> Result<(CompletedCaptureBudget, Instant)> {
        let input = input.budget.validate()?;
        let now = Instant::now();
        let cutoff = now.checked_add(input.timeout).ok_or_else(|| CollectionStop::TimedOut.error())?.min(self.deadline);
        let timeout = cutoff.saturating_duration_since(now);
        if timeout.is_zero() {
            return Err(CollectionStop::TimedOut.error());
        }
        let budget = CompletedCaptureBudget {
            max_rows: self.rows.min(input.max_rows),
            max_bytes: self.bytes.min(input.max_bytes),
            timeout,
        }
        .validate()?;
        Ok((budget, cutoff))
    }
    fn charge(&mut self, original: &CompletedOriginal) -> Result<()> {
        self.rows =
            self.rows.checked_sub(u32::try_from(original.rows).map_err(|_| capacity())?).ok_or_else(capacity)?;
        self.bytes = self.bytes.checked_sub(original.bytes).ok_or_else(capacity)?;
        self.check()
    }
    fn check(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(CollectionStop::TimedOut.error());
        }
        Ok(())
    }
}
fn capacity() -> culprit_model::error::Error {
    culprit_model::error_detail::DeliveryProblem::Capacity.error()
}

fn validate_selection(inputs: &[CompletedCaptureScanInput<'_>]) -> Result<()> {
    // Inspect every claimed original before the cap. A late conflicting copy must never leave a plausible prefix.
    let mut claimed = std::collections::BTreeMap::new();
    for input in inputs {
        // Serialize the existing complete identity type, rather than inventing a partial native/name key.
        let identity = serde_json::to_string(&input.attempt.capture)
            .map_err(|_| culprit_model::error_detail::DeliveryProblem::InvalidContract.error())?;
        if let Some(attempt) = claimed.insert(identity, input.attempt)
            && attempt != input.attempt
        {
            return Err(culprit_model::error_detail::DeliveryProblem::Conflict.error());
        }
    }
    if inputs.is_empty() || inputs.len() > culprit_protocol::capture_history::MAX_RECORDED_OPERATIONAL_READS {
        return Err(capacity());
    }
    for input in inputs {
        if !input.attempt.is_valid() || input.attempt.manifest_sha256.is_none() {
            return Err(culprit_model::error_detail::DeliveryProblem::InvalidContract.error());
        }
        input.budget.validate()?;
        input.analysis.plan()?;
    }
    check_cancellation(inputs)
}
fn check_cancellation(inputs: &[CompletedCaptureScanInput<'_>]) -> Result<()> {
    if inputs.iter().any(|input| input.cancellation.is_cancelled()) {
        return Err(CollectionStop::Cancelled.error());
    }
    Ok(())
}

impl Workspace {
    /// Authenticate an exact completed local capture before opening the ordinary scan source. Original native scope
    /// remains independent of workload execution groups; only the requested report receives its rows.
    /// This action neither dispatches a source recipe nor grants native cost qualification.
    pub async fn scan_with_completed_capture(
        &self,
        name: &str,
        options: &SnapshotOptions,
        input: CompletedCaptureScanInput<'_>,
        observation: crate::ProviderOperationObservation,
    ) -> Result<crate::ProviderCall<Box<Report>>> {
        self.scan_populations_with_completed_capture(name, options, input, observation)
            .await
            .map(crate::provider_reads::requested_call)
    }

    /// Singular attachment uses the same shared local-read allowance and native scan owner as plural attachment.
    pub async fn scan_populations_with_completed_capture(
        &self,
        name: &str,
        options: &SnapshotOptions,
        input: CompletedCaptureScanInput<'_>,
        observation: crate::ProviderOperationObservation,
    ) -> Result<crate::ProviderCall<PopulationReports>> {
        let budget = input.budget;
        self.scan_populations_with_completed_captures(name, options, vec![input], budget, observation).await
    }

    /// Attach explicitly selected originals; no latest lookup, automatic pairing or current-source rebinding.
    pub async fn scan_with_completed_captures(
        &self,
        name: &str,
        options: &SnapshotOptions,
        inputs: Vec<CompletedCaptureScanInput<'_>>,
        budget: CompletedCaptureBudget,
        observation: crate::ProviderOperationObservation,
    ) -> Result<crate::ProviderCall<Box<Report>>> {
        self.scan_populations_with_completed_captures(name, options, inputs, budget, observation)
            .await
            .map(crate::provider_reads::requested_call)
    }

    pub async fn scan_selected_with_completed_captures(
        &self,
        connection: &crate::SelectedConnection<'_>,
        options: &SnapshotOptions,
        inputs: Vec<CompletedCaptureScanInput<'_>>,
        budget: CompletedCaptureBudget,
        observation: crate::ProviderOperationObservation,
    ) -> Result<crate::ProviderCall<Box<Report>>> {
        self.scan_selected_populations_with_completed_captures(connection, options, inputs, budget, observation)
            .await
            .map(crate::provider_reads::requested_call)
    }

    /// Authenticate every selected original under one absolute local deadline and total row/byte allowance before
    /// any provider acquisition. An error or cancellation returns without a native login. One ordinary scan owner
    /// settles once, then attaches all authenticated originals before analysis/persistence. Repetitions retain the
    /// shared immutable append policy; neither a second controller nor a new per-original native budget is created.
    pub async fn scan_populations_with_completed_captures(
        &self,
        name: &str,
        options: &SnapshotOptions,
        inputs: Vec<CompletedCaptureScanInput<'_>>,
        budget: CompletedCaptureBudget,
        observation: crate::ProviderOperationObservation,
    ) -> Result<crate::ProviderCall<PopulationReports>> {
        let allowance = self.preflight_completed_captures(&inputs, budget, &observation)?;
        let connections = self.connections();
        let connection = Box::new(connections.select(name)?);
        self.admit_and_scan_completed_captures(&connection, options, inputs, allowance, observation).await
    }

    pub async fn scan_selected_populations_with_completed_captures(
        &self,
        connection: &crate::SelectedConnection<'_>,
        options: &SnapshotOptions,
        inputs: Vec<CompletedCaptureScanInput<'_>>,
        budget: CompletedCaptureBudget,
        observation: crate::ProviderOperationObservation,
    ) -> Result<crate::ProviderCall<PopulationReports>> {
        let allowance = self.preflight_completed_captures(&inputs, budget, &observation)?;
        self.admit_and_scan_completed_captures(connection, options, inputs, allowance, observation).await
    }

    fn preflight_completed_captures(
        &self,
        inputs: &[CompletedCaptureScanInput<'_>],
        budget: CompletedCaptureBudget,
        observation: &crate::ProviderOperationObservation,
    ) -> Result<OriginalReadAllowance> {
        observation.require_kind(culprit_protocol::provider_observation::ProviderReadKind::Scan)?;
        let started = Instant::now();
        validate_selection(inputs)?;
        OriginalReadAllowance::new(budget, started)
    }

    async fn admit_and_scan_completed_captures(
        &self,
        connection: &crate::SelectedConnection<'_>,
        options: &SnapshotOptions,
        inputs: Vec<CompletedCaptureScanInput<'_>>,
        mut allowance: OriginalReadAllowance,
        observation: crate::ProviderOperationObservation,
    ) -> Result<crate::ProviderCall<PopulationReports>> {
        let connections = self.connections();
        let route = Box::new(connection.route()?);
        let owner = self.roster().require(&route.stored.engine)?;
        let mut originals = Vec::with_capacity(inputs.len());
        // Keep cancellation references until every original has authenticated and the final admission check passes.
        let cancellations = inputs.iter().map(|input| input.cancellation).collect::<Vec<_>>();
        for input in inputs {
            if cancellations.iter().any(|cancellation| cancellation.is_cancelled()) {
                return Err(CollectionStop::Cancelled.error());
            }
            let (budget, cutoff) = allowance.for_input(&input)?;
            connections.require_current_route(&route)?;
            let original = input.read(route.capture_route(), budget, cutoff, owner).await?;
            connections.require_current_route(&route)?;
            allowance.charge(&original)?;
            originals.push(original.evidence);
        }
        allowance.check()?;
        if cancellations.iter().any(|cancellation| cancellation.is_cancelled()) {
            return Err(CollectionStop::Cancelled.error());
        }
        Box::pin(self.scan_observation_on(
            &route,
            options,
            None,
            Some(CapturedScanEvidence::batch(originals)),
            observation,
        ))
        .await
    }
}

#[cfg(test)]
mod tests;
