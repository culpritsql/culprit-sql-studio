//! Synthesis selects authenticated originals through the existing cumulative canonical worker.

use crate::collector::{
    answers, ledger,
    outbox::{
        Files, OutboxDelivery,
        artifacts::VerificationObserver,
        completed_capture::{CaptureWork, CompletedCapture, CompletedCaptureRead},
    },
    seen_waits,
    synthesis::{Kept, Synthesis, SynthesisInput, SynthesisRequest, Synthesized, Synthesizer},
};
use culprit_core::{machines_read_at, telemetry::*};
use culprit_evidence::original_projection::references::RefusedOriginal;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::{Result, limits::OperationHandle};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, ReferenceCoverage, TelemetryStream};
use std::{collections::BTreeSet, sync::Arc};

/// Immutable native evidence. Only the serialized Outbox verifier creates this owner.
pub struct SynthesisCapture {
    completed: CompletedCapture,
}

impl From<CompletedCapture> for SynthesisCapture {
    fn from(completed: CompletedCapture) -> Self {
        Self { completed }
    }
}

impl SynthesisCapture {
    pub fn connection(&self) -> &str {
        &self.completed.connection
    }
    pub fn source(&self) -> &CollectionDescription {
        &self.completed.source
    }
    pub fn original(&self) -> &DiagnosticCaptureRef {
        &self.completed.capture
    }
    /// Why an analysis goes without this capture. It is the one that was asked for, so what it says is wrong.
    pub fn refused(&self, why: culprit_model::Error) -> RefusedOriginal {
        let machines_at = machines_read_at(self.source());
        RefusedOriginal { capture: self.original().clone(), why, is_intact: true, machines_at }
    }
    pub fn records(&self) -> &[ExportedRecord] {
        &self.completed.records
    }
    pub fn row_ordinals(&self) -> &[u32] {
        &self.completed.row_ordinals
    }
    pub fn captured_rows(&self, stream: TelemetryStream) -> Option<u32> {
        self.completed.streams.iter().find(|entry| entry.stream == stream).map(|entry| entry.rows)
    }
    pub fn reference_coverage(&self) -> &ReferenceCoverage {
        &self.completed.references
    }
    pub fn collected_from(&self) -> &str {
        &self.completed.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.completed.collected_until
    }
    /// Canonical EOF verification includes every row. Only rows with a resolved semantic ID can supply
    /// a row-level reference; unresolved rows remain available as capture-wide evidence.
    pub fn row_references(&self) -> impl Iterator<Item = Result<DiagnosticEvidenceRef>> + '_ {
        self.records()
            .iter()
            .enumerate()
            .filter(|(_, row)| row.record_id.is_some())
            .map(|(position, _)| self.reference(position))
    }
    pub fn reference(&self, position: usize) -> Result<DiagnosticEvidenceRef> {
        let row = self.completed.records.get(position).ok_or_else(|| locate_error!(integrity()))?;
        let ordinal = self.completed.row_ordinals.get(position).ok_or_else(|| locate_error!(integrity()))?;
        DiagnosticEvidenceRef::from_export(
            &self.completed.source,
            &self.completed.capture.manifest_sha256,
            row,
            *ordinal,
        )
    }
}

/// Boxed for the same reason as [`crate::collector::outbox::completed_capture::FromCapture`].
type FromInput<T> =
    Box<dyn FnOnce(&mut Files, &mut CompletedCaptureRead, SynthesisInput) -> Result<CaptureWork<T>> + Send>;

impl OutboxDelivery {
    /// Every requested capture shares one row/byte allowance, deadline and serialized verification owner.
    /// The projection receives owned originals only after all selected artifact proofs have completed.
    pub async fn with_synthesis_inputs<T: Send + 'static>(
        &self,
        request: SynthesisRequest,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(SynthesisInput) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let project: FromInput<T> = Box::new(move |_, _, input| project(input).map(CaptureWork::Read));
        self.with_synthesis_worker(request, operation, worker_guard, project).await
    }

    /// The injected analyzer receives no database/provider handles. Publication follows the normal sealed path.
    pub async fn synthesize(
        &self,
        request: SynthesisRequest,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        synthesizer: Arc<dyn Synthesizer>,
    ) -> Result<DiagnosticCaptureRef> {
        self.with_synthesis_worker(request, operation, worker_guard, move |files, read, input| {
            // Only the queue keeps hours and answers, because it sees each original once and in order.
            let done = files.synthesize_input(read, input, BTreeSet::new(), synthesizer.as_ref(), None, None)?;
            Ok(CaptureWork::Committed(done.output))
        })
        .await
    }

    pub(crate) async fn with_synthesis_worker<T: Send + 'static>(
        &self,
        request: SynthesisRequest,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(&mut Files, &mut CompletedCaptureRead, SynthesisInput) -> Result<CaptureWork<T>>
        + Send
        + 'static,
    ) -> Result<T> {
        request.validate()?;
        let read = CompletedCaptureRead::synthesis_reference(request.primary, request.budget, operation)?;
        self.with_capture_operation(read, worker_guard, move |files, read| {
            let primary = files.synthesis_capture(read)?;
            let mut context = Vec::with_capacity(request.context.len());
            for reference in request.context {
                read.select_synthesis_reference(reference)?;
                context.push(files.synthesis_capture(read)?);
            }
            let input = SynthesisInput::new(primary, context, culprit_collector::clock::now().to_rfc3339())?;
            project(files, read, input)
        })
        .await
    }
}

impl Files {
    pub(super) fn synthesis_capture(&mut self, read: &mut CompletedCaptureRead) -> Result<SynthesisCapture> {
        Ok(self.completed_capture(read)?.into())
    }
    /// `unchanged` are the revisions of the primary that need no analysis.
    pub(super) fn synthesize_input(
        &mut self,
        read: &mut CompletedCaptureRead,
        input: SynthesisInput,
        unchanged: BTreeSet<String>,
        synthesizer: &dyn Synthesizer,
        registration: Option<&crate::collector::synthesis::SynthesisRegistration>,
        roster: Option<&culprit_model::Roster>,
    ) -> Result<Synthesized> {
        if registration.is_some_and(|identity| !identity.matches(&synthesizer.analyzer(), synthesizer.rules_version()))
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        // What the queue keeps of an original is saved only with its result, so a second attempt doesn't find its own hours
        // and answers. But another original can have its turn in between, and then this one can say something else.
        let (hours, answers, seen_waits) = self.journal.with_conn(|conn| {
            let (source, rows) = (input.primary().source(), input.primary().records());
            let beside = input.context().iter().map(|read| (read.source(), read.records()));
            Ok((
                ledger::for_analysis(conn, (source, rows), beside)?,
                answers::about(conn, source, rows, unchanged)?,
                seen_waits::during(conn, source, rows)?,
            ))
        })?;
        let input = input.with_earlier_hours(hours).with_earlier_answers(answers).with_seen_waits(seen_waits);
        let analyzer = synthesizer.analyzer();
        let rules_version = synthesizer.rules_version().to_owned();
        let Synthesis { diagnosis, hours, refused, unusable } =
            culprit_model::i18n::scope("en", || synthesizer.synthesize(&input))
                .map_err(|error| in_step(error, |error| locate_error!(error, "synthesis.step.analysis")))?;
        if diagnosis.description.rules_version != rules_version
            || synthesizer.analyzer() != analyzer
            || synthesizer.rules_version() != rules_version
            || registration
                .is_some_and(|identity| !identity.matches(&synthesizer.analyzer(), synthesizer.rules_version()))
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        read.check()?;
        let input = input.without(unusable)?;
        let answers = answers::of(input.primary().records(), &diagnosis.incidents);
        // An analysis without room is normal in a large database, and somebody who runs the collector can't repair anything.
        let refused_captures = input.refused().iter().filter(|refused| !refused.had_no_room());
        let refused_captures = refused_captures.map(Into::into).collect();
        let kept = Kept { hours, answers, recorded_at: input.recorded_at().into() };
        let policy = registration.map(|identity| identity.key()).transpose()?;
        let output = self
            .commit_synthesized_output(&input, diagnosis, &analyzer, policy.as_deref(), roster, &|| read.check())
            .map_err(|error| in_step(error, |error| locate_error!(error, "synthesis.step.result")))?;
        Ok(Synthesized { output, kept, refused, refused_captures })
    }
}

/// Most errors name the rule that was broken. Any other one gets the name of the step that it ended, because its code
/// alone doesn't say where to look.
pub(super) fn in_step(
    error: culprit_model::Error,
    name: impl FnOnce(culprit_model::Error) -> culprit_model::Error,
) -> culprit_model::Error {
    if error.diagnostic().is_some_and(|known| known.locator().is_some()) { error } else { name(error) }
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
