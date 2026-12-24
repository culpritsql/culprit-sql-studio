//! Client-observed work for capture and ordinary provider reads. Native cost has its own owner.
use culprit_check_kit::acquisition::ExplainNativeWork;
use culprit_model::{
    Result, error_detail::DeliveryProblem, format, locate_error, reports::provider_acquisition::ReadWorkExplanation, t,
};
use culprit_protocol::{
    CollectionStatus,
    read_metrics::{NativeSummary, NativeWork, ReadWorkSummary},
    source_overhead::{
        CapturedSourceAcquisition, SourceAcquisitionSeal, SourceOverheadCaptureSummary, SourceOverheadEvidence,
        SourceOverheadReport,
    },
};
use serde::Serialize;

mod connections;
mod history;
pub use history::history;
pub mod provider;

#[derive(Clone, Copy)]
enum WorkScope {
    Capture,
    Provider,
}

enum CaptureOrigin {
    Direct,
    SealedLocal,
    ProvisionalLocal,
}

pub fn explain<Native: NativeWork>(
    evidence: &SourceOverheadEvidence<Native::Source, Native>,
) -> Result<SourceOverheadReport<Native::Summary>>
where
    Native::Summary: ExplainNativeWork,
{
    report(evidence.summary()?, CaptureOrigin::Direct)
}

/// A historical original never borrows identity or clocks from a current scan.
pub fn explain_recorded<Summary>(original: &CapturedSourceAcquisition<Summary>) -> Result<SourceOverheadReport<Summary>>
where
    Summary: NativeSummary + ExplainNativeWork + Serialize + Clone,
{
    if !original.is_valid() {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let origin = match original.seal {
        SourceAcquisitionSeal::Sealed => CaptureOrigin::SealedLocal,
        SourceAcquisitionSeal::Provisional => CaptureOrigin::ProvisionalLocal,
    };
    report(original.summary.clone(), origin)
}

fn report<Summary: ExplainNativeWork>(
    evidence: SourceOverheadCaptureSummary<Summary>,
    origin: CaptureOrigin,
) -> Result<SourceOverheadReport<Summary>> {
    let work = explain_work(evidence.read_metrics.as_ref(), WorkScope::Capture)?;
    let mut limitations = vec![
        t!("view.source_overhead.limit.client"),
        t!("view.source_overhead.limit.window"),
        t!("view.source_overhead.limit.preview"),
    ];
    if work.native_interval.is_none() {
        limitations.push(t!("view.source_overhead.limit.native"));
    }
    if evidence.source_queries.is_none() {
        limitations.push(t!("view.source_overhead.limit.total"));
    }
    if evidence.status != CollectionStatus::Complete {
        limitations.push(t!("view.source_overhead.limit.incomplete"));
    }
    limitations.extend(work.limitations);
    if !matches!(origin, CaptureOrigin::Direct) {
        limitations.push(t!("view.source_overhead.limit.local"));
        limitations.push(t!("view.source_overhead.limit.historical"));
    }
    if matches!(origin, CaptureOrigin::ProvisionalLocal) {
        limitations.push(t!("view.source_overhead.limit.provisional"));
    }
    Ok(SourceOverheadReport {
        connection_work: work.connection_work,
        evidence,
        template_order: work.template_order,
        title: t!("view.source_overhead.title"),
        summary: work.summary,
        limitations,
        native_interval: work.native_interval,
    })
}

fn explain_work<Summary: ExplainNativeWork>(
    metrics: Option<&ReadWorkSummary<Summary>>,
    scope: WorkScope,
) -> Result<ReadWorkExplanation> {
    let Some(metrics) = metrics else {
        return Ok(ReadWorkExplanation {
            summary: t!("view.source_overhead.summary.not_recorded"),
            template_order: Vec::new(),
            connection_work: None,
            native_interval: None,
            limitations: Vec::new(),
        });
    };
    let mut limitations = Vec::new();
    if metrics.active_tasks > 0 {
        limitations
            .push(t!("view.source_overhead.limit.active", count = format::digits(metrics.active_tasks.to_string())));
    }
    if metrics.untracked_tasks > 0 {
        limitations.push(t!(
            "view.source_overhead.limit.untracked",
            count = format::digits(metrics.untracked_tasks.to_string())
        ));
    }
    let unconfirmed = metrics.templates.iter().map(|metric| u64::from(metric.unconfirmed_cancellations)).sum::<u64>();
    if unconfirmed > 0 {
        limitations.push(t!("view.source_overhead.limit.unconfirmed", count = format::digits(unconfirmed.to_string())));
    }
    let mut order = (0..metrics.templates.len()).map(|index| index as u32).collect::<Vec<_>>();
    order.sort_by(|left, right| {
        let left = &metrics.templates[*left as usize];
        let right = &metrics.templates[*right as usize];
        right
            .client_elapsed_ms
            .total_cmp(&left.client_elapsed_ms)
            .then_with(|| left.template_id.cmp(&right.template_id))
    });
    let completed = metrics.templates.iter().map(|metric| u64::from(metric.completed_tasks)).sum::<u64>();
    let summary = t!(
        "view.source_overhead.summary.recorded",
        templates = format::digits(metrics.templates.len().to_string()),
        completed = format::digits(completed.to_string())
    );
    Ok(ReadWorkExplanation {
        summary,
        template_order: order,
        connection_work: metrics.connection_work.as_deref().map(|connection| connections::explain(connection, scope)),
        native_interval: metrics
            .native_session_work
            .as_deref()
            .map(ExplainNativeWork::explain_native_interval)
            .transpose()?,
        limitations,
    })
}

#[cfg(test)]
mod tests;
