//! Client-observed work for capture and ordinary provider reads. Native cost has its own owner.
use culprit_model::reports::{
    provider_acquisition::ReadWorkExplanation, source_overhead::SourceNativeIntervalExplanation,
};
use culprit_model::{format, t};
use culprit_protocol::{CollectionStatus, ReadConnectionWork, ReadQueryMetrics};

mod connections;
pub mod provider;

#[derive(Clone, Copy)]
enum WorkScope {
    Capture,
    Provider,
}

/// Borrow only the client inputs. A native interval arrives already interpreted by its engine.
pub struct Work<'a> {
    pub connection: Option<&'a ReadConnectionWork>,
    pub active_tasks: u32,
    pub untracked_tasks: u32,
    pub templates: &'a [ReadQueryMetrics],
    pub native_interval: Option<SourceNativeIntervalExplanation>,
}

#[derive(Clone, Copy)]
pub enum CaptureOrigin {
    Direct,
    SealedLocal,
    ProvisionalLocal,
}

pub fn capture(
    metrics: Option<Work<'_>>,
    status: &CollectionStatus,
    source_queries: Option<u32>,
    origin: CaptureOrigin,
) -> ReadWorkExplanation {
    let mut work = explain_work(metrics, WorkScope::Capture);
    let mut limitations = vec![
        t!("view.source_overhead.limit.client"),
        t!("view.source_overhead.limit.window"),
        t!("view.source_overhead.limit.preview"),
    ];
    if work.native_interval.is_none() {
        limitations.push(t!("view.source_overhead.limit.native"));
    }
    if source_queries.is_none() {
        limitations.push(t!("view.source_overhead.limit.total"));
    }
    if *status != CollectionStatus::Complete {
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
    work.limitations = limitations;
    work
}

fn explain_work(metrics: Option<Work<'_>>, scope: WorkScope) -> ReadWorkExplanation {
    let Some(metrics) = metrics else {
        return ReadWorkExplanation {
            summary: t!("view.source_overhead.summary.not_recorded"),
            template_order: Vec::new(),
            connection_work: None,
            native_interval: None,
            limitations: Vec::new(),
        };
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
    ReadWorkExplanation {
        summary,
        template_order: order,
        connection_work: metrics.connection.map(|connection| connections::explain(connection, scope)),
        native_interval: metrics.native_interval,
        limitations,
    }
}
