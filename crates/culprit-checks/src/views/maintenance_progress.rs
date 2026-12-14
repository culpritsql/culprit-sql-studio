//! A native maintenance point retains its actor and phase, independent of readback gaps.
use super::focused_request::Status;
use culprit_model::t;
use culprit_protocol::{
    reports::maintenance_progress_report::{MaintenanceProgressEntry, MaintenanceProgressReport},
    request_work::FocusedRequestRead,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.maintenance_progress.title"));

pub fn report<Command, Wait>(
    read: FocusedRequestRead<MaintenanceProgressEntry<Command, Wait>>,
    read_complete: bool,
    native_limits: Vec<String>,
) -> culprit_model::Result<MaintenanceProgressReport<Command, Wait>> {
    let source = read.reported_source(read_complete)?;
    let mut limitations = vec![
        t!("view.maintenance_progress.limit.point"),
        t!("view.maintenance_progress.limit.cause"),
        t!("view.maintenance_progress.limit.objects"),
        t!("view.maintenance_progress.limit.disappearance"),
        t!("view.maintenance_progress.limit.background"),
    ];
    if !read.context.has_qualified_local_owner() {
        limitations.push(t!("view.maintenance_progress.limit.current_scope"));
    }
    if !read_complete {
        limitations.push(t!("view.maintenance_progress.limit.read"));
    }
    if !read.coverage.complete_scope {
        limitations.push(t!("view.maintenance_progress.limit.sampled"));
    }
    limitations.extend(native_limits);
    Ok(MaintenanceProgressReport {
        source: read.coverage.source,
        context: read.context,
        source_state: source.state,
        source_reason: source.report_reason(),
        read_complete,
        native_rows: read.coverage.records,
        observed_rows: read.observations.len() as u32,
        binding: read.outcome.binding,
        membership: read.outcome.membership,
        title: REPORT_TITLE.display(),
        summary: summary(read.outcome.into()),
        limitations,
        entries: read.observations,
    })
}

fn summary(status: Status) -> String {
    match status {
        Status::Missing => t!("view.maintenance_progress.summary.missing"),
        Status::Changed => t!("view.maintenance_progress.summary.changed"),
        Status::Unavailable => t!("view.maintenance_progress.summary.unavailable"),
        Status::NotObserved => t!("view.maintenance_progress.summary.not_observed"),
        Status::Matched => t!("view.maintenance_progress.summary.matched"),
        Status::Unverified => t!("view.maintenance_progress.summary.unverified"),
        Status::Independent => t!("view.maintenance_progress.summary.independent"),
    }
}
