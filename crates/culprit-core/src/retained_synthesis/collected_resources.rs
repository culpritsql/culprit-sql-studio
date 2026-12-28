//! Authenticated resource observations need neither a live provider nor invented query ownership.

use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
mod incident_history;
pub use incident_history::{incident_history, incident_history_in};
mod source_overhead;
pub use source_overhead::{source_overhead, source_overhead_in};
mod state;
use super::activity;
use state::CapturedState;
pub(crate) use state::KeyedRow;
mod blocking;
pub use blocking::blocking_in;
pub(in crate::retained_synthesis) mod cached_plans;
pub use cached_plans::cached_plans_in;
#[cfg(any(test, feature = "test-support"))]
pub use cached_plans::explain_cached_plan_original_in;
pub mod cleanup;
pub use cleanup::{cleanup, cleanup_in};
mod engine_report;
pub use engine_report::{ReportCompanions, engine_report_in, engine_report_with_in};
mod focused_requests;
pub use focused_requests::{
    current_request_work, current_request_work_in, maintenance_progress, maintenance_progress_in,
};
mod maintenance_blocking;
pub use maintenance_blocking::maintenance_blocking_in;
pub mod jobs;
pub use jobs::jobs_in;
mod replication;
pub use replication::explain_read as explain_replication_read;
pub use replication::{replication, replication_in};
mod counters;
pub use counters::{connection_outcomes, connection_outcomes_in, statement_work_in};
mod maintenance;
pub use maintenance::maintenance;
mod wait_counters;
pub use wait_counters::{wait_counters, wait_counters_in};

/// Catalog details from the same verified original used for historical analysis.
pub fn catalog_section_in(capture: &EvidenceCapture, roster: &Roster) -> Result<culprit_model::GenericSection> {
    let source = capture.source();
    let owner = roster.require(&source.target.engine())?;
    let dataset = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?.dataset;
    if !capture.families().iter().any(|family| family.stream() == dataset.stream()) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let original = capture.verified_original()?;
    super::collected_evidence::catalogs::catalog_section_in(
        source,
        original.records().iter().map(|record| record.row()),
        original.is_read_complete(),
        roster,
        owner,
    )?
    .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())
}

mod failures;
pub use failures::{native_failures, native_failures_from_original, native_failures_in};

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

fn admit_selected(capture: &EvidenceCapture, roster: &culprit_model::Roster) -> Result<()> {
    admit_captures_in(std::iter::once(capture), roster)
}

use culprit_evidence::original_projection::admit_captures_in;

/// Project the selected operational original with the same declared meaning used by retained analysis.
#[cfg(any(test, feature = "test-support"))]
pub fn explain_operational_in(
    capture: &EvidenceCapture,
    kind: crate::LocalCaptureAnalysisKind,
    roster: &Roster,
) -> Result<(crate::collected_analysis::CollectedEvidenceContext, crate::LocalSnapshotReport)> {
    let (context, original) = culprit_evidence::original_projection::context::verified_in(capture, roster)?;
    let owner = roster.require(&original.source().target.engine())?;
    let read = CapturedState::reconstruct(&original)?;
    let report = crate::retained_synthesis::operational_reports::explain_in(kind, &read, owner, roster)?;
    Ok((context, report))
}

mod session_census;
pub use session_census::{session_census, session_census_in};
