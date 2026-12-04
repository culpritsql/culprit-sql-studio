//! MySQL error-log buffer retained failure interpretation.
use crate::views::native_failures::{NativeFailureDescriptor, explanation_entry, unclassified_texts};
use culprit_core::{
    facts::{EngineFact, MysqlFact},
    telemetry::MysqlErrorLogObservation,
};
use culprit_model::t;

pub(crate) fn descriptor(fact: &EngineFact) -> Option<NativeFailureDescriptor<'_>> {
    let EngineFact::Mysql(MysqlFact::ErrorLog(evidence)) = fact else {
        return None;
    };
    let entries = evidence.observations.iter().map(render_row).collect();
    Some(NativeFailureDescriptor {
        source: &evidence.source,
        has_resource: evidence.resource.is_some(),
        is_valid: evidence.is_valid(),
        engine_limitations: Vec::new(),
        entries,
    })
}

fn render_row(row: &MysqlErrorLogObservation) -> culprit_core::RetainedFailureExplanation {
    let (title, explanation, investigation) = match row.error_code.as_deref() {
        Some("MY-011809") if row.subsystem.as_deref() == Some("Server") && row.priority == "Warning" => (
            t!("incident.mysql.purged_gtids.source_title"),
            t!("incident.mysql.purged_gtids.source"),
            t!("incident.mysql.purged_gtids.investigate"),
        ),
        Some("MY-010935") => (
            t!("view.native_failures.cause.allocation.title"),
            t!("view.native_failures.cause.allocation.explanation"),
            t!("view.native_failures.cause.allocation.investigation"),
        ),
        Some("MY-010934") => (
            t!("view.native_failures.cause.resources.title"),
            t!("view.native_failures.cause.resources.explanation"),
            t!("view.native_failures.cause.resources.investigation"),
        ),
        Some("MY-013131") => (
            t!("view.native_failures.cause.sort.title"),
            t!("view.native_failures.cause.sort.explanation"),
            t!("view.native_failures.cause.sort.investigation"),
        ),
        _ => unclassified_texts(),
    };
    explanation_entry(row.position, title, explanation, investigation)
}
