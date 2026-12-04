//! SQL Server Extended Events retained failure interpretation.
use crate::views::native_failures::{NativeFailureDescriptor, explanation_entry};
use culprit_core::{
    facts::{EngineFact, MssqlFact},
    telemetry::{MssqlExtendedEventKind, MssqlExtendedEventObservation},
};
use culprit_model::{format, t};

pub(crate) fn descriptor(fact: &EngineFact) -> Option<NativeFailureDescriptor<'_>> {
    let EngineFact::Mssql(MssqlFact::ExtendedEvents(evidence)) = fact else {
        return None;
    };
    let mut engine_limitations = Vec::new();
    if !evidence.observations.is_empty() {
        engine_limitations.push(t!("native_logs.mssql.limit.scope"));
        engine_limitations.push(t!("native_logs.mssql.limit.coverage"));
    }
    if evidence.observations.iter().any(|row| row.timestamp_utc.is_none()) {
        engine_limitations.push(t!("native_logs.mssql.unplaced"));
    }
    let entries = evidence.observations.iter().map(render_row).collect();
    Some(NativeFailureDescriptor {
        source: &evidence.source,
        has_resource: evidence.resource.is_some(),
        is_valid: evidence.is_valid(),
        engine_limitations,
        entries,
    })
}

fn render_row(row: &MssqlExtendedEventObservation) -> culprit_core::RetainedFailureExplanation {
    let (title, explanation, investigation) = match row.kind {
        MssqlExtendedEventKind::Attention { .. } => (
            t!("native_logs.mssql.attention.title"),
            t!("native_logs.mssql.attention.explanation"),
            t!("native_logs.mssql.attention.investigation"),
        ),
        MssqlExtendedEventKind::ErrorReported { number, severity, .. } => (
            t!("native_logs.mssql.error.title", number = number.to_string(), severity = format::count(severity as f64)),
            t!("native_logs.mssql.error.explanation"),
            t!("native_logs.mssql.error.investigation"),
        ),
        MssqlExtendedEventKind::DeadlockReport { .. } => (
            t!("native_logs.mssql.deadlock.title"),
            t!("native_logs.mssql.deadlock.explanation"),
            t!("native_logs.mssql.deadlock.investigation"),
        ),
    };
    explanation_entry(row.position, title, explanation, investigation)
}
