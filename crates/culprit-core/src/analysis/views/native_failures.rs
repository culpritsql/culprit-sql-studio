//! Source-owned error identifiers explain retained diagnostics without assigning a current query or resource owner.
use crate::{
    RetainedFailureExplanation, RetainedFailureReport, SourceOutcome, SourceState,
    facts::{EngineFact, MssqlFact, MysqlFact, PostgresFact},
};
use culprit_model::{Error, Result, format, locate_error, t};

pub(crate) struct NativeFailureDescriptor<'a> {
    pub source: &'a str,
    pub has_resource: bool,
    pub is_valid: bool,
    pub engine_limitations: Vec<String>,
    pub entries: Vec<RetainedFailureExplanation>,
}

pub(crate) fn descriptor(fact: &EngineFact) -> Option<NativeFailureDescriptor<'_>> {
    match fact {
        EngineFact::Mysql(MysqlFact::ErrorLog(evidence)) => Some(NativeFailureDescriptor {
            source: &evidence.source,
            has_resource: evidence.resource.is_some(),
            is_valid: evidence.is_valid(),
            engine_limitations: Vec::new(),
            entries: evidence
                .observations
                .iter()
                .map(|row| {
                    let (title, explanation, investigation) = culprit_mysql_knowledge::native_failures::explanation(
                        row.error_code.as_deref(),
                        row.subsystem.as_deref(),
                        &row.priority,
                    )
                    .unwrap_or_else(unclassified_texts);
                    explanation_entry(row.position, title, explanation, investigation)
                })
                .collect(),
        }),
        EngineFact::Postgres(PostgresFact::LogFailures(evidence)) => Some(NativeFailureDescriptor {
            source: &evidence.source,
            has_resource: evidence.resource.is_some(),
            is_valid: evidence.is_valid(),
            engine_limitations: culprit_postgres_knowledge::native_failures::limitations(
                !evidence.observations.is_empty(),
                evidence.observations.iter().any(|row| row.timestamp_utc.is_none()),
            ),
            entries: evidence
                .observations
                .iter()
                .map(|row| {
                    let (title, explanation, investigation) =
                        postgres_explanation(row.kind(), row.deadlock.as_ref().map(|graph| graph.pattern));
                    explanation_entry(row.position, title, explanation, investigation)
                })
                .collect(),
        }),
        EngineFact::Mssql(MssqlFact::ExtendedEvents(evidence)) => Some(NativeFailureDescriptor {
            source: &evidence.source,
            has_resource: evidence.resource.is_some(),
            is_valid: evidence.is_valid(),
            engine_limitations: culprit_mssql::native_failures::limitations(
                !evidence.observations.is_empty(),
                evidence.observations.iter().any(|row| row.timestamp_utc.is_none()),
            ),
            entries: evidence
                .observations
                .iter()
                .map(|row| {
                    let (title, explanation, investigation) = culprit_mssql::native_failures::explanation(&row.kind);
                    explanation_entry(row.position, title, explanation, investigation)
                })
                .collect(),
        }),
        _ => None,
    }
}

pub(crate) fn postgres_explanation(
    kind: crate::telemetry::PostgresFailureKind,
    pattern: Option<crate::DeadlockPattern>,
) -> (String, String, String) {
    culprit_postgres_knowledge::native_failures::explanation(kind, pattern).unwrap_or_else(unclassified_texts)
}

pub(crate) fn primary_source(fact: &EngineFact) -> Option<&str> {
    descriptor(fact).map(|desc| desc.source)
}

pub fn explain(evidence: &EngineFact, source: Option<&SourceOutcome>) -> Result<RetainedFailureReport> {
    let desc = descriptor(evidence)
        .ok_or_else(|| locate_error!(Error::invalid(t!("view.native_failures.invalid_capture"))))?;
    let inconsistent_source = source.is_some_and(|source| {
        source.source != desc.source
            || (!desc.entries.is_empty()
                && matches!(source.state, SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable))
    });
    if !desc.is_valid || inconsistent_source {
        return Err(locate_error!(Error::invalid(t!("view.native_failures.invalid_capture"))));
    }
    let mut limitations = vec![
        t!("view.native_failures.limit.coverage"),
        t!("view.native_failures.limit.attribution"),
        t!("view.native_failures.limit.messages"),
    ];
    if !desc.has_resource {
        limitations.push(t!("view.memory_failures.limit.unowned"));
    }
    limitations.extend(desc.engine_limitations);
    match source.map(|source| source.state) {
        None => limitations.push(t!("view.memory_failures.limit.source_unknown")),
        Some(SourceState::Partial) => limitations.push(t!("view.memory_failures.limit.source_partial")),
        Some(SourceState::Unavailable | SourceState::NotApplicable) => {
            limitations.push(t!("view.memory_failures.limit.source_unavailable"));
        }
        Some(SourceState::Collected | SourceState::Empty) => {}
    }
    let count = desc.entries.len();
    let incident_input = crate::telemetry::diagnostic_original_input_qualification(None);
    Ok(RetainedFailureReport {
        incident_input,
        incident_input_explanation: incident_input.explanation(),
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        title: t!("view.native_failures.title"),
        summary: if count == 0 {
            t!("view.native_failures.summary.empty")
        } else {
            t!("view.native_failures.summary.retained", n = count, count = format::count(count as f64))
        },
        limitations,
        entries: desc.entries,
    })
}

pub(crate) fn explanation_entry(
    position: u32,
    title: String,
    explanation: String,
    investigation: String,
) -> RetainedFailureExplanation {
    RetainedFailureExplanation {
        position,
        title,
        explanation,
        investigation,
        verify: t!("view.native_failures.verify"),
    }
}

pub(crate) fn unclassified_texts() -> (String, String, String) {
    (
        t!("view.native_failures.cause.unknown.title"),
        t!("view.native_failures.cause.unknown.explanation"),
        t!("view.native_failures.cause.unknown.investigation"),
    )
}

#[cfg(test)]
mod tests;
