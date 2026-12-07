//! Compact transport of one shared explanation; captured history and live scan plan statistics remain separate.
use super::reference;
use culprit_core::{
    Report, Result, SourceState,
    i18n::Message,
    page_server_read_report::{
        CollectedPageServerReadsAnalysis, PageServerReadEntry, PageServerReadExplanation, PageServerReadReport,
    },
    telemetry::{CapturedReadRef, DeliveryProblem},
};
use culprit_model::disclosure::SqlDisclosure;
use serde_json::{Value, json};

const ENTRY_LIMIT: usize = 5;

enum Origin<'a> {
    Scan(&'a str),
    Capture(&'a CapturedReadRef),
}
impl Origin<'_> {
    fn source_reference(&self, source: &str) -> Result<String> {
        match self {
            Self::Scan(id) => reference(("page-server-source-v1", &(*id, source))),
            Self::Capture(read) => reference(("page-server-captured-source-v1", read)),
        }
    }
    fn entry_reference(&self, entry: &PageServerReadEntry) -> Result<String> {
        match self {
            Self::Scan(id) => reference(("page-server-entry-v1", &(*id, &entry.identity))),
            Self::Capture(read) => reference(("page-server-captured-entry-v1", &(read, &entry.identity))),
        }
    }
}

pub(super) fn attach(response: &mut Value, report: &Report, policy: SqlDisclosure) -> Result<()> {
    let view = match crate::explain_page_server_reads(&report.snapshot) {
        Ok(Some(view)) => view,
        _ => {
            unavailable(response, report);
            return Ok(());
        }
    };
    let mut compact = compact(&view, Origin::Scan(&report.snapshot.id), Some(policy))?;
    compact["definition_evidence_unavailable"] = json!(
        report.page_server_reads.as_ref().is_some_and(|previous| previous.definition_read.is_some())
            && view.definition_read.is_none()
    );
    response["page_server_reads"] = compact;
    Ok(())
}

/// Only the private original-capture owner can construct this input. No cached derived report is accepted here.
pub fn captured(analysis: &crate::LocalPageServerReads) -> Result<Value> {
    captured_with(analysis, None)
}

pub(crate) fn captured_with(analysis: &crate::LocalPageServerReads, policy: Option<SqlDisclosure>) -> Result<Value> {
    let view = analysis.report();
    let read = view.runtime_read.as_deref().filter(|read| read.is_valid()).ok_or_else(invalid)?;
    let view = compact(view, Origin::Capture(read), policy)?;
    Ok(json!({
        "page_server_reads": view,
        "native_history_window": {"from": analysis.history_from(), "until": analysis.history_until()},
        "runtime_population_membership": analysis.population_membership(),
        "collected_from": analysis.collected_from(), "collected_until": analysis.collected_until(),
        "local_verification_bytes": analysis.bytes_read(),
    }))
}

pub fn collected(analysis: &CollectedPageServerReadsAnalysis, policy: SqlDisclosure) -> Result<Value> {
    let view = &analysis.report;
    let read = view.runtime_read.as_deref().filter(|read| read.is_valid()).ok_or_else(invalid)?;
    let mut reply = super::collected_section(&analysis.context, compact(view, Origin::Capture(read), Some(policy))?);
    if let Some(context) = &analysis.definition_context {
        reply["definition_context"] = super::collected_context(context);
    }
    Ok(reply)
}

fn compact(view: &PageServerReadReport, origin: Origin<'_>, policy: Option<SqlDisclosure>) -> Result<Value> {
    let source = origin.source_reference(&view.source)?;
    let entries =
        view.entries.iter().take(ENTRY_LIMIT).map(|entry| point(&origin, entry, policy)).collect::<Result<Vec<_>>>()?;
    let definition_read = match policy {
        Some(policy) if !policy.allows_original() => None,
        _ => view.definition_read.as_deref(),
    };
    Ok(json!({
        "title": view.title, "summary": view.summary, "availability": view.availability, "source_reference": source,
        "source_state": view.source_state, "read_complete": view.read_complete,
        "partial": !view.read_complete || view.source_state == Some(SourceState::Partial),
        "selected_rows": view.selected_rows, "observed_rows": view.observed_rows,
        "references_complete": view.reference_coverage.as_ref().map(|coverage|coverage.complete),
        "reference_integrity_complete": view.reference_coverage.as_ref().map(|coverage|coverage.integrity_complete),
        "query_references": view.reference_coverage.as_ref().map(|coverage|&coverage.queries),
        "plan_references": view.reference_coverage.as_ref().map(|coverage|&coverage.plans),
        "presentation_limited": view.presentation_limited, "entries_retained": view.entries.len(), "entries_presented": entries.len(),
        "entries_limited": view.presentation_limited || view.entries.len() > ENTRY_LIMIT, "historical_context": true,
        "entries": entries, "limitations": view.limitations, "definition_read": definition_read,
    }))
}

/// Publish the exact text of an admitted page-server read count, without a rounded numeric substitute.
pub fn explanation(report: &PageServerReadExplanation, _policy: SqlDisclosure) -> Value {
    explanation_inner(report)
}

fn explanation_inner(report: &PageServerReadExplanation) -> Value {
    json!({
        "availability": report.availability, "title": report.title, "summary": report.summary,
        "metrics": report.metrics.iter().map(|metric| json!({"key":metric.key,"label":metric.label,"text":metric.text})).collect::<Vec<_>>(),
        "limitations": report.limitations, "investigate": report.investigate, "verify": report.verify,
    })
}

fn point(origin: &Origin<'_>, entry: &PageServerReadEntry, policy: Option<SqlDisclosure>) -> Result<Value> {
    let mut value = explanation_inner(&entry.explanation);
    value["reference"] = json!(origin.entry_reference(entry)?);
    value["executions"] = json!(entry.executions);
    value["statement_binding"] = json!(entry.statement.as_ref().map(|statement| statement.binding));
    value["statement_origin"] = json!(entry.statement.as_ref().map(|statement| statement.origin));
    value["statement_payload_unavailable"] =
        json!(entry.statement.as_ref().and_then(|statement| statement.unavailable));
    if matches!(origin, Origin::Capture(_)) {
        let statement = entry.statement.as_ref();
        // The original binder owns SQL redaction and its shared 512-character preview limit.
        // Under a redacted policy, a truncated prefix is withheld so it cannot end inside a literal.
        let preview = statement.and_then(|statement| match policy {
            Some(policy) if !policy.allows_original() => (!statement.preview_truncated)
                .then(|| statement.preview.as_deref().map(|sql| policy.sql(sql).into_owned()))
                .flatten(),
            _ => statement.preview.clone(),
        });
        value["sql_preview"] = json!(preview);
        value["sql_preview_truncated"] = json!(statement.is_some_and(|statement| statement.preview_truncated));
        if let culprit_core::page_server_read_report::PageServerReadEntryIdentity::RuntimeFragment {
            reference, ..
        } = &entry.identity
        {
            value["informational"] = json!(reference.is_informational());
        }
    }
    Ok(value)
}

fn invalid() -> culprit_core::Error {
    DeliveryProblem::Integrity.error()
}

fn unavailable(response: &mut Value, report: &Report) {
    let raw = report.snapshot.workload.as_ref().is_some_and(|workload| {
        workload.queries.iter().flat_map(|query| &query.plans).any(|plan| plan.page_server_reads.is_some())
    });
    let marker = report.snapshot.sources.iter().any(|source| {
        source.source == culprit_core::source_id::QUERY_STORE
            && matches!(source.reason.as_ref().and_then(culprit_core::LocalizedText::source), Some(Message::Catalog { key, arguments })
                if key == "view.page_server_reads.invalid" && arguments.is_empty())
    });
    if raw || marker || report.page_server_reads.is_some() {
        response["page_server_reads_unavailable"] = json!({
            "reason": culprit_core::t!("view.page_server_reads.invalid"), "read_complete": false, "raw_evidence_present": raw,
        });
    }
}

#[cfg(test)]
mod tests;
