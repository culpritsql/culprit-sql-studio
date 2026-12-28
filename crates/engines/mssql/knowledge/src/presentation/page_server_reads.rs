//! Bounded human and wire views of admitted page-server read reports.

use crate::query_store::{
    page_server_reads::report::{
        CapturedPageServerReadEntryIdentity, CapturedPageServerReadReport, PageServerReadExplanation,
    },
    statement_report::QueryStoreStatementExplanation,
};
use culprit_check_kit::presentation::{
    text,
    work_summary::{SourceQualification, Summary, append_remaining_limitations, metric_lines, native_work_summary},
};
use culprit_model::{LocalizedText, SourceOutcome, disclosure::SqlDisclosure, format, i18n::Message, t};
use culprit_mssql_portable::reports::page_reads::PAGE_SERVER_READS_SOURCE;
use culprit_protocol::captured_snapshot::CapturedRecordReference;
use serde_json::{Value, json};

pub fn page_server_reads(report: &CapturedPageServerReadReport) -> String {
    let mut out = native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            let mut details = vec![
                entry.explanation.summary.clone(),
                t!("evidence.cli.page_server_reads.executions", count = format::digits(entry.executions.clone())),
            ];
            details.extend(metric_lines(&entry.explanation.metrics));
            details.push(historical_reference(&entry.identity));
            if let CapturedPageServerReadEntryIdentity::RuntimeFragment { reference, .. } = &entry.identity
                && let CapturedRecordReference::Informational { position } = reference.as_ref()
            {
                details.push(t!(
                    "evidence.cli.page_server_reads.position",
                    stream = position.stream.file_name(),
                    row = format::digits(position.row_ordinal.to_string())
                ));
            }
            if let Some(statement) = &entry.statement {
                details.push(statement.explanation.to_string());
                if let Some(preview) = &statement.preview {
                    details.push(t!("evidence.cli.page_server_reads.statement", statement = preview));
                }
                if statement.preview_truncated {
                    details.push(t!("view.query_store_statement.shortened"));
                }
                if let Some(unavailable) = &statement.unavailable_explanation {
                    details.push(unavailable.to_string());
                }
            }
            details.extend(entry.explanation.limitations.iter().cloned());
            details.extend([entry.explanation.investigate.clone(), entry.explanation.verify.clone()]);
            (entry.explanation.title.as_str(), details)
        }),
    );
    append_remaining_limitations(&mut out, &report.limitations);
    out.push('\n');
    out.push_str(&t!(
        "evidence.cli.page_server_reads.counts",
        observed = format::digits(report.observed_rows.to_string()),
        selected = report
            .selected_rows
            .map(|count| format::digits(count.to_string()))
            .unwrap_or_else(|| t!("view.page_server_reads.unknown")),
        printed = format::digits(report.entries.len().min(text::BRIEF_FINDING_LIMIT).to_string())
    ));
    out.push('\n');
    if let Some(read) = &report.definition_read {
        out.push_str(&t!(
            "evidence.cli.page_server_reads.definition_counts",
            observed = format::digits(read.observed_rows.to_string()),
            selected = format::digits(read.selected_rows.to_string())
        ));
    } else {
        out.push_str(&t!("view.page_server_reads.limit.definition_link"));
    }
    out
}

fn historical_reference(identity: &CapturedPageServerReadEntryIdentity) -> String {
    let unknown = t!("view.page_server_reads.unknown");
    let (query, plan, row) = match identity {
        // The collector adds up the rows of a plan, so none of them has a number of its own.
        CapturedPageServerReadEntryIdentity::RuntimeFragment { native, .. } => {
            let (query, plan) = (&native.references.query, &native.references.plan);
            return t!(
                "evidence.cli.page_server_reads.collected_reference",
                query = query.as_ref().map_or(unknown.as_str(), |query| query.native.id.as_str()),
                plan = plan.as_ref().map_or(unknown.as_str(), |plan| plan.native.id.as_str())
            );
        }
        CapturedPageServerReadEntryIdentity::RecordedPlan { native_plan, native_fragment, .. } => (
            native_plan.as_ref().map(|plan| plan.query.query_id.as_str()),
            native_plan.as_ref().map(|plan| plan.plan_id.as_str()),
            native_fragment.as_ref().map(|row| row.id.as_str()),
        ),
    };
    t!(
        "evidence.cli.page_server_reads.reference",
        query = query.unwrap_or(&unknown),
        plan = plan.unwrap_or(&unknown),
        row = row.unwrap_or(&unknown)
    )
}

/// Publish the exact text of an admitted page-server read count, without a rounded numeric substitute.
pub fn explanation_json(report: &PageServerReadExplanation) -> Value {
    json!({
        "availability": report.availability,
        "title": report.title,
        "summary": report.summary,
        "metrics": report.metrics.iter().map(|metric| {
            json!({"key": metric.key, "label": metric.label, "text": metric.text})
        }).collect::<Vec<_>>(),
        "limitations": report.limitations,
        "investigate": report.investigate,
        "verify": report.verify,
    })
}

/// A stored prefix can end inside a quoted value or an identifier. Only a complete
/// statement carries enough context for the redactor.
pub fn query_store_preview(statement: &QueryStoreStatementExplanation, policy: SqlDisclosure) -> Option<String> {
    if statement.preview_truncated && !policy.allows_original() {
        return None;
    }
    statement.preview.as_deref().map(|sql| policy.sql(sql).into_owned())
}

pub fn unavailable_json(
    raw_evidence_present: bool,
    sources: &[SourceOutcome],
    has_cached_section: bool,
) -> Option<Value> {
    let marker = sources.iter().any(|source| {
        source.source == PAGE_SERVER_READS_SOURCE
            && matches!(
                source.reason.as_ref().and_then(LocalizedText::source),
                Some(Message::Catalog { key, arguments })
                    if key == "view.page_server_reads.invalid" && arguments.is_empty()
            )
    });
    (raw_evidence_present || marker || has_cached_section).then(|| {
        json!({
            "reason": t!("view.page_server_reads.invalid"),
            "read_complete": false,
            "raw_evidence_present": raw_evidence_present,
        })
    })
}
