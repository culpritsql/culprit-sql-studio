//! Compact canonical historical intervals; no original receipts/current member proof or unrelated pressure.
use culprit_model::coverage::SourceState;
use culprit_model::disclosure::SqlDisclosure;
use culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport;
use serde_json::{Value, json};

use crate::presentation::mask::{is_exact_measurement, is_timestamp};

const INTERVAL_LIMIT: usize = 3;
const FIELD_LIMIT: usize = 11;
fn text(value: &str) -> String {
    crate::presentation::statement::bounded_text(value, 1024)
}

fn disclosed_measurement(value: &str, policy: Option<SqlDisclosure>) -> String {
    match policy {
        Some(policy) if !policy.allows_original() && !is_exact_measurement(value) && !is_timestamp(value) => {
            text(policy.opaque(value))
        }
        _ => text(value),
    }
}

pub fn value(report: &ManagedInstanceResourceReport, policy: SqlDisclosure) -> Value {
    render(report, Some(policy))
}

pub(crate) fn local_operator_value(report: &ManagedInstanceResourceReport) -> Value {
    render(report, None)
}

fn render(report: &ManagedInstanceResourceReport, policy: Option<SqlDisclosure>) -> Value {
    let admitted = matches!(report.source_state, SourceState::Collected | SourceState::Partial);
    let allow_free_text = policy.is_none_or(SqlDisclosure::allows_original);
    json!({"title":text(&report.title),"summary":text(&report.summary),"scope":"shared-instance-history","source_state":report.source_state,"read_complete":report.read_complete,
        "from":report.from.as_deref().map(text),"until":report.until.as_deref().map(text),"observed_at":report.observed_at.as_deref().map(text),"native_source":report.native_source.as_ref().map(|source|json!({"source":text(&source.source),"state":source.state,"records":source.records,"complete_scope":source.complete_scope,"error_code":source.error_code,"stopped":source.stopped})),
        "layout":report.layout,"native_rows":report.native_rows,"recorded_rows":report.recorded_rows,"observed_rows":report.observed_rows,"intervals_limited":report.intervals.len()>INTERVAL_LIMIT,
        "intervals":report.intervals.iter().filter(|_|admitted).take(INTERVAL_LIMIT).map(|interval|json!({"started_at":text(&interval.started_at),"ended_at":text(&interval.ended_at),"fields":interval.fields.iter().take(FIELD_LIMIT).map(|field|json!({
            "key":text(&field.key),"label":text(&field.label),"availability":field.availability,
            "native_value":field.native_value.as_deref().map(|v| disclosed_measurement(v, policy)),
            "value":field.value.as_deref().map(|v| disclosed_measurement(v, policy)),
            "missing_reason":field.missing_reason.as_deref().filter(|_| allow_free_text).map(text),
        })).collect::<Vec<_>>() })).collect::<Vec<_>>(),
        "limitations":report.limitations.iter().take(8).map(|value|text(value)).collect::<Vec<_>>(),"investigation":text(&report.investigation),"verify":text(&report.verify)})
}
#[cfg(test)]
mod tests;

pub fn captured(analysis: &crate::LocalManagedInstanceResources) -> Value {
    captured_with(analysis, None)
}

pub(crate) fn captured_with(analysis: &crate::LocalManagedInstanceResources, policy: Option<SqlDisclosure>) -> Value {
    let report = match policy {
        Some(policy) => value(analysis.report(), policy),
        None => local_operator_value(analysis.report()),
    };
    json!({"analysis":"managed_instance_resources","historical_context":true,"collected_from":analysis.collected_from(),"collected_until":analysis.collected_until(),"local_verification_bytes":analysis.bytes_read(),"managed_instance_resources":report})
}
