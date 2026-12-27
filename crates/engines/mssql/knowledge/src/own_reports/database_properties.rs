//! What the database is set to: from a scan, from one saved capture, and as text and JSON. Without the read, the scan still
//! says how it ended.
use super::{MssqlReport, explained};
use crate::{
    catalog::database_properties::{
        DATABASE_PROPERTIES_SOURCE, DatabasePropertiesRead, DatabasePropertiesReport, DatabasePropertyField, explain,
        missing_original,
    },
    facts::{
        scan::{self, OwnScan},
        snapshot::FactIn,
    },
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::{
        entries::ENTRY_LIMIT,
        work_summary::{SourceQualification, Summary, append_remaining_limitations, render_summary},
    },
};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, message, t};
use culprit_protocol::{
    own_rows::HostRow,
    saved_report::{OwnRead, SavedRows},
};
use serde_json::{Value, json};

pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let report = match scan::database_properties(scan) {
        Some(read) => {
            explained(DATABASE_PROPERTIES_SOURCE, message!("view.database_properties.invalid"), explain(read))
        }
        None => context.source(DATABASE_PROPERTIES_SOURCE).map(|source| Ok(missing_original(source.state))),
    };
    Explained::from(report).map(|report| MssqlReport::DatabaseProperties(Box::new(report)))
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    let read = DatabasePropertiesRead::from_read::<Row>(read)?;
    Ok(MssqlReport::DatabaseProperties(Box::new(explain(&read)?)))
}

pub(super) fn text(report: &DatabasePropertiesReport) -> String {
    let source = SourceQualification::Single { state: report.source_state, reason: None };
    let mut text = render_summary(
        Summary { title: &report.title, summary: &report.summary, source, limitations: &report.limitations },
        |text| {
            if let Some(context) = &report.context {
                let (from, until) = context.bounds();
                text.push('\n');
                text.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
            }
            append(text, &t!("view.database_properties.native_clock"), report.observed_at.as_deref());
            append(text, &t!("view.database_properties.native_database_id"), report.native_database_id.as_deref());
            for field in &report.fields {
                let value = field.value.clone().unwrap_or_else(|| t!("view.database_properties.unknown"));
                append(text, &field.label, Some(&value));
                append(text, &t!("view.database_properties.native_code"), field.native_code.as_deref());
                append(text, &t!("view.database_properties.native_description"), field.native_description.as_deref());
            }
        },
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}

fn append(text: &mut String, label: &str, value: Option<&str>) {
    if let Some(value) = value {
        text.push('\n');
        text.push_str(&t!("view.counter_ratios.cli.metric", label = label, value = value));
    }
}

pub(super) fn shown(report: &DatabasePropertiesReport, _: SqlDisclosure) -> Value {
    value(report)
}

/// The first settings, and beside them every one that says which database and which copy of it answered.
fn value(report: &DatabasePropertiesReport) -> Value {
    let origin_fields = report.origin_fields().count();
    let origin_limit = DatabasePropertiesReport::MAX_ORIGIN_FIELDS;
    json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source_state,
        "read_complete": report.read_complete,
        "observed_at": report.observed_at,
        "limitations": report.limitations,
        "fields": report.fields.iter().take(ENTRY_LIMIT).map(field_value).collect::<Vec<_>>(),
        "native_origin_fields": report.origin_fields().take(origin_limit).map(field_value).collect::<Vec<_>>(),
        "native_origin_fields_available": origin_fields,
        "native_origin_fields_limited": origin_fields > origin_limit,
        "fields_available": report.fields.len(),
        "fields_presented": report.fields.len().min(ENTRY_LIMIT),
        "fields_omitted": report.fields.len().saturating_sub(ENTRY_LIMIT),
        "fields_limited": report.fields.len() > ENTRY_LIMIT,
    })
}

fn field_value(field: &DatabasePropertyField) -> Value {
    json!({
        "key": field.key,
        "label": field.label,
        "value": field.value,
        "native_code": field.native_code,
        "native_description": field.native_description,
    })
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    _: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::DatabaseProperties(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    Ok(value(report))
}

#[cfg(test)]
mod tests;
