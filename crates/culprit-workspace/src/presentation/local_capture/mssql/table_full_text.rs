use culprit_mssql_portable::reports::catalog::TableFullTextReport;
use serde_json::{Value, json};

pub(super) fn value(report: &TableFullTextReport) -> Value {
    let entries = report
        .entries
        .iter()
        .take(super::ENTRY_LIMIT)
        .map(|entry| {
            let mut value = crate::presentation::catalog::full_text_fields(entry);
            value["schema"] = json!(entry.schema);
            value["table"] = json!(entry.table);
            value
        })
        .collect();
    let mut value = super::summary(
        &report.title,
        &report.summary,
        report.source_state,
        report.source_reason.as_deref(),
        &report.limitations,
        report.entries.len(),
        entries,
    );
    value["read_complete"] = json!(report.read_complete);
    value["native_rows"] = json!(report.native_rows);
    value["observed_rows"] = json!(report.observed_rows);
    value
}

#[cfg(test)]
mod tests;
