//! Original/current views share one bounded canonical projection; no selected table is inferred from names.
use crate::reports::mssql::IndexedViewsReport;
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use serde_json::{Value, json};

use crate::presentation::mask::{IdentityMasker, mask_source_outcome};

const ENTRY_LIMIT: usize = 3;
const COLUMN_LIMIT: usize = 8;

pub fn value(report: &IndexedViewsReport, policy: SqlDisclosure) -> Value {
    value_with(report, policy, &IdentityMasker::unstamped())
}

pub fn value_with(report: &IndexedViewsReport, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let source = mask_source_outcome(&report.source, policy, masker);
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| {
            let parent_schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, &entry.parent_schema);
            let parent_name = masker.mask_if(policy, SensitiveKind::NativeIdentity, &entry.parent_name);
            let index_name = masker.mask_if(policy, SensitiveKind::NativeIdentity, &entry.index_name);
            let columns = entry
                .columns
                .iter()
                .take(COLUMN_LIMIT)
                .map(|column| {
                    let name = masker.mask_if(policy, SensitiveKind::NativeIdentity, &column.name);
                    json!({
                        "column_id": column.column_id,
                        "index_column_id": column.index_column_id,
                        "name": crate::presentation::statement::bounded_text(&name, 256),
                        "key_ordinal": column.key_ordinal,
                        "descending": column.descending,
                        "included": column.included,
                    })
                })
                .collect::<Vec<_>>();
            json!({
                "parent_object": entry.parent_object,
                "parent_schema": crate::presentation::statement::bounded_text(&parent_schema, 256),
                "parent_name": crate::presentation::statement::bounded_text(&parent_name, 256),
                "parent_modified_without_offset": entry.parent_modified_without_offset,
                "index_id": entry.index_id,
                "index_name": crate::presentation::statement::bounded_text(&index_name, 256),
                "type_code": entry.type_code,
                "native_type": crate::presentation::statement::bounded_text(&entry.native_type, 256),
                "unique": entry.unique,
                "disabled": entry.disabled,
                "reserved_bytes": entry.reserved_bytes,
                "native_columns": entry.native_columns,
                "returned_columns": entry.columns.len().min(COLUMN_LIMIT),
                "columns_limited": entry.columns_limited || entry.columns.len() > COLUMN_LIMIT,
                "columns": columns,
                "usage": entry.usage,
                "configuration": entry.configuration.as_deref().map(|config| super::index_configuration::entry_value_with(config, policy, masker)),
            })
        })
        .collect::<Vec<_>>();
    render(report, &source, entries)
}

pub(crate) fn local_operator_value(report: &IndexedViewsReport) -> Value {
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| {
            json!({
                "parent_object": entry.parent_object,
                "parent_schema": crate::presentation::statement::bounded_text(&entry.parent_schema, 256),
                "parent_name": crate::presentation::statement::bounded_text(&entry.parent_name, 256),
                "parent_modified_without_offset": entry.parent_modified_without_offset,
                "index_id": entry.index_id,
                "index_name": crate::presentation::statement::bounded_text(&entry.index_name, 256),
                "type_code": entry.type_code,
                "native_type": crate::presentation::statement::bounded_text(&entry.native_type, 256),
                "unique": entry.unique,
                "disabled": entry.disabled,
                "reserved_bytes": entry.reserved_bytes,
                "native_columns": entry.native_columns,
                "returned_columns": entry.columns.len().min(COLUMN_LIMIT),
                "columns_limited": entry.columns_limited || entry.columns.len() > COLUMN_LIMIT,
                "columns": entry.columns.iter().take(COLUMN_LIMIT).map(|column| json!({
                    "column_id": column.column_id,
                    "index_column_id": column.index_column_id,
                    "name": crate::presentation::statement::bounded_text(&column.name, 256),
                    "key_ordinal": column.key_ordinal,
                    "descending": column.descending,
                    "included": column.included,
                })).collect::<Vec<_>>(),
                "usage": entry.usage,
                "configuration": entry.configuration.as_deref().map(super::index_configuration::local_entry_value),
            })
        })
        .collect::<Vec<_>>();
    render(report, &report.source, entries)
}

fn render(report: &IndexedViewsReport, source: &culprit_model::coverage::SourceOutcome, entries: Vec<Value>) -> Value {
    json!({"title":report.title,"summary":report.summary,"qualification":report.qualification,
        "historical_context":report.context.is_some(),"read_bounds":report.context.as_ref().map(|context|json!({"from":context.observed_from,"until":context.observed_until})),
        "source":source,"read_complete":report.read_complete,"native_index_rows":report.native_index_rows,
        "observed_index_rows":report.observed_index_rows,"observed_view_indexes":report.observed_view_indexes,"returned_entries":report.entries.len().min(ENTRY_LIMIT),"entries_limited":report.entries_limited||report.entries.len()>ENTRY_LIMIT,
        "entries":entries,"limitations":report.limitations})
}
#[cfg(test)]
mod tests;
