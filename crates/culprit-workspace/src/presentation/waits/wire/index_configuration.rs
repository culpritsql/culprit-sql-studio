//! One bounded canonical projection serves the current report and authenticated local-original route.
use culprit_core::IndexConfigurationReport;
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use serde_json::{Value, json};

use crate::presentation::mask::IdentityMasker;

const ENTRY_LIMIT: usize = 3;
const PARTITION_LIMIT: usize = 8;

pub fn value(report: &IndexConfigurationReport, policy: SqlDisclosure) -> Value {
    value_with(report, policy, &IdentityMasker::unstamped())
}

pub fn value_with(report: &IndexConfigurationReport, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let source_reason = super::shown_reason(report.source_reason.as_ref(), policy);
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| entry_value_with(entry, policy, masker))
        .collect::<Vec<_>>();
    render(report, source_reason.as_deref(), entries)
}

pub(crate) fn local_operator_value(report: &IndexConfigurationReport) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(local_entry_value).collect::<Vec<_>>();
    render(report, report.source_reason.as_deref(), entries)
}

fn render(report: &IndexConfigurationReport, source_reason: Option<&str>, entries: Vec<Value>) -> Value {
    json!({
        "dataset":report.dataset,"historical_context":report.context.is_some(),
        "read_bounds":report.context.as_ref().map(|context|json!({"from":context.observed_from,"until":context.observed_until})),
        "title":report.title,"summary":report.summary,"qualification":report.qualification,
        "source_state":report.source_state,"source_reason":source_reason,"read_complete":report.read_complete,
        "native_rows":report.native_rows,"observed_rows":report.observed_rows,"presented_rows":report.presented_rows,
        "returned_rows":report.entries.len().min(ENTRY_LIMIT),"entries_limited":report.entries_limited||report.entries.len()>ENTRY_LIMIT,
        "entries":entries,"limitations":report.limitations,
    })
}
#[cfg(test)]
mod tests;

pub fn entry_value(
    entry: &culprit_mssql_portable::reports::catalog::IndexConfigurationEntry,
    policy: SqlDisclosure,
) -> Value {
    entry_value_with(entry, policy, &IdentityMasker::unstamped())
}

pub fn entry_value_with(
    entry: &culprit_mssql_portable::reports::catalog::IndexConfigurationEntry,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    let parent_schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, &entry.parent_schema);
    let parent_name = masker.mask_if(policy, SensitiveKind::NativeIdentity, &entry.parent_name);
    let index_name =
        entry.index_name.as_deref().map(|name| masker.mask_if(policy, SensitiveKind::NativeIdentity, name));
    render_entry(entry, &parent_schema, &parent_name, index_name.as_deref())
}

pub(crate) fn local_entry_value(entry: &culprit_mssql_portable::reports::catalog::IndexConfigurationEntry) -> Value {
    render_entry(entry, &entry.parent_schema, &entry.parent_name, entry.index_name.as_deref())
}

fn render_entry(
    entry: &culprit_mssql_portable::reports::catalog::IndexConfigurationEntry,
    parent_schema: &str,
    parent_name: &str,
    index_name: Option<&str>,
) -> Value {
    json!({
        "parent_schema":crate::presentation::statement::bounded_text(parent_schema,256),
        "parent_name":crate::presentation::statement::bounded_text(parent_name,256),
        "index_name":index_name.map(|name|crate::presentation::statement::bounded_text(name,256)),
        "parent_kind":entry.parent_kind,"parent_object":entry.parent_object,"index_id":entry.index_id,"type_code":entry.type_code,
        "parent_modified_without_offset":entry.parent_modified_without_offset,"fields":entry.fields,
        "partition_identity_availability":entry.partition_identity_availability,"partitions_complete":entry.partitions_complete,
        "retained_partitions":entry.retained_partitions,"returned_partitions":entry.partitions.len().min(PARTITION_LIMIT),
        "partitions_limited":entry.partitions_limited||entry.partitions.len()>PARTITION_LIMIT,
        "partitions":entry.partitions.iter().take(PARTITION_LIMIT).collect::<Vec<_>>(),"limitations":entry.limitations,
    })
}
