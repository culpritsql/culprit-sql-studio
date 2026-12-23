//! Curated canonical historical values, without raw original manifests or native scope/proof payloads.
use crate::reports::mssql::TableMemoryReport;
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use serde_json::{Value, json};

use crate::presentation::mask::IdentityMasker;

pub fn value(report: &TableMemoryReport, policy: SqlDisclosure) -> Value {
    value_with(report, policy, &IdentityMasker::unstamped())
}

pub fn value_with(report: &TableMemoryReport, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let original = report.original.as_ref();
    let entries = if report.observed_rows == 1 {
        vec![json!({"observed_at":original.map(|original|&original.metadata.observed_at),"metrics":report.metrics})]
    } else {
        vec![]
    };
    let source_reason = report.source.reason.as_ref().and_then(|reason| policy.sentence(reason));
    let selected_target = original.map(|original| {
        json!({
            "database_id": original.target.database_id,
            "object_id": original.target.object_id,
            "schema": masker.mask_if(policy, SensitiveKind::NativeIdentity, &original.metadata.schema),
            "table": masker.mask_if(policy, SensitiveKind::NativeIdentity, &original.metadata.name),
        })
    });
    render(report, entries, source_reason.as_deref(), selected_target)
}

pub(crate) fn local_operator_value(report: &TableMemoryReport) -> Value {
    let original = report.original.as_ref();
    let entries = if report.observed_rows == 1 {
        vec![json!({"observed_at":original.map(|original|&original.metadata.observed_at),"metrics":report.metrics})]
    } else {
        vec![]
    };
    let selected_target = original.map(|original| {
        json!({
            "database_id": original.target.database_id,
            "object_id": original.target.object_id,
            "schema": original.metadata.schema,
            "table": original.metadata.name,
        })
    });
    render(report, entries, report.source.reason_text(), selected_target)
}

fn render(
    report: &TableMemoryReport,
    entries: Vec<Value>,
    source_reason: Option<&str>,
    selected_target: Option<Value>,
) -> Value {
    let original = report.original.as_ref();
    json!({"title":report.title,"summary":report.summary,"source_state":report.source.state,"source_reason":source_reason,
        "limitations":report.limitations,"read_complete":report.read_complete,"native_rows":report.native_rows,"observed_rows":report.observed_rows,
        "entries_available":entries.len(),"entries_presented":entries.len(),"entries_omitted":0,"entries_limited":false,"entries":entries,
        "selected_target":selected_target,
        "original_read_bounds":original.map(|original|json!({"from":original.context.observed_from,"until":original.context.observed_until})),
        "native_availability":original.map(|original|json!({"observed_at":original.metadata.observed_at,"memory_optimized":original.metadata.memory_optimized,"xtp_supported":original.metadata.xtp_supported,"dmv_permission":original.metadata.dmv_permission,"metadata_visible":original.metadata.metadata_visible,"layout_available":original.metadata.layout_available}))})
}
