use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::TelemetryRange;
use serde_json::{Value, json};

pub fn capture_context(manifest: &super::RangeManifest, manifest_digest: &str) -> Result<Value> {
    let source = &manifest.source;
    let captured = source.captured_range()?;
    let resource_kind = match &source.target {
        crate::telemetry::CollectionTarget::Database(_) => json!("database"),
        crate::telemetry::CollectionTarget::ConfiguredConnection(_) => json!("configured-connection"),
        crate::telemetry::CollectionTarget::Shared(resource) => json!(resource.kind),
    };
    let mut context = json!({
        "contract_id": manifest.contract.id()?, "manifest_sha256": manifest_digest,
        "schema_digest": manifest.contract.schema_digest(),
        "resource_id": source.target.telemetry_id()?, "resource_kind": resource_kind, "source_id": captured.scope_id,
        "database_selector": source.target.database().map(culprit_protocol::IncidentDatabaseSelector::from_route).transpose()?,
        "logical_source_id": source.logical_source_id()?,
        "source_name": source.source, "engine": source.target.engine(), "range_id": manifest.range_id,
        "continuity": source.continuity,
        "references_complete": manifest.reference_coverage.complete,
        "collected_from": manifest.collected_from, "collected_until": manifest.collected_until
    });
    if let Some(investigation) = &manifest.investigation {
        context["investigation"] = crate::telemetry::publication::lineage(investigation)?;
    }
    match captured.range {
        TelemetryRange::NativeInterval { interval } => {
            context["range_kind"] = json!("native-interval");
            context["interval_id"] = json!(interval.native_id);
            context["interval_from"] = json!(interval.from);
            context["interval_until"] = json!(interval.until);
        }
        TelemetryRange::TimeWindow { from, until } => {
            context["range_kind"] = json!("time-window");
            context["interval_from"] = json!(from);
            context["interval_until"] = json!(until);
        }
        TelemetryRange::Current => context["range_kind"] = json!("current"),
        TelemetryRange::Focused { key } => {
            context["range_kind"] = json!("focused");
            context["focus_key"] = json!(key);
        }
    }
    crate::telemetry::publication::describe_capture(source, &mut context)?;
    Ok(context)
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
