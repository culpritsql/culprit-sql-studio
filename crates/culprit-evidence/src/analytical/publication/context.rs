//! The canonical capture columns are shared by batch publication and authenticated replay.
use crate::delivery::range::{RangeDomain, RangeManifest};
use culprit_model::{Result, SourceContinuity, error_detail::DeliveryProblem};
use culprit_protocol::{CollectionTarget, TelemetryRange};
use serde_json::{Value, json};

/// Borrow authenticated source fields without a native observation or investigation discriminator.
pub trait PublishedSource {
    fn source_name(&self) -> &str;
    fn continuity(&self) -> &SourceContinuity;
}

pub fn capture_context<D: RangeDomain<Source: PublishedSource>>(
    manifest: &RangeManifest<D>,
    manifest_digest: &str,
    lineage: impl FnOnce(&D::Investigation) -> Result<Value>,
) -> Result<Value> {
    let source = &manifest.source;
    let captured = D::captured_range(source)?;
    let target = D::target(source).ok_or_else(|| {
        culprit_model::locate_error!(DeliveryProblem::Integrity.error(), "evidence.capture_context.target")
    })?;
    let resource_kind = match target {
        CollectionTarget::Database(_) => json!("database"),
        CollectionTarget::ConfiguredConnection(_) => json!("configured-connection"),
        CollectionTarget::Shared(resource) => json!(resource.kind),
    };
    let mut context = json!({
        "contract_id": manifest.contract.id()?, "manifest_sha256": manifest_digest,
        "schema_digest": manifest.contract.schema_digest(),
        "resource_id": target.telemetry_id()?, "resource_kind": resource_kind, "source_id": captured.scope_id,
        "database_selector": target.database().map(culprit_protocol::IncidentDatabaseSelector::from_route).transpose()?,
        "logical_source_id": D::logical_source_id(source)?,
        "source_name": source.source_name(), "engine": target.engine(), "range_id": manifest.range_id,
        "continuity": source.continuity(),
        "references_complete": manifest.reference_coverage.complete,
        "collected_from": manifest.collected_from, "collected_until": manifest.collected_until
    });
    if let Some(investigation) = &manifest.investigation {
        context["investigation"] = lineage(investigation)?;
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
    Ok(context)
}
