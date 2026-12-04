//! Destination context is derived from the committed native manifest; source artifacts and logical IDs stay intact.
use super::projection::ScalarType::*;
use super::publication::{LegacyPublication, PublicationDomain, PublicationRow};
use super::schema::Field;
use culprit_model::locate_error;
#[cfg(test)]
mod tests;
use crate::delivery::evidence::{BatchManifest, RangeManifest};
use crate::delivery::recovery::CommittedRange;
use culprit_core::telemetry::{CollectionDescription, ExportedRecord};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::TelemetryRange;
use serde_json::{Value, json};

pub const COMMON: &[Field] = &[
    Field::required("ContractId", "/_culprit/contract_id", String),
    Field::required("ManifestSha256", "/_culprit/manifest_sha256", String),
    Field::required("SchemaDigest", "/_culprit/schema_digest", String),
    Field::required("ResourceId", "/_culprit/resource_id", String),
    Field::required("ResourceKind", "/_culprit/resource_kind", String),
    Field::required("SourceId", "/_culprit/source_id", String),
    Field::required("LogicalSourceId", "/_culprit/logical_source_id", String),
    Field::required("SourceName", "/_culprit/source_name", String),
    Field::required("Engine", "/_culprit/engine", String),
    Field::required("RangeId", "/_culprit/range_id", String),
    Field::required("RangeKind", "/_culprit/range_kind", String),
    Field::optional("FocusKey", "/_culprit/focus_key", String),
    Field::optional("DiagnosticContext", "/_culprit/diagnostic", JsonContainer),
    super::investigations::CONTEXT_FIELD,
    Field::optional("Dataset", "/_culprit/dataset", String),
    Field::required("SourceContinuity", "/_culprit/continuity", String),
    Field::required("PayloadObject", "/_culprit/payload_object", String),
    Field::required("NativePayloadDigest", "/_culprit/native_digest", String),
    Field::required("RowOrdinal", "/_culprit/row_ordinal", Long),
    Field::required("BatchId", "/batch_id", String),
    Field::optional("RecordId", "/record_id", String),
    Field::required("ReferencesComplete", "/_culprit/references_complete", Bool),
    Field::required("ObservationId", "/capture/observation_id", String),
    Field::required("OutboxId", "/capture/revision/outbox_id", String),
    Field::required("OwnerEpoch", "/capture/revision/owner_epoch", Long),
    Field::required("CaptureSequence", "/capture/revision/sequence", Long),
    Field::required("RepresentationVersion", "/representation_version", Long),
    Field::required("FormatVersion", "/format_version", Long),
    Field::required("CollectedFrom", "/_culprit/collected_from", Timestamp),
    Field::required("CollectedUntil", "/_culprit/collected_until", Timestamp),
    Field::optional("IntervalId", "/_culprit/interval_id", String),
    Field::optional("IntervalFrom", "/_culprit/interval_from", Timestamp),
    Field::optional("IntervalUntil", "/_culprit/interval_until", Timestamp),
    Field::optional("ObservedAt", "/_culprit/observed_at", Timestamp),
    Field::optional("ObservedFrom", "/_culprit/observed_from", Timestamp),
    Field::optional("ObservedUntil", "/_culprit/observed_until", Timestamp),
    Field::required("DefinitionPayloads", "/_projection/payloads", JsonContainer),
];

pub struct Envelope<'a> {
    manifest: &'a RangeManifest,
    batch: &'a BatchManifest,
    context: Value,
}
impl<'a> Envelope<'a> {
    pub fn new(manifest: &'a RangeManifest, batch_id: &str) -> Result<Self> {
        manifest.validate()?;
        Self::with_digest(manifest, batch_id, &manifest.digest()?)
    }
    pub fn committed(range: &'a CommittedRange, batch_id: &str) -> Result<Self> {
        Self::with_digest(range.manifest(), batch_id, range.manifest_digest())
    }
    fn with_digest(manifest: &'a RangeManifest, batch_id: &str, manifest_digest: &str) -> Result<Self> {
        let batch = manifest
            .batches
            .iter()
            .find(|batch| batch.batch_id == batch_id)
            .ok_or_else(|| locate_error!(invalid(), "evidence.projection_envelope.batch"))?;
        if !batch.delivery_required || !batch.stream.delivery_required() {
            return Err(locate_error!(
                DeliveryProblem::UnsupportedSchema.error(),
                "evidence.projection_envelope.stream"
            ));
        }
        let mut context = capture_context(manifest, manifest_digest)?;
        context["payload_object"] = json!(batch.object);
        Ok(Self { manifest, batch, context })
    }
    pub fn input(&self, ordinal: usize, row: &ExportedRecord) -> Result<Value> {
        self.input_in(ordinal, row, &LegacyPublication)
    }
    pub fn input_in(
        &self,
        ordinal: usize,
        row: &ExportedRecord,
        publication: &dyn PublicationDomain<CollectionDescription, ExportedRecord>,
    ) -> Result<Value> {
        let receipt = self.batch.validate_row(&self.manifest.source, &self.manifest.capture, ordinal, row)?;
        let mut context = self.context.clone();
        context["row_ordinal"] = json!(ordinal);
        context["native_digest"] = json!(receipt.payload_digest);
        let mut value = serde_json::to_value(row)
            .map_err(|_| locate_error!(invalid(), "evidence.projection_envelope.export_serialize"))?;
        value["_culprit"] = context;
        publication.prepare_row(&mut value, PublicationRow { source: &self.manifest.source, row })?;
        Ok(value)
    }
}
pub fn capture_context(manifest: &RangeManifest, manifest_digest: &str) -> Result<Value> {
    let source = &manifest.source;
    let captured = source.captured_range()?;
    let resource_kind = match &source.target {
        culprit_core::telemetry::CollectionTarget::Database(_) => json!("database"),
        culprit_core::telemetry::CollectionTarget::ConfiguredConnection(_) => json!("configured-connection"),
        culprit_core::telemetry::CollectionTarget::Shared(resource) => json!(resource.kind),
    };
    let mut context = json!({
        "contract_id": manifest.contract.id()?, "manifest_sha256": manifest_digest,
        "schema_digest": manifest.contract.schema_digest(),
        "resource_id": source.target.telemetry_id()?, "resource_kind": resource_kind, "source_id": captured.scope_id,
        "database_selector": source.target.database().map(culprit_core::IncidentDatabaseSelector::from_route).transpose()?,
        "logical_source_id": source.logical_source_id()?,
        "source_name": source.source, "engine": source.target.engine(), "range_id": manifest.range_id,
        "continuity": source.continuity,
        "references_complete": manifest.reference_coverage.complete,
        "collected_from": manifest.collected_from, "collected_until": manifest.collected_until
    });
    if let Some(investigation) = &manifest.investigation {
        context["investigation"] = super::investigations::lineage(investigation)?;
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
    use culprit_core::telemetry::SourceObservationEnvelope as Env;
    match source.observation.envelope() {
        Env::SampleHistory(header) => context["observed_at"] = json!(header.observed_at()),
        Env::EventHistory(history) => context["observed_at"] = json!(history.observed_at),
        Env::Activity(snapshot) => {
            context["observed_at"] = json!(snapshot.at);
            context["observed_from"] = json!(snapshot.observed_from);
            context["observed_until"] = json!(snapshot.observed_until);
        }
        Env::StateSnapshot(snapshot) => {
            context["dataset"] = Value::String(snapshot.dataset.qualified_name()?);
            context["observed_from"] = json!(snapshot.observed_from);
            context["observed_until"] = json!(snapshot.observed_until);
        }
        Env::CollectorConnection(description) => {
            let culprit_core::telemetry::CollectionTarget::ConfiguredConnection(connection) = &source.target else {
                return Err(locate_error!(invalid(), "evidence.capture_context.configured_connection"));
            };
            context["configured_connection"] = json!(connection);
            context["collector_connection"] = json!(description);
        }
        Env::DerivedDiagnosis(description) => {
            context["derived"] = json!(description);
            context["observed_from"] = json!(description.observed_from);
            context["observed_until"] = json!(description.observed_until);
        }
        Env::Diagnostics(description) => {
            context["diagnostic"] = super::investigations::diagnostic_context(description)?
        }
        Env::QueryHistory(_) => (),
        Env::PagedSnapshot(_) => return Err(locate_error!(invalid(), "evidence.capture_context.paged_snapshot")),
    }
    Ok(context)
}
/// Dataset is a scalar warehouse dimension. The capture retains its typed, engine-tagged representation.
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
