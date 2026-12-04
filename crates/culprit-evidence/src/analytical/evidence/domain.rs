//! Source-owned reconstruction services. Evidence owns the receipt and budget checks.
use crate::{
    analytical::{
        ProjectionCatalog, envelope,
        publication::{self, PublicationContent, PublicationRow},
    },
    delivery::{
        evidence::NativeRange,
        range::{RangeDomain, RangeManifest},
    },
};
use culprit_core::telemetry::{ReadWorkSummary, StatementReferences, TelemetryRecord};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Result, locate_error};
use culprit_protocol::{DecodedProjection, DefinitionContentKind, ExportedRecord, RetainedRecord, TelemetryStream};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use std::fmt::Debug;

/// A native measurement's typed definition reference. The reader resolves the id only in the same manifest.
pub struct DefinitionRequest<Binding> {
    pub kind: DefinitionContentKind,
    pub id: Option<String>,
    pub binding: Binding,
}

/// This is a contract for reconstructing native values, independent of the store that transports them.
pub trait EvidenceDomain: RangeDomain {
    type Row: RetainedRecord<Source = Self::Source> + DeserializeOwned + Debug + Send + Sync;
    type DefinitionBinding: Clone + Debug + Send + Sync;
    type MetricsSummary: serde::Serialize;

    fn definition_requests(
        source: &Self::Source,
        row: &Self::Row,
    ) -> Result<Vec<DefinitionRequest<Self::DefinitionBinding>>>;

    fn definition_matches(
        binding: &Self::DefinitionBinding,
        kind: DefinitionContentKind,
        source: &Self::Source,
        row: &Self::Row,
    ) -> Result<bool>;

    fn capture_context(manifest: &RangeManifest<Self>, manifest_digest: &str) -> Result<Value>;

    fn prepare_row(input: &mut Value, row: PublicationRow<'_, Self::Source, ExportedRecord<Self::Row>>) -> Result<()>;

    fn publication_content<'a>(
        catalog: &dyn ProjectionCatalog,
        manifest: &'a RangeManifest<Self>,
    ) -> Result<PublicationContent<'a, Self::MetricsSummary>>;

    fn decode(
        source: &Self::Source,
        stream: TelemetryStream,
        fields: &Map<String, Value>,
    ) -> Result<DecodedProjection<Self::Row>>;
}

impl EvidenceDomain for NativeRange {
    type Row = TelemetryRecord;
    type DefinitionBinding = StatementReferences;
    type MetricsSummary = ReadWorkSummary;

    fn definition_requests(
        source: &Self::Source,
        row: &Self::Row,
    ) -> Result<Vec<DefinitionRequest<Self::DefinitionBinding>>> {
        let Some(key) = row.measurement_key() else { return Ok(vec![]) };
        key.references.bind_query_definition(source, None).map_err(|_| locate_error!(invalid()))?;
        key.references.bind_plan_definition(source, None).map_err(|_| locate_error!(invalid()))?;
        Ok([(DefinitionContentKind::Sql, &key.references.query), (DefinitionContentKind::Plan, &key.references.plan)]
            .into_iter()
            .filter_map(|(kind, native)| {
                native.as_ref().map(|native| DefinitionRequest {
                    kind,
                    id: native.definition_id.clone(),
                    binding: key.references.clone(),
                })
            })
            .collect())
    }

    fn definition_matches(
        binding: &Self::DefinitionBinding,
        kind: DefinitionContentKind,
        source: &Self::Source,
        row: &Self::Row,
    ) -> Result<bool> {
        match (row, kind) {
            (TelemetryRecord::QueryDefinition(definition), DefinitionContentKind::Sql) => binding
                .bind_query_definition(source, Some(definition))
                .map(|value| value.is_some())
                .map_err(|_| locate_error!(invalid())),
            (TelemetryRecord::PlanDefinition(definition), DefinitionContentKind::Plan) => binding
                .bind_plan_definition(source, Some(definition))
                .map(|value| value.is_some())
                .map_err(|_| locate_error!(invalid())),
            _ => Err(locate_error!(invalid())),
        }
    }

    fn capture_context(manifest: &RangeManifest<Self>, manifest_digest: &str) -> Result<Value> {
        envelope::capture_context(manifest, manifest_digest)
    }

    fn prepare_row(input: &mut Value, row: PublicationRow<'_, Self::Source, ExportedRecord<Self::Row>>) -> Result<()> {
        culprit_core::telemetry::publication::prepare(input, &row.row().record, &row.source().target)
    }

    fn publication_content<'a>(
        catalog: &dyn ProjectionCatalog,
        manifest: &'a RangeManifest<Self>,
    ) -> Result<PublicationContent<'a, Self::MetricsSummary>> {
        publication::native_content(manifest, catalog.publication_domain())
    }

    fn decode(
        source: &Self::Source,
        stream: TelemetryStream,
        fields: &Map<String, Value>,
    ) -> Result<DecodedProjection<Self::Row>> {
        culprit_core::telemetry::publication::decode_record(source, stream, fields)
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
