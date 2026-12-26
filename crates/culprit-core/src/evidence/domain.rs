use crate::telemetry::{NativeRange, ReadWorkSummary, TelemetryRecord, publication::PublishedRevision};
use culprit_evidence::analytical::{
    evidence::{ArchivedCopy, DefinitionRequest, EvidenceDomain},
    publication::{CaptureContext, PublicationContent, PublicationRow},
    schema::ProjectedRow,
};
use culprit_model::runtime_measurement::StatementReferences;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::query_definitions::StatementReferencesExt;
use culprit_protocol::{DecodedProjection, DefinitionContentKind, ExportedRecord, TelemetryStream};
use serde_json::{Map, Value};

impl EvidenceDomain for NativeRange {
    type Row = TelemetryRecord;
    type DefinitionBinding = StatementReferences;
    type PublicCopy = PublishedRevision;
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

    fn capture_context(
        manifest: &culprit_evidence::delivery::range::RangeManifest<Self>,
        manifest_digest: &str,
    ) -> Result<CaptureContext> {
        super::capture_context(manifest, manifest_digest)
    }

    fn prepare_row(
        input: &mut ProjectedRow,
        row: PublicationRow<'_, Self::Source, ExportedRecord<Self::Row>>,
    ) -> Result<()> {
        crate::telemetry::publication::project_into(&row.row().record, row.source(), input)
    }

    fn publication_content<'a>(
        manifest: &'a culprit_evidence::delivery::range::RangeManifest<Self>,
    ) -> Result<PublicationContent<'a, Self::MetricsSummary>> {
        super::publication_content(manifest, &super::NativePublication)
    }

    fn decode(
        source: &Self::Source,
        stream: TelemetryStream,
        fields: &Map<String, Value>,
    ) -> Result<DecodedProjection<Self::Row>> {
        crate::telemetry::publication::decode_record(source, stream, fields)
    }

    fn archived_copy(
        source: &Self::Source,
        stream: TelemetryStream,
        fields: &Map<String, Value>,
    ) -> Result<ArchivedCopy<PublishedRevision>> {
        crate::telemetry::publication::archived_revision(source, stream, fields)
    }

    fn public_copy(row: &TelemetryRecord) -> Result<Option<PublishedRevision>> {
        let TelemetryRecord::Operational(row) = row else { return Ok(None) };
        let crate::ObservationBody::DiagnosticRevision(revision) = &row.body else { return Ok(None) };
        crate::telemetry::publication::published(revision).map(Some)
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
