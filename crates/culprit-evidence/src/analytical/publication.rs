//! Canonical publication projection shared by writers and proof readers.
mod context;
mod domain;
use super::{
    ProjectionCatalog, RowProjection,
    evidence::EvidenceDomain,
    projection,
    schema::{ProjectedRow, control::PublishedRange},
};
use crate::delivery::{range::RangeManifest, recovery::CommittedRange};
pub use context::{CaptureContext, OptionalDimensions, PublishedAnalysis, PublishedSource, capture_context};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_model::time::SourceContinuity;
pub use domain::{
    PublicationDeclarations, PublicationDomain, PublicationKey, PublicationRow, PublicationSource, RowPreparation,
};
use serde_json::{Value, json};

pub(super) fn capture_revision(capture: &culprit_model::CaptureIdentity) -> Result<&culprit_model::CaptureRevision> {
    capture
        .revision
        .as_ref()
        .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error(), "evidence.projection.capture_revision"))
}

pub struct PublicationContent<'a, Metrics> {
    pub source: &'a str,
    pub continuity: &'a SourceContinuity,
    pub observation: Value,
    pub read_metrics: Option<Metrics>,
}

/// Delivery and replay both require a single logical publication with the expected content.
/// The adapter collapses identical physical retries before applying its row limit.
pub struct ExpectedPublication<'a> {
    schema: &'a dyn RowProjection,
    digest: [u8; 32],
}

impl<'a> ExpectedPublication<'a> {
    pub fn new(schema: &'a dyn RowProjection, input: &ProjectedRow) -> Result<Self> {
        Ok(Self { schema, digest: projection::digest(&schema.project(input)?)? })
    }

    pub fn is_visible(&self, rows: &[Vec<Value>]) -> Result<bool> {
        match rows {
            [] => Ok(false),
            [row] if self.schema.returned_digest(row)? == self.digest => Ok(true),
            [_] => Err(locate_error!(DeliveryProblem::Integrity.error(), "delivery.control.visibility.digest_matches")),
            _ => Err(locate_error!(DeliveryProblem::Integrity.error(), "delivery.control.visibility.unique_row")),
        }
    }
}

pub fn input<D: EvidenceDomain>(catalog: &dyn ProjectionCatalog, range: &CommittedRange<D>) -> Result<ProjectedRow> {
    input_in(catalog, range, D::publication_content)
}

pub fn input_in<'a, D: EvidenceDomain>(
    catalog: &dyn ProjectionCatalog,
    range: &'a CommittedRange<D>,
    content: impl FnOnce(&'a RangeManifest<D>) -> Result<PublicationContent<'a, D::MetricsSummary>>,
) -> Result<ProjectedRow> {
    let manifest = range.manifest();
    let receipts = manifest.receipts_digest()?;
    let publication_id =
        digest(&serde_json::to_vec(&(range.store_id(), range.manifest_digest(), &receipts)).map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_input.identity_serialize")
        })?);
    let batches=manifest.batches.iter().map(|batch|{
        let table=if batch.delivery_required {Some(catalog.schema(batch.stream)?.table())} else {None};
        Ok(json!({"batch_id":batch.batch_id,"stream":batch.stream,"table":table,"rows":batch.rows.len(),
            "native_object":batch.object,"native_sha256":batch.sha256,"bytes":batch.bytes,"delivery_required":batch.delivery_required}))
    }).collect::<Result<Vec<_>>>()?;
    let delivered_rows = manifest.batches.iter().filter(|batch| batch.delivery_required).map(|batch| batch.rows.len());
    let delivered_rows = delivered_rows.sum::<usize>();
    let content = content(manifest)?;
    let context = D::capture_context(manifest, range.manifest_digest())?;
    let revision = capture_revision(&manifest.capture)?;
    let analysis = context.optional.analysis;
    let mut output = ProjectedRow::default();
    PublishedRange {
        contract_id: context.contract_id,
        manifest_sha256: context.manifest_sha256,
        schema_digest: context.schema_digest,
        recovery_store_id: json!(range.store_id()),
        receipts_sha256: json!(receipts),
        publication_id: json!(publication_id),
        resource_id: context.resource_id,
        resource_kind: context.resource_kind,
        database_selector: context.database_selector,
        database_identified: context.optional.database_identified,
        source_id: context.source_id,
        logical_source_id: context.logical_source_id,
        source_name: context.source_name,
        engine: context.engine,
        range_id: context.range_id,
        range_kind: context.range_kind,
        dataset: context.optional.dataset,
        source_continuity: context.continuity,
        references_complete: context.references_complete,
        reference_coverage: json!(manifest.reference_coverage),
        observation_id: json!(manifest.capture.observation_id),
        outbox_id: json!(revision.outbox_id),
        owner_epoch: json!(revision.owner_epoch),
        capture_sequence: json!(revision.sequence),
        collected_from: context.collected_from,
        collected_until: context.collected_until,
        interval_id: context.optional.interval_id,
        interval_from: context.optional.interval_from,
        interval_until: context.optional.interval_until,
        observed_at: context.optional.observed_at,
        observed_from: context.optional.observed_from,
        observed_until: context.optional.observed_until,
        source_description: json!({
            "source":content.source, "continuity":content.continuity, "observation":content.observation
        }),
        investigation_context: context.optional.investigation,
        source_queries: json!(manifest.source_queries),
        read_metrics: json!(content.read_metrics),
        batches: Value::Array(batches),
        delivered_rows: json!(delivered_rows),
        connection_alias: analysis.connection_alias,
        database_name: analysis.database_name,
        environment: analysis.environment,
        judged_source_id: analysis.judged_source_id,
        judged_read_until: analysis.judged_read_until,
        output_coverage: analysis.output_coverage,
        analysis_id: analysis.analysis_id,
        recorded_at: analysis.recorded_at,
        analyzer: analysis.analyzer,
        rules_version: analysis.rules_version,
        conclusive_checks: analysis.conclusive_checks,
    }
    .append_to(&mut output)?;
    Ok(output)
}
