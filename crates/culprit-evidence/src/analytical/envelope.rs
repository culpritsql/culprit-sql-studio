//! Destination context is derived from the committed native manifest; source artifacts and logical IDs stay intact.
use super::evidence::EvidenceDomain;
use super::publication::{CaptureContext, PublicationDomain, PublicationRow};
use super::schema::{
    Field, ProjectedRow,
    capture::{BatchRow, DefinitionInventory},
};
use crate::delivery::recovery::CommittedRange;
use crate::delivery::{evidence::BatchManifest, range::RangeManifest};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::ExportedRecord;
use serde_json::json;
use std::sync::LazyLock;

pub static COMMON: LazyLock<Vec<Field>> = LazyLock::new(|| [BatchRow::FIELDS, DefinitionInventory::FIELDS].concat());

pub struct Envelope<'a, D: EvidenceDomain> {
    manifest: &'a RangeManifest<D>,
    batch: &'a BatchManifest,
    context: CaptureContext,
}
impl<'a, D: EvidenceDomain> Envelope<'a, D> {
    pub fn new(manifest: &'a RangeManifest<D>, batch_id: &str) -> Result<Self> {
        manifest.validate()?;
        Self::with_digest(manifest, batch_id, &manifest.digest()?)
    }
    pub fn committed(range: &'a CommittedRange<D>, batch_id: &str) -> Result<Self> {
        Self::with_digest(range.manifest(), batch_id, range.manifest_digest())
    }
    fn with_digest(manifest: &'a RangeManifest<D>, batch_id: &str, manifest_digest: &str) -> Result<Self> {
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
        let context = D::capture_context(manifest, manifest_digest)?;
        Ok(Self { manifest, batch, context })
    }
    pub fn input(&self, ordinal: usize, row: &ExportedRecord<D::Row>) -> Result<ProjectedRow> {
        self.prepare(ordinal, row, D::prepare_row)
    }

    /// Reproduce the projection of an older, sealed archive for the reader rejection tests.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn fixture_input(
        &self,
        ordinal: usize,
        row: &ExportedRecord<D::Row>,
        expected: Option<super::test_support::retained::OriginalRefusal>,
    ) -> Result<ProjectedRow> {
        let refusal = match self.input(ordinal, row) {
            Ok(valid) => return Ok(valid),
            Err(error) => error,
        };
        let Some(expected) = expected else { return Err(refusal) };
        expected.check(&refusal);
        // validate_row checked the stream, capture, batch, ordinal and payload receipt before native admission.
        let receipt = &self.batch.rows[ordinal - 1];
        self.project(ordinal, row, &receipt.payload_digest, D::prepare_row)
    }

    pub fn input_in(
        &self,
        ordinal: usize,
        row: &ExportedRecord<D::Row>,
        publication: &dyn PublicationDomain<D::Source, ExportedRecord<D::Row>>,
    ) -> Result<ProjectedRow> {
        self.prepare(ordinal, row, |input, row| publication.prepare_row(input, row))
    }

    fn prepare(
        &self,
        ordinal: usize,
        row: &ExportedRecord<D::Row>,
        prepare: impl FnOnce(&mut ProjectedRow, PublicationRow<'_, D::Source, ExportedRecord<D::Row>>) -> Result<()>,
    ) -> Result<ProjectedRow> {
        let receipt = self.batch.validate_row(&self.manifest.source, &self.manifest.capture, ordinal, row)?;
        self.project(ordinal, row, &receipt.payload_digest, prepare)
    }

    fn project(
        &self,
        ordinal: usize,
        row: &ExportedRecord<D::Row>,
        payload_digest: &str,
        prepare: impl FnOnce(&mut ProjectedRow, PublicationRow<'_, D::Source, ExportedRecord<D::Row>>) -> Result<()>,
    ) -> Result<ProjectedRow> {
        let context = self.context.clone();
        let revision = super::publication::capture_revision(&row.capture)?;
        let mut output = ProjectedRow::default();
        BatchRow {
            contract_id: context.contract_id,
            manifest_sha256: context.manifest_sha256,
            schema_digest: context.schema_digest,
            resource_id: context.resource_id,
            resource_kind: context.resource_kind,
            source_id: context.source_id,
            logical_source_id: context.logical_source_id,
            source_name: context.source_name,
            engine: context.engine,
            range_id: context.range_id,
            range_kind: context.range_kind,
            focus_key: context.optional.focus_key,
            diagnostic_context: context.optional.diagnostic,
            investigation_context: context.optional.investigation,
            dataset: context.optional.dataset,
            source_continuity: context.continuity,
            payload_object: json!(self.batch.object),
            native_payload_digest: json!(payload_digest),
            row_ordinal: json!(ordinal),
            batch_id: json!(row.batch_id),
            record_id: json!(row.record_id),
            references_complete: context.references_complete,
            observation_id: json!(row.capture.observation_id),
            outbox_id: json!(revision.outbox_id),
            owner_epoch: json!(revision.owner_epoch),
            capture_sequence: json!(revision.sequence),
            representation_version: json!(row.representation_version),
            format_version: json!(row.format_version),
            collected_from: context.collected_from,
            collected_until: context.collected_until,
            interval_id: context.optional.interval_id,
            interval_from: context.optional.interval_from,
            interval_until: context.optional.interval_until,
            observed_at: context.optional.observed_at,
            observed_from: context.optional.observed_from,
            observed_until: context.optional.observed_until,
        }
        .append_to(&mut output)?;
        prepare(&mut output, PublicationRow { source: &self.manifest.source, row })?;
        Ok(output)
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
