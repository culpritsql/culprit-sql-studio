//! Canonical publication projection shared by writers and proof readers.
mod context;
mod domain;
use super::{ProjectionCatalog, envelope::capture_context};
use crate::delivery::recovery::CommittedRange;
use culprit_core::telemetry::{CollectionDescription, ExportedRecord};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
pub use domain::{
    PublicationDeclarations, PublicationDomain, PublicationKey, PublicationRow, PublicationSource, RowPreparation,
};
use serde_json::{Value, json};

pub(crate) struct LegacyPublication;

impl PublicationDomain<CollectionDescription, ExportedRecord> for LegacyPublication {
    fn observation(&self, source: PublicationSource<'_, CollectionDescription>) -> Result<Value> {
        context::observation(&source.source().observation)
    }

    fn prepare_row(
        &self,
        input: &mut Value,
        row: PublicationRow<'_, CollectionDescription, ExportedRecord>,
    ) -> Result<()> {
        super::prepared::prepare(input, &row.row().record, &row.source().target)
    }
}

pub fn input(catalog: &dyn ProjectionCatalog, range: &CommittedRange) -> Result<Value> {
    input_in(catalog, range, catalog.publication_domain())
}

pub fn input_in(
    catalog: &dyn ProjectionCatalog,
    range: &CommittedRange,
    domain: &dyn PublicationDomain<CollectionDescription, ExportedRecord>,
) -> Result<Value> {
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
    let observation = domain.observation(PublicationSource { source: &manifest.source })?;
    let read_metrics =
        manifest.read_metrics.as_ref().map(|metrics| metrics.summary(Some(&manifest.source))).transpose()?;
    // Coverage is public analytical evidence; raw target identities remain in the private recovery manifest.
    Ok(json!({"_culprit":capture_context(manifest,range.manifest_digest())?,"recovery_store_id":range.store_id(),
        "receipts_sha256":receipts,"publication_id":publication_id,"capture":manifest.capture,
        "source":{"source":manifest.source.source,"continuity":manifest.source.continuity,
            "observation":observation},
        "reference_coverage":manifest.reference_coverage,
        "source_queries":manifest.source_queries,"read_metrics":read_metrics,"batches":batches}))
}
