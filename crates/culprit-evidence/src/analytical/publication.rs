//! Canonical publication projection shared by writers and proof readers.
mod context;
mod domain;
use super::{ProjectionCatalog, evidence::EvidenceDomain};
use crate::delivery::{range::RangeManifest, recovery::CommittedRange};
pub use context::{PublishedSource, capture_context};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_model::time::SourceContinuity;
pub use domain::{
    PublicationDeclarations, PublicationDomain, PublicationKey, PublicationRow, PublicationSource, RowPreparation,
};
use serde_json::{Value, json};

pub struct PublicationContent<'a, Metrics> {
    pub source: &'a str,
    pub continuity: &'a SourceContinuity,
    pub observation: Value,
    pub read_metrics: Option<Metrics>,
}

pub fn input<D: EvidenceDomain>(catalog: &dyn ProjectionCatalog, range: &CommittedRange<D>) -> Result<Value> {
    input_in(catalog, range, D::publication_content)
}

pub fn input_in<'a, D: EvidenceDomain>(
    catalog: &dyn ProjectionCatalog,
    range: &'a CommittedRange<D>,
    content: impl FnOnce(&'a RangeManifest<D>) -> Result<PublicationContent<'a, D::MetricsSummary>>,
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
    let content = content(manifest)?;
    // Coverage is public analytical evidence; raw target identities remain in the private recovery manifest.
    Ok(json!({"_culprit":D::capture_context(manifest,range.manifest_digest())?,"recovery_store_id":range.store_id(),
        "receipts_sha256":receipts,"publication_id":publication_id,"capture":manifest.capture,
        "source":{"source":content.source,"continuity":content.continuity,
            "observation":content.observation},
        "reference_coverage":manifest.reference_coverage,
        "source_queries":manifest.source_queries,"read_metrics":content.read_metrics,"batches":batches}))
}
