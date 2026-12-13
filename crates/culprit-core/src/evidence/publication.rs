use super::{CommittedRange, RangeManifest};
use crate::telemetry::{CollectionDescription, ExportedRecord, NativeRange, ReadWorkSummary};
use culprit_evidence::analytical::{
    ProjectionCatalog,
    evidence::EvidenceDomain,
    publication::{self, PublicationContent, PublicationDomain, PublicationRow, PublicationSource, PublishedSource},
    schema::ProjectedRow,
};
use culprit_model::Result;
use serde_json::Value;

pub type NativePublicationDomain = dyn PublicationDomain<CollectionDescription, ExportedRecord>;

pub fn publication_input(
    catalog: &dyn ProjectionCatalog,
    range: &CommittedRange,
    domain: &NativePublicationDomain,
) -> Result<ProjectedRow> {
    publication::input_in(catalog, range, |manifest| publication_content(manifest, domain))
}

pub struct NativePublication;

impl PublicationDomain<CollectionDescription, ExportedRecord> for NativePublication {
    fn observation(&self, source: PublicationSource<'_, CollectionDescription>) -> Result<Value> {
        crate::telemetry::publication::observation(&source.source().observation)
    }

    fn prepare_row(
        &self,
        input: &mut ProjectedRow,
        row: PublicationRow<'_, CollectionDescription, ExportedRecord>,
    ) -> Result<()> {
        NativeRange::prepare_row(input, row)
    }
}

pub(crate) fn publication_content<'a>(
    manifest: &'a RangeManifest,
    domain: &dyn PublicationDomain<CollectionDescription, ExportedRecord>,
) -> Result<PublicationContent<'a, ReadWorkSummary>> {
    let observation = domain.observation(PublicationSource::new(&manifest.source))?;
    let read_metrics =
        manifest.read_metrics.as_ref().map(|metrics| metrics.summary(Some(&manifest.source))).transpose()?;
    Ok(PublicationContent {
        source: manifest.source.source_name(),
        continuity: manifest.source.continuity(),
        observation,
        read_metrics,
    })
}
