//! Source-owned reconstruction services. Evidence owns the receipt and budget checks.
use crate::analytical::{
    publication::{CaptureContext, PublicationContent, PublicationRow},
    schema::ProjectedRow,
};
use crate::delivery::range::{RangeDomain, RangeManifest};
use culprit_model::{EngineId, EngineOwners, Result};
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
pub trait EvidenceDomain: RangeDomain<Source: EngineOwners<EngineId>> {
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

    fn capture_context(manifest: &RangeManifest<Self>, manifest_digest: &str) -> Result<CaptureContext>;

    fn prepare_row(
        input: &mut ProjectedRow,
        row: PublicationRow<'_, Self::Source, ExportedRecord<Self::Row>>,
    ) -> Result<()>;

    fn publication_content<'a>(
        manifest: &'a RangeManifest<Self>,
    ) -> Result<PublicationContent<'a, Self::MetricsSummary>>;

    fn decode(
        source: &Self::Source,
        stream: TelemetryStream,
        fields: &Map<String, Value>,
    ) -> Result<DecodedProjection<Self::Row>>;
}
