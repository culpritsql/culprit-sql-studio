//! Only the native range is available to the tests for reopening an original.
use super::{Row, Source, invalid};
use crate::{
    analytical::{
        evidence::{ArchivedCopy, DefinitionRequest, EvidenceDomain},
        publication::{CaptureContext, PublicationContent, PublicationRow},
        schema::ProjectedRow,
    },
    delivery::range::{RangeDomain, RangeManifest},
    original_projection::state::SnapshotEnvelope,
};
use culprit_model::Result;
use culprit_protocol::{
    CapturedRange, CollectionTarget, DecodedProjection, DefinitionContentKind, ExportedRecord, StreamAdvance,
    TelemetryRange, TelemetryStream,
};
use serde_json::{Map, Value};

#[derive(Clone, Debug)]
pub(crate) struct Domain;

impl RangeDomain for Domain {
    type Source = Source;
    type Investigation = ();
    type ReadMetrics = ();

    fn streams(source: &Source) -> &[TelemetryStream] {
        source.streams()
    }
    fn source_is_complete(source: &Source) -> bool {
        source.target().is_valid()
    }
    fn target(source: &Source) -> Option<&CollectionTarget> {
        Some(source.target())
    }
    fn logical_source_id(source: &Source) -> Result<String> {
        Ok(source.scope_id())
    }
    fn captured_range(source: &Source) -> Result<CapturedRange> {
        Ok(CapturedRange { scope_id: source.scope_id(), range: TelemetryRange::Current })
    }
    fn validate_investigation(_: &Source, _: &()) -> Result<()> {
        Err(invalid())
    }
    fn read_work_is_settled(_: &()) -> bool {
        false
    }
    fn file_feed_advance(_: &Source) -> Result<Option<StreamAdvance>> {
        Ok(None)
    }
}

impl EvidenceDomain for Domain {
    type Row = Row;
    type DefinitionBinding = ();
    type PublicCopy = ();
    type MetricsSummary = ();

    fn definition_requests(_: &Source, _: &Row) -> Result<Vec<DefinitionRequest<()>>> {
        Ok(vec![])
    }
    fn definition_matches(_: &(), _: DefinitionContentKind, _: &Source, _: &Row) -> Result<bool> {
        Ok(false)
    }
    fn capture_context(_: &RangeManifest<Self>, _: &str) -> Result<CaptureContext> {
        Err(invalid())
    }
    fn prepare_row(_: &mut ProjectedRow, _: PublicationRow<'_, Source, ExportedRecord<Row>>) -> Result<()> {
        Err(invalid())
    }
    fn publication_content(_: &RangeManifest<Self>) -> Result<PublicationContent<'_, ()>> {
        Err(invalid())
    }
    fn decode(_: &Source, _: TelemetryStream, _: &Map<String, Value>) -> Result<DecodedProjection<Row>> {
        Err(invalid())
    }
    fn archived_copy(_: &Source, _: TelemetryStream, _: &Map<String, Value>) -> Result<ArchivedCopy<()>> {
        Err(invalid())
    }
    fn public_copy(_: &Row) -> Result<Option<()>> {
        Ok(None)
    }
}
