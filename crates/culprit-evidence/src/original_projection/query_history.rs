//! Bind each selected history family to its own original source, count and positions.
use super::{OriginalProjection, SelectedOriginals, references::validate_capture};
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain};
use culprit_model::{EngineId, Error, Result, error_detail::DeliveryProblem, time::UtcInstant};
use culprit_protocol::captured_snapshot::history::definitions::{QueryDefinitionEvidence, ReferencedQueryDefinition};
use culprit_protocol::captured_snapshot::{
    CapturedReadRef, CapturedStreamRows,
    history::{CapturedQueryHistoryRead, HistorySource, QueryHistoryFragment},
};
use culprit_protocol::query_definitions::QueryDefinition;
use culprit_protocol::{RetainedRecord, TelemetryStream, database_resource_id, source_observation::CollectionSource};

/// The native interpreter receives the original borrowed definitions and the
/// complete declared selection, including any gaps in the recovered body.
pub struct QueryDefinitionSelection<'a, Source> {
    source: &'a Source,
    read: CapturedReadRef,
    rows: Vec<ReferencedQueryDefinition<'a>>,
    selected_rows: u32,
    read_complete: bool,
}

impl<Source> QueryDefinitionSelection<'_, Source> {
    pub fn evidence(&self) -> QueryDefinitionEvidence<'_, Source> {
        QueryDefinitionEvidence {
            source: self.source,
            read: &self.read,
            rows: &self.rows,
            selected_rows: self.selected_rows,
            read_complete: self.read_complete,
        }
    }
}

/// The newest query history of the same database. A query keeps its text as long as its entry lives, so it doesn't
/// matter whether the history was read before the primary capture or after it.
pub fn history_beside<'a, Row>(
    selection: &SelectedOriginals<'a, Row>,
) -> Result<Option<&'a OriginalProjection<'a, Row>>>
where
    Row: RetainedRecord<Source: HistorySource<Record = Row> + CollectionSource>,
{
    let database = |original: &OriginalProjection<'_, Row>| {
        let (target, _) = original.source().target_partition();
        target.database().map(database_resource_id).transpose()
    };
    let Some(wanted) = database(selection.primary())? else { return Ok(None) };
    let mut newest = None;
    for &original in selection.all().iter().skip(1) {
        if original.source().history_scope().is_none() || database(original)?.as_ref() != Some(&wanted) {
            continue;
        }
        let ended = UtcInstant::parse(original.collected_until())?;
        if newest.as_ref().is_none_or(|(before, _)| *before < ended) {
            newest = Some((ended, original));
        }
    }
    Ok(newest.map(|(_, original)| original))
}

impl<'a, Row> OriginalProjection<'a, Row>
where
    Row: RetainedRecord<Source: HistorySource<Record = Row>>,
    &'a QueryDefinition: TryFrom<&'a Row, Error = Error>,
{
    /// The statement texts in this history. `None` if it wasn't asked for any.
    pub fn query_definitions(&self) -> Result<Option<QueryDefinitionSelection<'a, Row::Source>>> {
        let stream = TelemetryStream::QueryDefinitions;
        let Some(selected_rows) = self.captured_rows(stream) else { return Ok(None) };
        let read = CapturedReadRef::new(
            self.source(),
            self.capture().clone(),
            self.capture_manifest_sha256().into(),
            vec![CapturedStreamRows { stream, rows: selected_rows }],
        )?;
        let texts = self.records().iter().enumerate().filter(|(_, record)| record.row().record.stream() == stream);
        let rows = texts.map(|(position, record)| {
            let definition =
                <&QueryDefinition>::try_from(&record.row().record).map_err(super::state::reports::invalid_receipt)?;
            Ok(ReferencedQueryDefinition { reference: self.reference(position)?, definition })
        });
        let rows = rows.collect::<Result<Vec<_>>>()?;
        Ok(Some(QueryDefinitionSelection {
            source: self.source(),
            read,
            rows,
            selected_rows,
            read_complete: self.is_read_complete(),
        }))
    }
}

impl<D: EvidenceDomain> EvidenceCapture<D>
where
    D::Source: HistorySource<Record = D::Row>,
{
    pub fn history_read(&self, stream: TelemetryStream) -> Result<CapturedReadRef> {
        validate_capture(self)?;
        if (!stream.is_query_history_fragment() && stream != TelemetryStream::QueryDefinitions)
            || !matches!(self.families(), [family] if family.stream() == stream)
            || self.source().history_scope().is_none()
        {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        CapturedReadRef::new(
            self.source(),
            self.capture().clone(),
            self.capture_manifest_sha256().into(),
            vec![CapturedStreamRows { stream, rows: self.selected_count(stream)? }],
        )
    }

    pub fn query_definitions<'a>(&'a self, engine: EngineId) -> Result<QueryDefinitionSelection<'a, D::Source>>
    where
        &'a QueryDefinition: TryFrom<&'a D::Row, Error = Error>,
    {
        let read = self.history_read(TelemetryStream::QueryDefinitions)?;
        if self.source().history_scope().is_none_or(|scope| scope.target.engine() != engine) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        let rows = self
            .records()
            .iter()
            .map(|record| {
                let definition = <&QueryDefinition>::try_from(&record.row().record)
                    .map_err(super::state::reports::invalid_receipt)?;
                Ok(ReferencedQueryDefinition { reference: super::references::from_record(self, record)?, definition })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(QueryDefinitionSelection {
            source: self.source(),
            read,
            rows,
            selected_rows: self.metrics().selected_rows,
            read_complete: self.is_read_complete(),
        })
    }

    pub fn query_history_fragments<Page>(
        &self,
        stream: TelemetryStream,
    ) -> Result<CapturedQueryHistoryRead<D::Source, Page>>
    where
        QueryHistoryFragment<Page>: TryFrom<D::Row, Error = Error>,
    {
        let read = self.history_read(stream)?;
        if !stream.is_query_history_fragment() {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        let exports = self.records().iter().map(|record| {
            let ordinal = record.verified_ordinal()?;
            Ok((record.row().clone(), ordinal))
        });
        CapturedQueryHistoryRead::from_exports(
            self.source().clone(),
            read,
            self.reference_coverage().clone(),
            (self.collected_from().into(), self.collected_until().into()),
            exports,
            self.is_read_complete(),
        )
    }
}
