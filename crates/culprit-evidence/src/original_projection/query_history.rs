//! Bind each selected history family to its own original source, count and positions.
use super::references::validate_capture;
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain};
use culprit_model::{EngineId, Error, Result, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;
use culprit_protocol::captured_snapshot::history::definitions::{QueryDefinitionEvidence, ReferencedQueryDefinition};
use culprit_protocol::captured_snapshot::{
    CapturedReadRef, CapturedStreamRows,
    history::{CapturedQueryHistoryRead, HistorySource, QueryHistoryFragment},
};
use culprit_protocol::query_definitions::QueryDefinition;

/// The native interpreter receives the original borrowed definitions and the
/// complete declared selection, including any gaps in the recovered body.
pub struct QueryDefinitionSelection<'a, D: EvidenceDomain> {
    capture: &'a EvidenceCapture<D>,
    read: CapturedReadRef,
    rows: Vec<ReferencedQueryDefinition<'a>>,
}

impl<D: EvidenceDomain> QueryDefinitionSelection<'_, D> {
    pub fn evidence(&self) -> QueryDefinitionEvidence<'_, D::Source> {
        QueryDefinitionEvidence {
            source: self.capture.source(),
            read: &self.read,
            rows: &self.rows,
            selected_rows: self.capture.metrics().selected_rows,
            read_complete: self.capture.is_read_complete(),
        }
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

    pub fn query_definitions<'a>(&'a self, engine: EngineId) -> Result<QueryDefinitionSelection<'a, D>>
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
        Ok(QueryDefinitionSelection { capture: self, read, rows })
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
