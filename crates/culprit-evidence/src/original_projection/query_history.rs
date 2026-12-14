//! Bind each selected history family to its own original source, count and positions.
use super::references::validate_capture;
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain};
use culprit_model::{Error, Result, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;
use culprit_protocol::captured_snapshot::{
    CapturedReadRef, CapturedStreamRows,
    history::{CapturedQueryHistoryRead, HistorySource, QueryHistoryFragment},
};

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
