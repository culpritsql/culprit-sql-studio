//! Pure borrowed analysis adapter over the existing canonical Outbox proof carrier.

use crate::collector::synthesis::SynthesisCapture;
use culprit_core::evidence::{NativeProjection, OriginalProjectionRecord};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};

impl SynthesisCapture {
    pub fn verified_original(&self) -> Result<NativeProjection<'_>> {
        if self.records().len() != self.row_ordinals().len() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let rows = self
            .records()
            .iter()
            .zip(self.row_ordinals())
            .map(|(row, ordinal)| Ok(OriginalProjectionRecord::new(row, *ordinal, row.payload_sha256()?)))
            .collect::<Result<Vec<_>>>()?;
        let source = self.source();
        let streams = source
            .observation
            .collection()
            .streams()
            .iter()
            .copied()
            .filter_map(|stream| self.captured_rows(stream).map(|count| (stream, count)))
            .collect();
        Ok(NativeProjection {
            source,
            receipt: self.original().clone(),
            rows,
            coverage: self.reference_coverage(),
            streams,
            collected_from: self.collected_from(),
            collected_until: self.collected_until(),
            gaps: &[],
        })
    }
}
