//! Native projections of a sealed operational capture for snapshot analysis, finding references and archive windows.
use culprit_core::{DerivedQuery, Finding, Result, Snapshot, WindowTelemetry, telemetry::*};
use culprit_evidence::{analytical::evidence::EvidenceCapture, original_projection::OriginalProjection};
mod clickhouse;

pub(crate) trait OperationalProjection {
    fn populate(&self, read: &CapturedOperationalRead, snapshot: &mut Snapshot) -> Result<()>;
    fn includes(&self, row: &TelemetryRecord, finding: &Finding) -> bool;
    fn representative(&self, original: &dyn OriginalProjection, finding: &Finding) -> Result<Option<DerivedQuery>>;
    fn append_window(
        &self,
        capture: &EvidenceCapture,
        original: DiagnosticCaptureRef,
        window: &mut WindowTelemetry,
    ) -> Result<()>;
}

pub(crate) fn for_source(source: &CollectionDescription) -> Option<&'static dyn OperationalProjection> {
    if is_clickhouse_operational_source(&source.source) && source.observation.snapshot().is_some() {
        Some(&clickhouse::Projection)
    } else {
        None
    }
}
