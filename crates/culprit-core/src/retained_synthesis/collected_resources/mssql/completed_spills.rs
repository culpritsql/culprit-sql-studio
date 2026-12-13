//! Optional definitions share no execution population with the original counters; every receipt stays separate.
use super::super::{
    DeliveryProblem, EvidenceCapture, ObjectDefinitionRecord, Result, SnapshotDataset, SourceOutcome, TelemetryRecord,
    invalid,
};
use crate::collected_resource_analysis::CollectedCompletedSpillAnalysis;
use crate::telemetry::NativeDataset;
use culprit_core::analysis::completed_spills::{CompletedSpillEvidence, CompletedSpillRecord};
use culprit_evidence::original_projection::state::{CapturedRows, SnapshotRow};
use culprit_model::locate_error;
use culprit_mssql::plan_cache::runtime::read::cached_statement_read_id;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn completed_spills(
    capture: &EvidenceCapture,
    definitions: Option<&EvidenceCapture>,
) -> Result<CollectedCompletedSpillAnalysis> {
    if definitions.is_some_and(|definitions| definitions.range_id() == capture.range_id()) {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let runtime = CapturedSpills::new::<crate::Observation>(
        capture,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
    )?;
    let definitions = definitions
        .map(|capture| {
            CapturedSpills::new::<ObjectDefinitionRecord>(
                capture,
                capture
                    .source()
                    .observation
                    .snapshot()
                    .filter(|snapshot| {
                        matches!(
                            snapshot.dataset,
                            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))
                                | SnapshotDataset::RetainedPlans
                        )
                    })
                    .ok_or_else(|| locate_error!(invalid()))?
                    .dataset,
            )
        })
        .transpose()?;
    let runtime_rows = runtime.rows()?;
    let definition_rows = definitions.as_ref().map(CapturedSpills::rows).transpose()?;
    let report = culprit_core::analysis::completed_spills::explain(
        runtime.evidence(&runtime_rows),
        definitions.as_ref().zip(definition_rows.as_ref()).map(|(input, rows)| input.evidence(rows)),
    )?;
    Ok(CollectedCompletedSpillAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        definition_context: definitions
            .as_ref()
            .map(|input| culprit_evidence::original_projection::context::from_capture(input.capture)),
        report,
    })
}

struct CapturedSpills<'a> {
    capture: &'a EvidenceCapture,
    read_id: String,
    sources: Vec<SourceOutcome>,
}
impl<'a> CapturedSpills<'a> {
    fn new<Point: SnapshotRow<TelemetryRecord>>(
        capture: &'a EvidenceCapture,
        dataset: SnapshotDataset,
    ) -> Result<Self> {
        culprit_evidence::original_projection::references::validate_capture(capture)?;
        let read_id = cached_statement_read_id(capture.capture())?;
        let inputs = CapturedRows::<Point>::sources(capture, dataset)?;
        let mut sources = Vec::with_capacity(inputs.len());
        for input in inputs {
            input.database()?;
            input.bounds()?;
            sources.push(input.outcome()?);
        }
        Ok(Self { capture, read_id, sources })
    }
    fn rows(&self) -> Result<Vec<CompletedSpillRecord<'_>>> {
        self.capture
            .records()
            .iter()
            .map(|record| {
                CompletedSpillRecord::captured(
                    culprit_evidence::original_projection::references::from_record(self.capture, record)?,
                    &record.row().record,
                )
            })
            .collect()
    }
    fn evidence<'s>(&'s self, rows: &'s [CompletedSpillRecord<'s>]) -> CompletedSpillEvidence<'s> {
        CompletedSpillEvidence {
            read_id: &self.read_id,
            source: self.capture.source(),
            rows,
            sources: &self.sources,
            read_complete: self.capture.is_read_complete(),
        }
    }
}
