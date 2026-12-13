//! One pure point interpretation over supplied originals. Source authentication and acquisition remain upstream.

use crate::{CommitPipelineFact, CommitPipelineReport, telemetry::*};
use culprit_checks::views::commit_pipeline::{Primary, render};
use culprit_model::{
    engine_access::EngineAccess,
    error::{Error, Result},
    error_detail::CollectionStop,
    locate_error,
};
use culprit_protocol::captured_snapshot::CapturedSnapshotPosition;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_SYNTHESIS_CAPTURES as MAX_DERIVED_CAPTURES, NativeReadContext,
};
use std::collections::BTreeSet;
mod facts;
mod increases;

/// Borrowed canonical bodies plus their existing exact references; no warehouse transport or live handle.
pub struct OriginalRow<'a> {
    pub record: &'a TelemetryRecord,
    pub reference: DiagnosticEvidenceRef,
}
pub struct Original<'a> {
    pub source: &'a CollectionDescription,
    pub original: &'a DiagnosticCaptureRef,
    pub rows: Vec<OriginalRow<'a>>,
    pub read_complete: bool,
}
impl Original<'_> {
    fn validate(&self) -> Result<()> {
        if !self.original.is_valid()
            || !self.source.partition_is_consistent()
            || self.original.source_scope_id != self.source.captured_range()?.scope_id
        {
            return Err(locate_error!(invalid()));
        }
        let mut ordinals = BTreeSet::new();
        for row in &self.rows {
            if row.reference.capture_ref() != *self.original
                || !ordinals.insert((row.reference.batch_id.clone(), row.reference.row_ordinal))
            {
                return Err(locate_error!(invalid()));
            }
            row.reference.validate_canonical_record(self.source, row.record)?;
        }
        Ok(())
    }
    fn context(&self) -> Result<NativeReadContext> {
        // This existing owner retains SourceRead logical data namespace separately from actual acquisition.
        SourceReadExecutionScope::context_from_source(self.source)
    }
    fn activity_rows(&self) -> Result<Vec<ActivityFrameRow<'_>>> {
        self.rows
            .iter()
            .map(|row| match row.record {
                TelemetryRecord::Activity(observation) => {
                    Ok(ActivityFrameRow { observation, reference: Some(&row.reference) })
                }
                _ => Err(locate_error!(invalid())),
            })
            .collect()
    }
    fn operational(&self) -> Result<CapturedOperationalRead> {
        let positions = self
            .rows
            .iter()
            .map(|row| {
                Ok(CapturedSnapshotPosition {
                    row_ordinal: row.reference.row_ordinal,
                    payload_sha256: row.reference.payload_sha256.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let observations = self
            .rows
            .iter()
            .map(|row| match row.record {
                TelemetryRecord::Operational(point) => Ok(point.clone()),
                _ => Err(locate_error!(invalid())),
            })
            .collect::<Result<Vec<_>>>()?;
        CapturedOperationalRead::captured(
            self.source.clone(),
            self.original.clone(),
            positions,
            observations,
            self.read_complete,
        )
    }
}

pub fn explain_in(
    originals: &[Original<'_>],
    primary: &DiagnosticEvidenceRef,
    engine: EngineAccess,
) -> Result<CommitPipelineReport> {
    if originals.len() > MAX_DERIVED_CAPTURES || !primary.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let mut captures = BTreeSet::new();
    for original in originals {
        original.validate()?;
        if !captures.insert(original.original.key()?) {
            return Err(locate_error!(invalid()));
        }
    }
    let selected = originals.iter().filter(|original| *original.original == primary.capture_ref()).collect::<Vec<_>>();
    let [original] = selected.as_slice() else { return Err(locate_error!(invalid())) };
    let row = original.rows.iter().find(|row| row.reference == *primary).ok_or_else(|| locate_error!(invalid()))?;
    let TelemetryRecord::Activity(actor) = row.record else { return Err(locate_error!(invalid())) };
    let rows = original.activity_rows()?;
    let frame = ActivityFrameEvidence::new(original.source, &rows, original.read_complete)?;
    engine.require_owner(original.source.target.engine())?;
    let owner = crate::native_spec(engine.resolved());
    let mut report = Primary {
        primary,
        native: frame.native(),
        actor,
        context: frame.context(),
        read_complete: frame.read_complete(),
        frame_qualified: frame.is_qualified(),
        session_qualified: frame.has_session_generation_authority(&actor.key.session),
        observed_rows: rows.len(),
    }
    .report(|native| owner.wait_rules().commit_stage(native))?;
    let frames = facts::observe(originals, &mut report, engine.resolved())?;
    frames.finish(&mut report)?;
    render(&mut report, CommitPipelineFact::describe);
    Ok(report)
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
