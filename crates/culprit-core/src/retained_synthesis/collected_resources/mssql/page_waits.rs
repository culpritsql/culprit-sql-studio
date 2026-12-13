//! Capture-local page proof remains independent from later requester/wait changes. Original waiters are not owners.
use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, SourceObservation, invalid,
};
use crate::PageWaitActivityEvidence;
use crate::collected_resource_analysis::CollectedPageWaitAnalysis;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn page_waits_in(
    capture: &EvidenceCapture,
    activity: Option<&EvidenceCapture>,
    roster: &culprit_model::Roster,
) -> Result<CollectedPageWaitAnalysis> {
    page_waits_impl(capture, activity, roster)
}

fn page_waits_impl(
    capture: &EvidenceCapture,
    activity: Option<&EvidenceCapture>,
    roster: &culprit_model::Roster,
) -> Result<CollectedPageWaitAnalysis> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)))?;
    if let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
        ..
    } = &capture.source().observation
        && !result.focus.matches_capture_scope(capture.source())
    {
        return Err(locate_error!(invalid()));
    }
    if let Some(parent) = activity {
        let original = PageWaitActivityEvidence::declared_parent(capture.source())
            .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        if parent.capture() != &original.capture
            || parent.capture_manifest_sha256() != original.manifest_sha256
            || parent.source().captured_range()?.scope_id != original.source_scope_id
        {
            return Err(locate_error!(invalid()));
        }
    }
    let parent = activity.map(super::super::activity::CapturedActivity::new).transpose()?;
    let frame = parent.as_ref().map(super::super::activity::CapturedActivity::frame).transpose()?;
    let observations = input
        .rows()
        .iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(
                observation,
            ))) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            // The authenticated source binds shared authority, original request scope and native bounds together.
            if !crate::telemetry::page_wait_fits_source(observation, capture.source()) {
                return Err(locate_error!(invalid()));
            }
            if let SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
                ..
            } = &capture.source().observation
                && !result.accepts_observation(observation)
            {
                return Err(locate_error!(invalid()));
            }
            Ok(observation.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = input.outcome()?;
    let participation = frame.as_ref().map(|frame| match &capture.source().observation {
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
            ..
        } => {
            PageWaitActivityEvidence::Focused { source: capture.source(), original: result.focus.participant(), frame }
        }
        _ => PageWaitActivityEvidence::Tasks { source: capture.source(), frame },
    });
    {
        if let Some(evidence) = participation {
            evidence.validate()?;
        }
        culprit_evidence::original_projection::admit_captures_in(std::iter::once(capture).chain(activity), roster)?;
    }
    let engine =
        culprit_model::engine_access::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report = culprit_core::analysis::page_waits::explain(&observations, Some(&source), participation, engine)?;
    Ok(CollectedPageWaitAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        activity_context: activity.map(culprit_evidence::original_projection::context::from_capture),
        report,
    })
}
