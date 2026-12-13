//! The same queue interpreter projects ticket candidates; it cannot manufacture a native pending edge.
use super::{Explanation, OriginalProjection, Result, Roster, TelemetryRecord, invalid};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::queries;
use crate::telemetry::{ActivityFrameRow, MetadataLockContextAnswer};
use culprit_model::locate_error;
use culprit_mysql_knowledge::incident_history::{MetadataLockRole, metadata_lock_role};

pub(super) fn append_context(
    explanation: &mut Explanation,
    original: &dyn OriginalProjection<NativeProjection>,
    answer: &MetadataLockContextAnswer,
    roster: &Roster,
) -> Result<()> {
    if !answer.is_valid() || original.source().observation.execution_context() != Some(&answer.result_context) {
        return Err(locate_error!(invalid()));
    }
    if !original.is_read_complete() {
        explanation.limitations.push(culprit_mysql_knowledge::incident_history::missing_metadata_lock_context());
        return Ok(());
    }
    let rows = original
        .records()
        .iter()
        .map(|row| match &row.row().record {
            TelemetryRecord::Activity(actor) => Ok(ActivityFrameRow { observation: actor, reference: None }),
            _ => Err(locate_error!(invalid())),
        })
        .collect::<Result<Vec<_>>>()?;
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(
        original.source(),
        &rows,
        original.is_read_complete(),
        roster,
    )?;
    if report.metadata_queue.evidence != answer.evidence {
        return Err(locate_error!(invalid()));
    }
    explanation.add_limits(report.metadata_queue.limitations);
    for case in &report.metadata_queue.evidence.candidates {
        let words = report
            .metadata_queue
            .explanations
            .iter()
            .find(|words| words.key == case.key)
            .ok_or_else(|| locate_error!(invalid()))?;
        explanation.merge_followup(Explanation {
            victim_summary: Some(words.victim_summary.message()),
            ..Explanation::words(&words.mechanism, &words.investigation, &words.verify)
        });
        for (position, row) in original.records().iter().enumerate() {
            let TelemetryRecord::Activity(actor) = &row.row().record else {
                return Err(locate_error!(invalid()));
            };
            let participants = case.pending_exclusive.iter().chain(&case.granted_holders).map(|row| &row.actor);
            let Some(role) = metadata_lock_role(&actor.key, &case.affected, participants) else { continue };
            if let Some(query) = queries::from_record(original, position)? {
                match role {
                    MetadataLockRole::Affected => explanation.affected.push(query),
                    MetadataLockRole::Candidate => explanation.candidates.push(query),
                }
            }
        }
    }
    // Original one-hop interpretations can retain their independent established roles. This context adds none.
    Ok(())
}
