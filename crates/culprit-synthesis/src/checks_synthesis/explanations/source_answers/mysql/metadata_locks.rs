//! The same queue interpreter projects ticket candidates; it cannot manufacture a native pending edge.
use super::super::*;
use culprit_core::locate_error;
pub fn append(
    original: &dyn OriginalProjection,
    answer: &MetadataLockContextAnswer,
    roster: Option<&Roster>,
    explanation: &mut Explanation,
) -> Result<()> {
    if !answer.is_valid() || original.source().observation.execution_context() != Some(&answer.result_context) {
        return Err(locate_error!(invalid()));
    }
    if !original.is_read_complete() {
        super::note_missing(explanation);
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
    let builtin;
    let roster = match roster {
        Some(roster) => roster,
        None => {
            builtin = culprit_core::builtin_roster();
            &builtin
        }
    };
    let report = culprit_checks::focused_blocking::explain_in_roster(
        original.source(),
        &rows,
        original.is_read_complete(),
        roster,
    )?;
    if report.metadata_queue.evidence != answer.evidence {
        return Err(locate_error!(invalid()));
    }
    explanation.limitations.extend(report.metadata_queue.limitations);
    for case in &report.metadata_queue.evidence.candidates {
        let words = report
            .metadata_queue
            .explanations
            .iter()
            .find(|words| words.key == case.key)
            .ok_or_else(|| locate_error!(invalid()))?;
        append_paragraph(&mut explanation.victim_summary, Some(words.victim_summary.clone()));
        append_paragraph(&mut explanation.mechanism, Some(words.mechanism.clone()));
        append_paragraph(&mut explanation.action, Some(words.investigation.clone()));
        append_paragraph(&mut explanation.verify, Some(words.verify.clone()));
        for (position, row) in original.records().iter().enumerate() {
            let TelemetryRecord::Activity(actor) = &row.row().record else {
                return Err(locate_error!(invalid()));
            };
            if actor.key == case.affected {
                if let Some(query) = queries::from_record(original, position)? {
                    explanation.affected.push(query);
                }
            } else if case
                .pending_exclusive
                .iter()
                .chain(&case.granted_holders)
                .any(|candidate| candidate.actor == actor.key)
                && let Some(query) = queries::from_record(original, position)?
            {
                explanation.candidates.push(query);
            }
        }
    }
    // Original one-hop interpretations can retain their independent established roles. This context adds none.
    Ok(())
}
