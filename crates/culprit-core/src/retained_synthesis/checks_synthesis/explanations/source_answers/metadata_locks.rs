//! The same queue interpreter projects ticket candidates; it cannot manufacture a native pending edge.
use super::{Explanation, OriginalProjection, Result, Roster, TelemetryRecord, invalid};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::explanations::append_paragraph;
use crate::retained_synthesis::checks_synthesis::queries;
use crate::telemetry::{ActivityFrameRow, MetadataLockContextAnswer};
use culprit_model::locate_error;
use culprit_mysql_knowledge::incident_history::{MetadataLockRole, metadata_lock_role};

impl Explanation {
    pub(super) fn append_metadata_lock_context(
        &mut self,
        original: &dyn OriginalProjection<NativeProjection>,
        answer: &MetadataLockContextAnswer,
        roster: &Roster,
    ) -> Result<()> {
        if !answer.is_valid() || original.source().observation.execution_context() != Some(&answer.result_context) {
            return Err(locate_error!(invalid()));
        }
        if !original.is_read_complete() {
            self.limitations.push(culprit_mysql_knowledge::incident_history::missing_metadata_lock_context());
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
        self.limitations.extend(report.metadata_queue.limitations);
        for case in &report.metadata_queue.evidence.candidates {
            let words = report
                .metadata_queue
                .explanations
                .iter()
                .find(|words| words.key == case.key)
                .ok_or_else(|| locate_error!(invalid()))?;
            append_paragraph(&mut self.victim_summary, Some(words.victim_summary.clone()));
            append_paragraph(&mut self.mechanism, Some(words.mechanism.clone()));
            append_paragraph(&mut self.action, Some(words.investigation.clone()));
            append_paragraph(&mut self.verify, Some(words.verify.clone()));
            for (position, row) in original.records().iter().enumerate() {
                let TelemetryRecord::Activity(actor) = &row.row().record else {
                    return Err(locate_error!(invalid()));
                };
                let participants = case.pending_exclusive.iter().chain(&case.granted_holders).map(|row| &row.actor);
                let Some(role) = metadata_lock_role(&actor.key, &case.affected, participants) else { continue };
                if let Some(query) = queries::from_record(original, position)? {
                    match role {
                        MetadataLockRole::Affected => self.affected.push(query),
                        MetadataLockRole::Candidate => self.candidates.push(query),
                    }
                }
            }
        }
        // Original one-hop interpretations can retain their independent established roles. This context adds none.
        Ok(())
    }
}
