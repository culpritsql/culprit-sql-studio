use super::*;
use culprit_model::locate_error;
use culprit_protocol::PagePrerequisite;

impl CaptureStore {
    pub(super) fn verify_activity_focus(&mut self, intent: &DiagnosticInvestigationIntent) -> Judged<()> {
        match intent.focus.page_prerequisite() {
            Some(PagePrerequisite::Writers(focus)) => self.verify_page_writer_focus(focus)?,
            Some(PagePrerequisite::Holders(focus)) => self.verify_page_task_holder_focus(focus)?,
            Some(PagePrerequisite::Tasks { activity, context: original_context, requests: original_requests }) => {
                let original = self.verified_page_task_activity(&activity.parent.capture_ref())?;
                let frame = original.activity_frame()?;
                let requests = MssqlDiagnosticFocus::page_wait_task_requests(&frame)?;
                if *frame.context() != *original_context
                    || requests.asked_about(&activity.original.key) != *original_requests
                    || !original.rows.iter().any(|row| {
                        matches!(&row.row.record, TelemetryRecord::Activity(observation)
                        if intent.focus.matches_parent(&original.source, observation, &row.reference))
                    })
                {
                    return Err(rule_broken!());
                }
            }
            None => self.verify_focus_parent(intent.focus.activity_participant().ok_or_else(|| rule_broken!())?)?,
        }
        Ok(())
    }
}
