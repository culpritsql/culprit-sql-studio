use super::*;
use culprit_model::error_detail::OutboxProblem;
use culprit_model::locate_error;
use culprit_protocol::PagePrerequisite;

impl CaptureStore {
    pub(crate) fn authenticate_page_selection(&mut self, selection: &CollectionSelection) -> Result<bool> {
        match selection.snapshot_target().and_then(culprit_core::facts::EngineFact::page_prerequisite) {
            Some(PagePrerequisite::Tasks { activity, context, requests }) => {
                let original = self.verified_page_task_activity(activity)?;
                let frame = original.activity_frame()?;
                let asked = culprit_core::telemetry::MssqlDiagnosticFocus::page_wait_task_requests(&frame)?;
                if *frame.context() != *context || !asked.admits(requests) {
                    return Err(locate_error!(problem(OutboxProblem::Integrity)));
                }
            }
            Some(PagePrerequisite::Writers(focus)) => self.verify_page_writer_focus(focus)?,
            Some(PagePrerequisite::Holders(focus)) => self.verify_page_task_holder_focus(focus)?,
            None => return Ok(false),
        }
        Ok(true)
    }
}
