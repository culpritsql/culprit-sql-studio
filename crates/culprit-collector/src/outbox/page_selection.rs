use super::*;
use culprit_model::locate_error;
use culprit_protocol::PagePrerequisite;

impl Files {
    pub(super) fn authenticate_page_selection(&mut self, selection: &CollectionSelection) -> Result<bool> {
        match selection.page_prerequisite() {
            Some(PagePrerequisite::Tasks { activity, context, requests }) => {
                let (_, verified_context, verified_requests) = self.verified_page_task_activity(activity)?;
                if verified_context != *context || verified_requests != requests {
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

pub(super) fn task_activity(selection: &CollectionSelection) -> Option<&DiagnosticCaptureRef> {
    match selection.page_prerequisite()? {
        PagePrerequisite::Tasks { activity, .. } => Some(activity),
        _ => None,
    }
}
