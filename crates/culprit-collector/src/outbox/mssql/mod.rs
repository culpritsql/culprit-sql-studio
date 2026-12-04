use super::*;
use culprit_model::locate_error;
impl Files {
    pub(super) fn authenticate_page_selection(&mut self, selection: &CollectionSelection) -> Result<bool> {
        if let CollectionSelection::Snapshot { target: Some(target), .. } = selection
            && let culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageWaitTasksSelection {
                activity,
                original_context,
                original_requests,
            }) = target.as_ref()
        {
            let (_, verified_context, verified_requests) = self.verified_page_task_activity(activity)?;
            if verified_context != **original_context || verified_requests != *original_requests {
                return Err(locate_error!(problem(OutboxProblem::Integrity)));
            }
        } else if let CollectionSelection::Snapshot { target: Some(target), .. } = selection
            && let culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageWaitWritersSelection(
                focus,
            )) = target.as_ref()
        {
            self.verify_page_writer_focus(focus)?;
        } else if let CollectionSelection::Snapshot { target: Some(target), .. } = selection
            && let culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageTaskHoldersSelection(
                focus,
            )) = target.as_ref()
        {
            self.verify_page_task_holder_focus(focus)?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }
}

pub(super) fn task_activity(selection: &CollectionSelection) -> Option<&DiagnosticCaptureRef> {
    let CollectionSelection::Snapshot { target: Some(target), .. } = selection else { return None };
    match target.as_ref() {
        culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageWaitTasksSelection {
            activity,
            ..
        }) => Some(activity),
        _ => None,
    }
}
