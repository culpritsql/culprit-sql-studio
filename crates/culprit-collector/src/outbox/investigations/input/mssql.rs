use super::*;
use culprit_model::locate_error;

impl Files {
    pub(super) fn verify_mssql_focus(
        &mut self,
        focus: &culprit_core::telemetry::MssqlDiagnosticFocus,
        intent: &DiagnosticInvestigationIntent,
    ) -> Result<()> {
        use culprit_core::telemetry::MssqlDiagnosticFocus;
        match focus {
            MssqlDiagnosticFocus::PageWaitWriters { focus } => self.verify_page_writer_focus(focus)?,
            MssqlDiagnosticFocus::PageTaskHolders { focus } => self.verify_page_task_holder_focus(focus)?,
            MssqlDiagnosticFocus::PageWaitTasks { focus, original_context, original_requests } => {
                let (original, context, requests) = self.verified_page_task_activity(&focus.parent.capture_ref())?;
                if context != **original_context
                    || requests != *original_requests
                    || !original.rows.iter().any(|row| {
                        matches!(&row.row.record, TelemetryRecord::Activity(observation)
                        if intent.focus.matches_parent(&original.source, observation, &row.reference))
                    })
                {
                    return Err(locate_error!(integrity()));
                }
            }
            _ => self
                .verify_focus_parent(intent.focus.activity_participant().ok_or_else(|| locate_error!(integrity()))?)?,
        }
        Ok(())
    }
}
