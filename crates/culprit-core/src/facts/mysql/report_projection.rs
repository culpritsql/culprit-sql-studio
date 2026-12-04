//! Attach the owner's interpretation to the concrete native read.
use super::*;

impl MysqlFact {
    pub(crate) fn native_failure_descriptor(
        &self,
    ) -> Option<crate::analysis::views::native_failures::NativeFailureDescriptor<'_>> {
        use crate::analysis::views::native_failures::{NativeFailureDescriptor, explanation_entry, unclassified_texts};
        let Self::ErrorLog(evidence) = self else { return None };
        Some(NativeFailureDescriptor {
            source: &evidence.source,
            has_resource: evidence.resource.is_some(),
            is_valid: evidence.is_valid(),
            engine_limitations: Vec::new(),
            entries: evidence
                .observations
                .iter()
                .map(|row| {
                    let (title, explanation, investigation) = culprit_mysql_knowledge::native_failures::explanation(
                        row.error_code.as_deref(),
                        row.subsystem.as_deref(),
                        &row.priority,
                    )
                    .unwrap_or_else(unclassified_texts);
                    explanation_entry(row.position, title, explanation, investigation)
                })
                .collect(),
        })
    }
}

impl MysqlFact {
    pub(crate) fn request_work_entry(&self) -> culprit_model::Result<crate::CurrentRequestWorkEntry> {
        use crate::analysis::current_request_work::build_entry;
        use culprit_model::{Error, locate_error, t};
        use culprit_mysql_knowledge::request_work as statement_event;
        let Self::CurrentRequestWork(row) = self else {
            return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
        };
        Ok(build_entry(
            row.key()?,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            row.scope,
            row.statement_identity.clone(),
            row.statement.clone(),
            None,
            statement_event::details(&row.work),
        ))
    }
}

impl MysqlFact {
    pub(crate) fn statement_event_work(&self) -> Option<&MysqlCurrentRequestWorkObservation> {
        match self {
            Self::CurrentRequestWork(row) => Some(row),
            _ => None,
        }
    }
}

impl MysqlFact {
    pub(crate) fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            Self::ScheduledEvents { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
            _ => None,
        }
    }
}
