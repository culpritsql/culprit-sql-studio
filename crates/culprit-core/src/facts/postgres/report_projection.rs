//! Attach the owner's interpretation to the concrete native read.
use super::*;

impl PostgresFact {
    pub(crate) fn native_failure_descriptor(
        &self,
    ) -> Option<crate::analysis::views::native_failures::NativeFailureDescriptor<'_>> {
        use crate::analysis::views::native_failures::{
            NativeFailureDescriptor, explanation_entry, postgres_explanation,
        };
        let Self::LogFailures(evidence) = self else { return None };
        Some(NativeFailureDescriptor {
            source: &evidence.source,
            has_resource: evidence.resource.is_some(),
            is_valid: evidence.is_valid(),
            engine_limitations: culprit_postgres_knowledge::native_failures::limitations(
                !evidence.observations.is_empty(),
                evidence.observations.iter().any(|row| row.timestamp_utc.is_none()),
            ),
            entries: evidence
                .observations
                .iter()
                .map(|row| {
                    let (title, explanation, investigation) =
                        postgres_explanation(row.kind(), row.deadlock.as_ref().map(|graph| graph.pattern));
                    explanation_entry(row.position, title, explanation, investigation)
                })
                .collect(),
        })
    }
}

impl PostgresFact {
    pub(crate) fn request_work_entry(&self) -> culprit_model::Result<crate::CurrentRequestWorkEntry> {
        use crate::analysis::current_request_work::build_entry;
        use culprit_model::{Error, locate_error, t};
        use culprit_postgres_knowledge::request_work as copy;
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
            copy::details(&row.progress),
        ))
    }
}

impl PostgresFact {
    pub(crate) fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            Self::TimescaleJobs { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
            _ => None,
        }
    }
}

impl PostgresFact {
    pub(crate) fn cleanup_observation(&self) -> Option<crate::facts::CleanupObservation<'_>> {
        use crate::facts::CleanupObservation;
        match self {
            Self::Retention(row) => Some(CleanupObservation::Holder(row)),
            Self::RetentionCoverage(row) => Some(CleanupObservation::Coverage(row)),
            _ => None,
        }
    }
}

impl PostgresFact {
    pub(crate) fn maintenance_point(&self) -> Option<&PostgresMaintenanceProgressObservation> {
        match self {
            Self::MaintenanceProgress(row) => Some(row),
            _ => None,
        }
    }

    pub(crate) fn maintenance_progress_entry(&self) -> culprit_model::Result<crate::MaintenanceProgressEntry> {
        use culprit_model::{Error, locate_error, t};
        let row = self
            .maintenance_point()
            .ok_or_else(|| locate_error!(Error::invalid(t!("view.maintenance_progress.invalid"))))?;
        crate::analysis::maintenance_progress::entry_from_postgres(row)
    }
}

impl PostgresFact {
    pub(crate) fn secondary_recovery_context(
        &self,
        answer: &ReadableSecondaryRecoveryAnswer,
        report: &mut ReadableSecondaryRecoveryReport,
    ) -> culprit_model::Result<BlockingRequestState> {
        use culprit_model::locate_error;
        let Self::ReadableSecondaryRecovery(point) = self else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };

        if !postgres_recovery_matches_answer(point, answer) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        report.readers = postgres_recovery_readers(point);
        report.conflict_changes = point.conflict_changes()?;
        if point.before.is_some() && point.after.is_some() {
            use culprit_postgres_knowledge::secondary_recovery as view;
            report.summary = view::summary();
            report.investigation = view::investigation();
            report.limitations.extend(view::limitations(&report.conflict_changes));
        }

        Ok(point.request_end)
    }
}
