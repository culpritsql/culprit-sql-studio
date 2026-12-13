//! Dispatch retained reads through the concrete variant authenticated in the original.
use super::EngineFact;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::explanations::{Explanation, MssqlRetainedExplanation};
use crate::telemetry::DiagnosticReport;
use culprit_checks::views::retained_failures::FailurePoint;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{Engine, Result, Roster};

impl EngineFact {
    pub(crate) fn retained_focused_explanation(
        &self,
        report: &DiagnosticReport,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        owner: Engine,
        roster: &Roster,
    ) -> Result<Explanation> {
        match self {
            Self::Mssql(fact) => fact.focused_report(report, original, position, owner, roster),
            _ => Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error())),
        }
    }

    pub(crate) fn retained_failure_point(&self) -> Option<FailurePoint<'_>> {
        if let Self::Mssql(fact) = self {
            let event = fact.failure_point()?;
            return Some(FailurePoint::observed(event.position, &event.statement, event.client.as_ref()));
        }
        if let Some(event) = self.postgres_failure_point() {
            return Some(FailurePoint::observed(event.position, &event.statement, None));
        }
        self.mysql_failure_point().map(|event| FailurePoint::without_context(event.position))
    }

    pub(crate) fn annotate_retained_job(
        &self,
        answer: &mut Explanation,
        policy: impl FnOnce(&mut Explanation) -> Result<()>,
        step: impl FnOnce(&mut Explanation) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::Postgres(_) => policy(answer),
            Self::Mssql(_) => step(answer),
            _ => Ok(()),
        }
    }
}
