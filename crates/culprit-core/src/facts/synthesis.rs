//! Dispatch retained reads through the concrete variant authenticated in the original.
use super::EngineFact;
use crate::retained_synthesis::checks_synthesis::explanations::Explanation;
use culprit_checks::views::retained_failures::FailurePoint;
use culprit_model::Result;

impl EngineFact {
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
